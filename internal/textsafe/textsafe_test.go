package textsafe

import (
	"bytes"
	"testing"
)

func TestTerminal(t *testing.T) {
	cases := map[string]string{
		"lodash":                     "lodash",
		"naïve-pkg 1.0":              "naïve-pkg 1.0",
		"a\tb":                       "a\tb",
		"evil\x1b]52;c;ZXZpbA==\x07": `evil\x1b]52;c;ZXZpbA==\x07`,
		"line\nbreak\r":              `line\x0abreak\x0d`,
		"c1\u009bcsi":                `c1\x9bcsi`,
		"rtl\u202eoverride":          `rtl\u202eoverride`,
	}
	for in, want := range cases {
		if got := Terminal(in); got != want {
			t.Errorf("Terminal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFprintfSanitizesArgsNotFormat(t *testing.T) {
	var buf bytes.Buffer
	Fprintf(&buf, "%s %v %d\n", "x\x1b[2J", []string{"y\x1b[0m"}, 3)
	if got, want := buf.String(), "x\\x1b[2J [y\\x1b[0m] 3\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestMarkdown(t *testing.T) {
	cases := map[string]string{
		"lodash 1.2.3-rc.1":       "lodash 1.2.3-rc.1",
		"a|b":                     `a\|b`,
		"<script>&":               "&lt;script&gt;&amp;",
		"line\nbreak":             "line break",
		"[x](https://e.example)":  `\[x\]\(https\://e.example\)`,
		"see www.evil.example":    `see www\.evil.example`,
		"@team #12":               "@\u200bteam #\u200b12",
		"**bold** _em_ `code` ~s": `\*\*bold\*\* \_em\_ \` + "`code\\` \\~s",
		"License shift: MIT":      "License shift: MIT",
	}
	for in, want := range cases {
		if got := Markdown(in); got != want {
			t.Errorf("Markdown(%q) = %q, want %q", in, got, want)
		}
	}
	if got := MarkdownCode("a`b|c\nd"); got != `aˋb\|c d` {
		t.Errorf("MarkdownCode = %q", got)
	}
}

func TestCopySanitizesDeepWithoutMutating(t *testing.T) {
	type inner struct{ Tags []string }
	type sample struct {
		Name  string
		Raw   []byte
		Map   map[string]int
		Ptr   *inner
		Count int
	}
	orig := sample{
		Name:  "a\x1b[2J",
		Raw:   []byte("keep\x1b"),
		Map:   map[string]int{"k\x07": 1},
		Ptr:   &inner{Tags: []string{"t\u202e"}},
		Count: 3,
	}
	got := Copy(orig)
	if got.Name != `a\x1b[2J` || got.Map[`k\x07`] != 1 || got.Ptr.Tags[0] != `t\u202e` || got.Count != 3 {
		t.Errorf("unexpected copy: %+v %+v", got, got.Ptr)
	}
	if string(got.Raw) != "keep\x1b" {
		t.Error("byte slices must be kept as-is")
	}
	if orig.Name != "a\x1b[2J" || orig.Ptr.Tags[0] != "t\u202e" || orig.Map["k\x07"] != 1 {
		t.Error("Copy mutated its input")
	}
}

func TestLinesKeepsNewlines(t *testing.T) {
	if got := Lines("a\x1b\nb\u009b"); got != "a\\x1b\nb\\x9b" {
		t.Errorf("Lines = %q", got)
	}
}

func TestCopyMapKeyCollisionsKeepAllEntries(t *testing.T) {
	in := map[string]int{"MIT\x1b": 1, `MIT\x1b`: 2, "Apache-2.0": 3}
	for range 20 { // map order is random; result must not be
		got := Copy(in)
		want := map[string]int{`MIT\x1b`: 1, `MIT\x1b (2)`: 2, "Apache-2.0": 3}
		if len(got) != 3 || got[`MIT\x1b`] != want[`MIT\x1b`] || got[`MIT\x1b (2)`] != want[`MIT\x1b (2)`] || got["Apache-2.0"] != 3 {
			t.Fatalf("Copy = %v, want %v", got, want)
		}
	}
}
