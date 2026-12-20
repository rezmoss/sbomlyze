// Package textsafe escapes control chars in untrusted text.
package textsafe

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

// Terminal escapes control/bidi chars as \xNN or \uNNNN.
func Terminal(s string) string {
	if !needsEscape(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if !unsafeRune(r) {
			b.WriteRune(r)
			continue
		}
		switch {
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func needsEscape(s string) bool {
	for _, r := range s {
		if unsafeRune(r) {
			return true
		}
	}
	return false
}

func unsafeRune(r rune) bool {
	if r == '\t' {
		return false
	}
	// Cf = bidi overrides, zero-width chars
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// Args runs string-like args through Terminal.
func Args(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case string:
			out[i] = Terminal(v)
		case []string:
			sanitized := make([]string, len(v))
			for j := range v {
				sanitized[j] = Terminal(v[j])
			}
			out[i] = sanitized
		case error:
			out[i] = Terminal(v.Error())
		case fmt.Stringer:
			out[i] = Terminal(v.String())
		default:
			out[i] = a
		}
	}
	return out
}

// Printf with sanitized args; format is trusted
func Printf(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stdout, format, Args(args)...)
}

// Fprintf with sanitized args; format is trusted
func Fprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, Args(args)...)
}

// Markdown escapes inline GFM text, mentions, autolinks.
func Markdown(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unsafeRune(r):
			continue
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		case r == '@' || r == '#':
			// ZWSP breaks GitHub mention/ref linking
			b.WriteRune(r)
			b.WriteRune('\u200b')
		case strings.ContainsRune("\\`*_{}[]()|~$", r),
			r == ':' && strings.HasPrefix(s[i+1:], "//"): // stops https:// autolinks
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '.' && i >= 3 && strings.EqualFold(s[i-3:i], "www"):
			b.WriteString(`\.`) // stops www. autolinks
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// MarkdownCode makes s safe in table code span.
func MarkdownCode(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '`':
			b.WriteRune('ˋ')
		case r == '|':
			b.WriteString(`\|`)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unsafeRune(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return " "
	}
	return b.String()
}
