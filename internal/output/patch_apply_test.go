package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// patchDoc: PatchDocument as plain JSON values
func patchDoc(t *testing.T, comps []sbom.Component, files []sbom.FileEntry) map[string]any {
	t.Helper()
	return roundTrip(t, PatchDocument(comps, files)).(map[string]any)
}

func roundTrip(t *testing.T, v any) any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// applyPatch: minimal RFC 6902 applier
func applyPatch(doc map[string]any, ops []map[string]any) error {
	parse := func(p string) ([]string, error) {
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("pointer %q must start with /", p)
		}
		toks := strings.Split(p[1:], "/")
		for i, tok := range toks {
			toks[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
		}
		return toks, nil
	}
	parent := func(toks []string) (map[string]any, string, error) {
		cur := doc
		for _, tok := range toks[:len(toks)-1] {
			next, ok := cur[tok].(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("missing object %q", tok)
			}
			cur = next
		}
		return cur, toks[len(toks)-1], nil
	}
	for i, op := range ops {
		path, _ := op["path"].(string)
		toks, err := parse(path)
		if err != nil {
			return err
		}
		obj, last, err := parent(toks)
		if err != nil {
			return fmt.Errorf("op %d %v: %w", i, op, err)
		}
		switch op["op"] {
		case "add":
			v, ok := op["value"]
			if !ok {
				return fmt.Errorf("op %d: add without value", i)
			}
			obj[last] = v
		case "replace":
			v, ok := op["value"]
			if _, exists := obj[last]; !ok || !exists {
				return fmt.Errorf("op %d %v: replace needs value+member", i, op)
			}
			obj[last] = v
		case "remove":
			if _, exists := obj[last]; !exists {
				return fmt.Errorf("op %d %v: remove of a missing member", i, op)
			}
			delete(obj, last)
		case "move":
			fromToks, err := parse(op["from"].(string))
			if err != nil {
				return err
			}
			fobj, flast, err := parent(fromToks)
			if err != nil {
				return fmt.Errorf("op %d %v: %w", i, op, err)
			}
			v, exists := fobj[flast]
			if !exists {
				return fmt.Errorf("op %d %v: move from a missing member", i, op)
			}
			delete(fobj, flast)
			obj[last] = v
		default:
			return fmt.Errorf("op %d: unexpected op %v", i, op["op"])
		}
	}
	return nil
}

// touched: top-level component/file keys an op mentions
func touched(ops []map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, op := range ops {
		for _, field := range []string{"path", "from"} {
			p, _ := op[field].(string)
			toks := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 3)
			if len(toks) >= 2 {
				out[toks[0]+"\x00"+strings.NewReplacer("~1", "/", "~0", "~").Replace(toks[1])] = true
			}
		}
	}
	return out
}

func checkPatch(t *testing.T, before, after string) {
	t.Helper()
	parse := func(p string) ([]sbom.Component, sbom.SBOMInfo) {
		comps, info, err := sbom.ParseFileWithInfo(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return sbom.NormalizeComponents(comps), info
	}
	c1, i1 := parse(before)
	c2, i2 := parse(after)
	checkPatchComps(t, filepath.Base(before), c1, c2, i1.Files, i2.Files)
}

// checkPatchComps: diff, patch, compare to after
func checkPatchComps(t *testing.T, name string, c1, c2 []sbom.Component, f1, f2 []sbom.FileEntry) []map[string]any {
	t.Helper()
	result := analysis.DiffSBOMs(c1, c2, f1, f2)
	data, err := json.Marshal(GenerateJSONPatch(result, c1, c2))
	if err != nil {
		t.Fatal(err)
	}
	var ops []map[string]any
	if err := json.Unmarshal(data, &ops); err != nil {
		t.Fatal(err)
	}
	if ops == nil {
		t.Fatalf("%s: patch is null, want an array", name)
	}
	if out := os.Getenv("SBOMLYZE_PATCH_DUMP"); out != "" {
		base := filepath.Join(out, strings.ReplaceAll(name, "/", "_"))
		for suffix, v := range map[string]any{".before.json": PatchDocument(c1, f1), ".after.json": PatchDocument(c2, f2), ".patch.json": ops} {
			b, _ := json.Marshal(v)
			if err := os.WriteFile(base+suffix, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	doc, want, orig := patchDoc(t, c1, f1), patchDoc(t, c2, f2), patchDoc(t, c1, f1)
	if err := applyPatch(doc, ops); err != nil {
		t.Fatalf("%s: patch does not apply: %v", name, err)
	}
	hit := touched(ops)
	for _, section := range []string{"components", "files"} {
		got, w, o := doc[section].(map[string]any), want[section].(map[string]any), orig[section].(map[string]any)
		keys := map[string]bool{}
		for _, m := range []map[string]any{got, w, o} {
			for k := range m {
				keys[k] = true
			}
		}
		for k := range keys {
			if hit[section+"\x00"+k] {
				if !reflect.DeepEqual(got[k], w[k]) {
					t.Errorf("%s: %s/%s: got %v want %v", name, section, k, got[k], w[k])
				}
				continue
			}
			// untouched keys: same presence and count
			_, inBefore := o[k]
			_, inAfter := w[k]
			if inBefore != inAfter {
				t.Errorf("%s: %s/%s: one-sided (b=%v a=%v), no op", name, section, k, inBefore, inAfter)
			} else if occurrences(got[k]) != occurrences(w[k]) {
				t.Errorf("%s: %s/%s: %d occurrences after patching, want %d", name, section, k, occurrences(got[k]), occurrences(w[k]))
			}
		}
	}
	return ops
}

// occurrences: members of a key
func occurrences(v any) int {
	if a, ok := v.([]any); ok {
		return len(a)
	}
	return 1
}

func opSet(ops []map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, op := range ops {
		out[fmt.Sprint(op["op"], " ", op["path"])] = true
		if from, ok := op["from"]; ok {
			out[fmt.Sprint(op["op"], " ", from, " -> ", op["path"])] = true
		}
	}
	return out
}

func TestJSONPatchSyntheticCases(t *testing.T) {
	lock := func(name, version string, mod func(*sbom.Component)) sbom.Component {
		c := sbom.Component{ID: "pkg:npm/" + name, Name: name, Version: version, PURL: "pkg:npm/" + name + "@" + version,
			Locations: []string{"/package-lock.json"}}
		if mod != nil {
			mod(&c)
		}
		return c
	}
	tests := []struct {
		name          string
		before, after []sbom.Component
		want          []string
	}{
		{"empty", nil, nil, nil},
		{"version change moves and replaces",
			[]sbom.Component{lock("lodash", "4.17.20", nil)}, []sbom.Component{lock("lodash", "4.17.21", nil)},
			[]string{
				"move /components/pkg:npm~1lodash@4.17.20@~1package-lock.json -> /components/pkg:npm~1lodash@4.17.21@~1package-lock.json",
				"replace /components/pkg:npm~1lodash@4.17.21@~1package-lock.json/version",
				"replace /components/pkg:npm~1lodash@4.17.21@~1package-lock.json/purl",
			}},
		{"license change in place",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Licenses = []string{"MIT"} })},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Licenses = []string{"GPL-3.0-only"} })},
			[]string{"replace /components/pkg:npm~1a@1@~1package-lock.json/licenses"}},
		{"hash appears and changes",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Hashes = map[string]string{"SHA-256": "aa"} })},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Hashes = map[string]string{"SHA-256": "bb"} })},
			[]string{"replace /components/pkg:npm~1a@1@~1package-lock.json/hashes"}},
		{"supplier changes exactly",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Supplier = "Acme"; c.Licenses = []string{"MIT"} })},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Supplier = "Mallory"; c.Licenses = []string{"MIT"} })},
			[]string{"replace /components/pkg:npm~1a@1@~1package-lock.json/supplier"}},
		{"move with metadata change once",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/old/package-lock.json"}; c.Supplier = "Acme" })},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/new/package-lock.json"}; c.Supplier = "Mallory" })},
			[]string{
				"move /components/pkg:npm~1a@1@~1old~1package-lock.json -> /components/pkg:npm~1a@1@~1new~1package-lock.json",
				"replace /components/pkg:npm~1a@1@~1new~1package-lock.json/supplier",
				"replace /components/pkg:npm~1a@1@~1new~1package-lock.json/locations",
			}},
		{"nested npm copies: whole group",
			[]sbom.Component{lock("debug", "4.4.0", nil), lock("debug", "4.4.0", func(c *sbom.Component) { c.BOMRef = "b2" })},
			[]sbom.Component{lock("debug", "4.4.0", nil)},
			[]string{"replace /components/pkg:npm~1debug@4.4.0@~1package-lock.json"}},
		{"added and removed",
			[]sbom.Component{lock("old", "1", nil)}, []sbom.Component{lock("new", "1", nil)},
			[]string{"remove /components/pkg:npm~1old@1@~1package-lock.json", "add /components/pkg:npm~1new@1@~1package-lock.json"}},
		{"location gained without a reported change",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil })},
			[]sbom.Component{lock("a", "1", nil)},
			[]string{
				"move /components/pkg:npm~1a@1 -> /components/pkg:npm~1a@1@~1package-lock.json",
				"add /components/pkg:npm~1a@1@~1package-lock.json/locations",
			}},
		{"location lost without a reported change",
			[]sbom.Component{lock("a", "1", nil)},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil })},
			[]string{
				"move /components/pkg:npm~1a@1@~1package-lock.json -> /components/pkg:npm~1a@1",
				"remove /components/pkg:npm~1a@1/locations",
			}},
		{"shared unlocated group shrinks",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil }), lock("a", "1", func(c *sbom.Component) { c.Locations = nil; c.BOMRef = "2" })},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil }), lock("a", "1", nil)},
			[]string{"replace /components/pkg:npm~1a@1"}},
		{"shared unlocated group grows",
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil }), lock("a", "1", nil)},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Locations = nil }), lock("a", "1", func(c *sbom.Component) { c.Locations = nil; c.BOMRef = "2" })},
			[]string{"replace /components/pkg:npm~1a@1"}},
		{"dependency-only change",
			[]sbom.Component{lock("a", "1", nil), lock("b", "1", nil)},
			[]sbom.Component{lock("a", "1", func(c *sbom.Component) { c.Dependencies = []string{"pkg:npm/b"} }), lock("b", "1", nil)},
			[]string{"add /components/pkg:npm~1a@1@~1package-lock.json/dependencies"}},
		{"dependency change hidden by ID-level union",
			[]sbom.Component{
				lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/x/package-lock.json"}; c.Dependencies = []string{"pkg:npm/b"} }),
				lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/y/package-lock.json"}; c.Dependencies = []string{"pkg:npm/b"} }),
				lock("b", "1", nil)},
			[]sbom.Component{
				lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/x/package-lock.json"}; c.Dependencies = []string{"pkg:npm/b"} }),
				lock("a", "1", func(c *sbom.Component) { c.Locations = []string{"/y/package-lock.json"} }),
				lock("b", "1", nil)},
			[]string{"remove /components/pkg:npm~1a@1@~1y~1package-lock.json/dependencies"}},
		{"dependency lists swapped within one key",
			[]sbom.Component{
				lock("a", "1", func(c *sbom.Component) { c.BOMRef = "r1"; c.Dependencies = []string{"pkg:npm/b"} }),
				lock("a", "1", func(c *sbom.Component) { c.BOMRef = "r2" }),
				lock("b", "1", nil)},
			[]sbom.Component{
				lock("a", "1", func(c *sbom.Component) { c.BOMRef = "r1" }),
				lock("a", "1", func(c *sbom.Component) { c.BOMRef = "r2"; c.Dependencies = []string{"pkg:npm/b"} }),
				lock("b", "1", nil)},
			[]string{"replace /components/pkg:npm~1a@1@~1package-lock.json"}},
		{"cyclonedx file entry",
			[]sbom.Component{{ID: "file:/go.mod", Name: "/go.mod", Type: "file", Hashes: map[string]string{"SHA-256": "aa"}}},
			[]sbom.Component{{ID: "file:/go.mod", Name: "/go.mod", Type: "file", Hashes: map[string]string{"SHA-256": "bb"}}},
			[]string{"replace /files/~1go.mod/hashes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ops := checkPatchComps(t, tt.name, tt.before, tt.after, nil, nil)
			got := opSet(ops)
			for _, w := range tt.want {
				if !got[w] {
					t.Errorf("missing %q; got %v", w, got)
				}
			}
			if tt.want == nil && len(ops) != 0 {
				t.Errorf("want no ops, got %v", ops)
			}
		})
	}
}

func TestJSONPatchAppliesToRealSBOMs(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	pairs := [][2]string{
		{"cyclonedx-before.json", "cyclonedx-after.json"},
		{"cyclonedx-before.json", "cyclonedx-integrity-drift.json"},
		{"tamper-demo-base.spdx.json", "tamper-demo-head.spdx.json"},
		{"repro1-before.cdx.json", "repro1-after.cdx.json"},
		{"repro2-before.cdx.json", "repro2-after.cdx.json"},
		{"repro3-before.cdx.json", "repro3-after.cdx.json"},
	}
	for _, name := range []string{"cfn-lint", "codeql", "infisical", "prowler", "syft", "zizmor"} {
		pairs = append(pairs, [2]string{"realworld/" + name + "-before.cdx.json", "realworld/" + name + "-after.cdx.json"})
	}
	for _, p := range pairs {
		t.Run(p[0], func(t *testing.T) {
			checkPatch(t, filepath.Join(root, p[0]), filepath.Join(root, p[1]))
		})
	}
	// SBOMLYZE_PATCH_PAIRS="before.json:after.json,..." checks more pairs
	for _, pair := range strings.Split(os.Getenv("SBOMLYZE_PATCH_PAIRS"), ",") {
		if b, a, ok := strings.Cut(pair, ":"); ok {
			t.Run(filepath.Base(b), func(t *testing.T) { checkPatch(t, b, a) })
		}
	}
}

func TestPatchPointerEscaping(t *testing.T) {
	if got := pointer("components", "pkg:npm/@scope/a~b@1@/x/package-lock.json"); got != "/components/pkg:npm~1@scope~1a~0b@1@~1x~1package-lock.json" {
		t.Errorf("pointer = %q", got)
	}
}
