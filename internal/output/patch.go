package output

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// JSONPatchOp is a JSON Patch operation (RFC 6902).
type JSONPatchOp struct {
	Op    string      `json:"op"`
	From  string      `json:"from,omitempty"`
	Path  string      `json:"path"`
	Value interface{} `json:"value,omitempty"`
}

// PatchKey: <id>@<version>[@<location>], occurrence-only
func PatchKey(c sbom.Component) string {
	key := c.ID + "@" + c.Version
	if loc := analysis.OccurrenceLocation(c); loc != "" {
		key += "@" + loc
	}
	return key
}

// PatchDocument: doc a GenerateJSONPatch patch applies to
func PatchDocument(comps []sbom.Component, files []sbom.FileEntry) map[string]any {
	pkgs, inventory, _ := analysis.DiffInputs(comps, files)
	c := map[string]any{}
	for k, group := range groupByKey(pkgs) {
		c[k] = groupValue(group)
	}
	f := map[string]any{}
	for _, e := range inventory {
		f[e.Path] = fileValue{Hashes: e.Hashes}
	}
	return map[string]any{"components": c, "files": f}
}

func groupByKey(comps []sbom.Component) map[string][]sbom.Component {
	out := map[string][]sbom.Component{}
	for _, c := range comps {
		k := PatchKey(c)
		out[k] = append(out[k], c)
	}
	return out
}

// groupDeps: each occurrence's deps as JSON, sorted
func groupDeps(group []sbom.Component) []string {
	out := make([]string, len(group))
	for i, c := range group {
		out[i] = string(mustJSON(c.Dependencies))
	}
	slices.Sort(out)
	return out
}

// groupValue: occurrence, or sorted array
func groupValue(group []sbom.Component) json.RawMessage {
	if len(group) == 1 {
		return mustJSON(group[0])
	}
	items := make([]json.RawMessage, len(group))
	for i, c := range group {
		items[i] = mustJSON(c)
	}
	slices.SortFunc(items, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
	return mustJSON(items)
}

func mustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // components and maps of strings always encode
	}
	return data
}

// pointer: RFC 6901 escaped JSON Pointer
func pointer(tokens ...string) string {
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	var b strings.Builder
	for _, t := range tokens {
		b.WriteByte('/')
		b.WriteString(esc.Replace(t))
	}
	return b.String()
}

// GenerateJSONPatch: RFC 6902 ops, before to after doc
func GenerateJSONPatch(result analysis.DiffResult, before, after []sbom.Component) []JSONPatchOp {
	bPkgs, _, _ := analysis.DiffInputs(before, nil)
	aPkgs, _, _ := analysis.DiffInputs(after, nil)
	bGroups, aGroups := groupByKey(bPkgs), groupByKey(aPkgs)

	type pair struct{ b, a sbom.Component }
	var pairs []pair
	for _, m := range result.Moved {
		pairs = append(pairs, pair{m.Before, m.After})
	}
	for _, c := range result.Changed {
		pairs = append(pairs, pair{c.Before, c.After})
	}

	affected := map[string]bool{}
	for _, c := range result.Removed {
		affected[PatchKey(c)] = true
	}
	for _, c := range result.Added {
		affected[PatchKey(c)] = true
	}
	// single on both ends, free target: fine-grained
	fine := map[string]bool{}
	var transforms []pair
	seen := map[[2]string]bool{}
	for _, p := range pairs {
		kb, ka := PatchKey(p.b), PatchKey(p.a)
		affected[kb], affected[ka] = true, true
		if seen[[2]string{kb, ka}] {
			continue // moved+changed pair, handle once
		}
		seen[[2]string{kb, ka}] = true
		single := len(bGroups[kb]) == 1 && len(aGroups[ka]) == 1
		free := kb == ka || (len(aGroups[kb]) == 0 && len(bGroups[ka]) == 0)
		if single && free && !fine[kb] && !fine[ka] {
			fine[kb], fine[ka] = true, true
			transforms = append(transforms, p)
		}
	}

	// one-side keys w/o reported change: move or add/remove
	type idv struct{ id, version string }
	leftB, leftA := map[idv][]string{}, map[idv][]string{}
	for k, g := range bGroups {
		if !affected[k] && len(aGroups[k]) == 0 {
			leftB[idv{g[0].ID, g[0].Version}] = append(leftB[idv{g[0].ID, g[0].Version}], k)
		}
	}
	for k, g := range aGroups {
		if !affected[k] && len(bGroups[k]) == 0 {
			leftA[idv{g[0].ID, g[0].Version}] = append(leftA[idv{g[0].ID, g[0].Version}], k)
		}
	}
	for base, bks := range leftB {
		aks := leftA[base]
		if len(bks) == 1 && len(aks) == 1 && len(bGroups[bks[0]]) == 1 && len(aGroups[aks[0]]) == 1 {
			fine[bks[0]], fine[aks[0]] = true, true
			transforms = append(transforms, pair{bGroups[bks[0]][0], aGroups[aks[0]][0]})
		}
		for _, k := range bks {
			affected[k] = true
		}
	}
	for _, aks := range leftA {
		for _, k := range aks {
			affected[k] = true
		}
	}
	// dep-only changes per occurrence (not in Changed; ID-level graph may hide)
	for _, k := range slices.Sorted(maps.Keys(bGroups)) {
		bg, ag := bGroups[k], aGroups[k]
		if affected[k] || len(ag) == 0 {
			continue
		}
		single := len(bg) == 1 && len(ag) == 1
		if single && slices.Equal(groupDeps(bg), groupDeps(ag)) ||
			!single && bytes.Equal(groupValue(bg), groupValue(ag)) { // multi: deps tied to occurrence
			continue
		}
		affected[k] = true
		if single {
			fine[k] = true
			transforms = append(transforms, pair{bg[0], ag[0]})
		}
	}
	// shared key, occurrence count changed: replace whole
	for k, bg := range bGroups {
		if ag, ok := aGroups[k]; ok && len(ag) != len(bg) {
			affected[k] = true
		}
	}
	slices.SortFunc(transforms, func(x, y pair) int { return strings.Compare(PatchKey(x.b), PatchKey(y.b)) })

	ops := []JSONPatchOp{} // an empty diff is [], not null
	keys := slices.Sorted(maps.Keys(affected))
	var replaces, adds []JSONPatchOp
	for _, k := range keys {
		if fine[k] {
			continue
		}
		bg, ag := bGroups[k], aGroups[k]
		path := pointer("components", k)
		switch {
		case len(bg) > 0 && len(ag) == 0:
			ops = append(ops, JSONPatchOp{Op: "remove", Path: path})
		case len(bg) == 0 && len(ag) > 0:
			adds = append(adds, JSONPatchOp{Op: "add", Path: path, Value: groupValue(ag)})
		case len(bg) > 0 && !bytes.Equal(groupValue(bg), groupValue(ag)):
			replaces = append(replaces, JSONPatchOp{Op: "replace", Path: path, Value: groupValue(ag)})
		}
	}
	for _, f := range result.FilesRemoved {
		if !f.Copy {
			ops = append(ops, JSONPatchOp{Op: "remove", Path: pointer("files", f.Path)})
		}
	}
	for _, p := range transforms {
		kb, ka := PatchKey(p.b), PatchKey(p.a)
		if kb != ka {
			ops = append(ops, JSONPatchOp{Op: "move", From: pointer("components", kb), Path: pointer("components", ka)})
		}
		ops = append(ops, memberOps(pointer("components", ka), p.b, p.a)...)
	}
	ops = append(ops, replaces...)
	ops = append(ops, adds...)
	for _, f := range result.FilesAdded {
		if !f.Copy {
			ops = append(ops, JSONPatchOp{Op: "add", Path: pointer("files", f.Path), Value: fileValue{Hashes: f.Hashes}})
		}
	}
	for _, f := range result.FileChanges {
		ops = append(ops, memberOps(pointer("files", f.Path), fileValue{Hashes: f.HashesBefore}, fileValue{Hashes: f.HashesAfter})...)
	}
	return ops
}

type fileValue struct {
	Hashes map[string]string `json:"hashes,omitempty"`
}

// memberOps: add/remove/replace per top-level member
func memberOps(path string, before, after any) []JSONPatchOp {
	b, a := members(before), members(after)
	var ops []JSONPatchOp
	for _, k := range slices.Sorted(maps.Keys(b)) {
		if _, ok := a[k]; !ok {
			ops = append(ops, JSONPatchOp{Op: "remove", Path: path + pointer(k)})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(a)) {
		bv, ok := b[k]
		switch {
		case !ok:
			ops = append(ops, JSONPatchOp{Op: "add", Path: path + pointer(k), Value: a[k]})
		case !bytes.Equal(bv, a[k]):
			ops = append(ops, JSONPatchOp{Op: "replace", Path: path + pointer(k), Value: a[k]})
		}
	}
	return ops
}

func members(v any) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(mustJSON(v), &m); err != nil {
		return nil
	}
	return m
}
