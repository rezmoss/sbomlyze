package convert

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// splitInventory: pkgs and file inventory
func splitInventory(comps []sbom.Component, files []sbom.FileEntry) ([]sbom.Component, []sbom.FileEntry) {
	_, inventory, _ := analysis.DiffInputs(comps, files)
	pkgs := make([]sbom.Component, 0, len(comps))
	for _, c := range comps {
		if c.Type != "file" {
			pkgs = append(pkgs, c)
		}
	}
	return pkgs, inventory
}

// fileComponents: the inventory as CycloneDX-style file components
func fileComponents(inventory []sbom.FileEntry) []sbom.Component {
	out := make([]sbom.Component, 0, len(inventory))
	for _, f := range inventory {
		out = append(out, sbom.Component{ID: "file:" + f.Path, Name: f.Path, Type: "file", Hashes: f.Hashes, BOMRef: "file:" + f.Path})
	}
	return out
}

// sortedHashes: hash algorithm names in a stable order
func sortedHashes(h map[string]string) []string {
	return slices.Sorted(maps.Keys(h))
}

// idAllocator: doc-wide unique ids
type idAllocator struct {
	used map[string]bool
	next map[string]int // next suffix to try per base
}

func newIDAllocator(reserved ...string) *idAllocator {
	a := &idAllocator{used: map[string]bool{}, next: map[string]int{}}
	for _, r := range reserved {
		a.used[r] = true
	}
	return a
}

func (a *idAllocator) take(base string) string {
	id := base
	if a.used[id] {
		n := max(a.next[base], 2)
		for id = fmt.Sprintf("%s-%d", base, n); a.used[id]; id = fmt.Sprintf("%s-%d", base, n) {
			n++
		}
		a.next[base] = n + 1
	}
	a.used[id] = true
	return id
}

// fileIDs: ids per entry, first per path
func fileIDs(inventory []sbom.FileEntry, prefix string, ids *idAllocator) ([]string, map[string]string) {
	out := make([]string, len(inventory))
	byPath := make(map[string]string, len(inventory))
	for i, f := range inventory {
		out[i] = ids.take(fmt.Sprintf("%s%d", prefix, i+1))
		if _, ok := byPath[f.Path]; !ok {
			byPath[f.Path] = out[i]
		}
	}
	return out, byPath
}

// isSHA1 reports a SHA-1 algorithm name
func isSHA1(algo string) bool {
	return strings.EqualFold(strings.ReplaceAll(algo, "-", ""), "SHA1")
}

// orderedLocations: matched loc first
func orderedLocations(c sbom.Component) (locs []string, primary string) {
	primary = analysis.OccurrenceLocation(c)
	if primary == "" {
		return c.Locations, ""
	}
	locs = append(locs, primary)
	for _, l := range c.Locations {
		if l != primary {
			locs = append(locs, l)
		}
	}
	return locs, primary
}
