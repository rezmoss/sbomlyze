package analysis

import (
	"testing"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func chain() []sbom.Component {
	return []sbom.Component{
		{ID: "pkg:npm/express", Name: "express", Version: "1", Dependencies: []string{"pkg:npm/lodash"}},
		{ID: "pkg:npm/lodash", Name: "lodash", Version: "1", Dependencies: []string{"pkg:npm/underscore"}},
		{ID: "pkg:npm/underscore", Name: "underscore", Version: "1"},
	}
}

// Trivy root ref changes per scan
func TestDescribedRootsAlignAcrossScans(t *testing.T) {
	before := &sbom.DescribedRoot{ID: "ref:3f1c-uuid-1", Deps: []string{"pkg:npm/express"}}
	after := &sbom.DescribedRoot{ID: "ref:9a2b-uuid-2", Deps: []string{"pkg:npm/express"}}
	r := DiffSBOMsWithRoots(chain(), chain(), nil, nil, before, after)
	if r.Dependencies != nil && (len(r.Dependencies.TransitiveNew) > 0 || len(r.Dependencies.TransitiveLost) > 0) {
		t.Errorf("unchanged graph with a new root ref: %+v", r.Dependencies)
	}
}

// root on one side only: ignored
func TestDescribedRootOnOneSideIgnored(t *testing.T) {
	root := &sbom.DescribedRoot{ID: "pkg:npm/app", Deps: []string{"pkg:npm/express"}}
	for _, roots := range [][2]*sbom.DescribedRoot{{root, nil}, {nil, root}} {
		r := DiffSBOMsWithRoots(chain(), chain(), nil, nil, roots[0], roots[1])
		if r.Dependencies != nil && (len(r.Dependencies.TransitiveNew) > 0 || len(r.Dependencies.TransitiveLost) > 0) {
			t.Errorf("roots %v: %+v", roots, r.Dependencies)
		}
	}
}
