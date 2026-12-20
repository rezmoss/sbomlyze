package output

import (
	"net/url"
	"path"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestSARIFArtifactLocation(t *testing.T) {
	tests := []struct {
		path, uri, base string
	}{
		{"build/sbom.cdx.json", "build/sbom.cdx.json", "%SRCROOT%"},
		{"./build/sbom.cdx.json", "build/sbom.cdx.json", "%SRCROOT%"},
		{"my sbom.json", "my%20sbom.json", "%SRCROOT%"},
		{"a#b?.json", "a%23b%3F.json", "%SRCROOT%"},
		{"c:d.json", "./c:d.json", "%SRCROOT%"},
		{".//sbom.json", "sbom.json", "%SRCROOT%"},
		{"build//out/./sbom.json", "build/out/sbom.json", "%SRCROOT%"},
		{"/home/runner/work/r/r/sbom 1.json", "file:///home/runner/work/r/r/sbom%201.json", ""},
	}
	for _, tt := range tests {
		got := sarifArtifactLocation(tt.path)
		if got.URI != tt.uri || got.URIBaseID != tt.base {
			t.Errorf("%q: got %q/%q, want %q/%q", tt.path, got.URI, got.URIBaseID, tt.uri, tt.base)
		}
		// URI ref must resolve back to path
		u, err := url.Parse(got.URI)
		if err != nil {
			t.Errorf("%q: %v", got.URI, err)
			continue
		}
		if path.Clean(u.Path) != path.Clean(tt.path) {
			t.Errorf("%q: decodes to path %q, want %q", got.URI, u.Path, tt.path)
		}
	}
}

func TestSARIFRulesHaveGitHubRequiredText(t *testing.T) {
	for _, r := range SARIFRules() {
		if r.ShortDescription.Text == "" || r.FullDescription == nil || r.FullDescription.Text == "" || r.Help == nil || r.Help.Text == "" {
			t.Errorf("rule %s: GitHub needs short/full desc + help", r.ID)
		}
		for _, s := range []string{r.ShortDescription.Text, r.FullDescription.Text, r.Help.Text} {
			if len(s) > 1024 {
				t.Errorf("rule %s: text over GitHub's 1024-character limit", r.ID)
			}
		}
	}
}

func TestSARIFStdinHasNoFileLocation(t *testing.T) {
	result := analysis.DiffResult{Added: []sbom.Component{{ID: "pkg:npm/a", Name: "a", Version: "1"}}}
	for _, r := range GenerateSARIF(result, nil, "-").Runs[0].Results {
		if len(r.Locations) != 0 {
			t.Errorf("stdin input got locations %+v", r.Locations)
		}
	}
	for _, r := range GenerateSARIF(result, nil, "after.json").Runs[0].Results {
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "after.json" {
			t.Errorf("file input locations %+v", r.Locations)
		}
	}
}
