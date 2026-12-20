package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestTUIEscapesSBOMControlSequences(t *testing.T) {
	osc52 := "\x1b]52;c;ZXZpbA==\x07"
	comps := []sbom.Component{{
		ID: "x", Name: "evil" + osc52, Version: "1\u009b2J", Licenses: []string{"MIT" + osc52},
		RawJSON: json.RawMessage(`{"name":"evil\u001b]52;c;ZXZpbA==\u0007","note":"c1 ` + "\u009b" + `2J"}`),
	}}
	info := sbom.SBOMInfo{SourceName: "img" + osc52}
	m := NewModel(comps, analysis.ComputeStats(comps), info, nil)

	for name, out := range map[string]string{
		"detail": m.renderComponentDetail(m.components[0]),
		"json":   m.renderComponentJSON(m.components[0]),
		"header": m.sbomInfo.SourceName,
	} {
		if strings.Contains(out, "\x1b]52") {
			t.Errorf("%s view emits OSC 52: %q", name, out)
		}
		if strings.Contains(out, "\u009b") {
			t.Errorf("%s view emits raw C1 CSI: %q", name, out)
		}
	}
	if string(m.components[0].RawJSON) != string(comps[0].RawJSON) {
		t.Error("RawJSON must stay original for export")
	}
}

func TestSuggestedExportNameStaysInWorkingDir(t *testing.T) {
	cases := map[string]string{
		`..\..\Users\me\config.json`: `_.._Users_me_config.json`,
		"../../etc/passwd":           "_.._etc_passwd",
		"C:\\Windows\\x":             "C__Windows_x",
		"@scope/pkg:1.0":             "_scope_pkg_1.0",
		"..":                         "component",
		"":                           "component",
		"lodash":                     "lodash",
	}
	for in, want := range cases {
		got := suggestedExportName(in)
		if got != want {
			t.Errorf("suggestedExportName(%q) = %q, want %q", in, got, want)
		}
		if strings.ContainsAny(got, `/\:`) || strings.HasPrefix(got, ".") {
			t.Errorf("suggestedExportName(%q) = %q is not a plain file name", in, got)
		}
	}
}

func TestTUIShowsParseWarnings(t *testing.T) {
	comps := []sbom.Component{{ID: "a", Name: "a"}}
	m := NewModel(comps, analysis.ComputeStats(comps), sbom.SBOMInfo{}, []string{"skipped 1 malformed artifact(s)"})
	if h := m.renderHeader(); !strings.Contains(h, "incomplete: 1 parse warning") {
		t.Errorf("header lacks incomplete notice: %q", h)
	}
	if h := NewModel(comps, analysis.ComputeStats(comps), sbom.SBOMInfo{}, nil).renderHeader(); strings.Contains(h, "incomplete") {
		t.Errorf("no warnings, no notice: %q", h)
	}
}

// export writes parsed data, not escaped copy
func TestTUIExportKeepsOriginalText(t *testing.T) {
	comps := []sbom.Component{
		{ID: "b", Name: "zeta", Supplier: "Other"},
		{ID: "a", Name: "alpha\x1b", Supplier: "Acme\nInc"}, // XML input: no RawJSON
	}
	m := NewModel(comps, analysis.ComputeStats(comps), sbom.SBOMInfo{}, nil)
	m.searchQuery = "alpha"
	m.applyFilters()
	items := m.list.Items()
	if len(items) != 1 {
		t.Fatalf("filter: got %d items", len(items))
	}
	item := items[0].(ComponentItem)
	if item.original.ID != item.component.ID || item.original.Supplier != "Acme\nInc" {
		t.Fatalf("original misaligned or sanitized: %+v", item.original)
	}
	m.exportComp = item.original
	path := filepath.Join(t.TempDir(), "out.json")
	if err := m.exportJSON(path); err != nil {
		t.Fatal(err)
	}
	var got sbom.Component
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Supplier != "Acme\nInc" || got.Name != "alpha\x1b" {
		t.Errorf("export changed the data: supplier %q name %q", got.Supplier, got.Name)
	}
}

func TestTUIExportDoesNotOverwrite(t *testing.T) {
	m := NewModel(nil, analysis.Stats{}, sbom.SBOMInfo{}, nil)
	m.exportComp = sbom.Component{ID: "a", Name: "a"}
	path := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.exportJSON(path); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v, want already exists", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "keep" {
		t.Errorf("existing file overwritten: %q", data)
	}
}
