package convert

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// suffixes continue per base instead of restarting at 2
func TestIDAllocatorSuffixes(t *testing.T) {
	a := newIDAllocator("x-2")
	got := []string{a.take("x"), a.take("x"), a.take("x"), a.take("y")}
	want := []string{"x", "x-3", "x-4", "y"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ids = %v, want %v", got, want)
		}
	}
}

// SPDX keeps a file only with a valid 40-hex SHA1
func TestSPDXSkipsInvalidSHA1Files(t *testing.T) {
	good := strings.Repeat("a", 40)
	info := sbom.SBOMInfo{Files: []sbom.FileEntry{
		{Path: "/ok", Hashes: map[string]string{"SHA1": good}},
		{Path: "/short", Hashes: map[string]string{"SHA1": "abc"}},
		{Path: "/empty", Hashes: map[string]string{"SHA1": ""}},
	}}
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, nil, info); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Files []struct {
			Name string `json:"fileName"`
		} `json:"files"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Files) != 1 || doc.Files[0].Name != "./ok" {
		t.Errorf("files = %+v, want only ./ok", doc.Files)
	}
}

// a declared leaf root (no deps) survives CDX and SPDX
func TestConvertKeepsEmptyDescribedRoot(t *testing.T) {
	comps := []sbom.Component{{ID: "pkg:npm/a", Name: "a", Version: "1", PURL: "pkg:npm/a@1"}}
	info := sbom.SBOMInfo{SourceName: "app", SourceType: "application", Root: &sbom.DescribedRoot{ID: "pkg:npm/app"}}
	for _, target := range []Format{FormatCycloneDX, FormatSPDX} {
		var buf bytes.Buffer
		if err := Convert(&buf, comps, info, target); err != nil {
			t.Fatal(err)
		}
		_, got, err := sbom.ParseDataWithInfo(buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if got.Root == nil || len(got.Root.Deps) != 0 {
			t.Errorf("%s: root = %+v, want declared, no deps", target, got.Root)
		}
	}
}
