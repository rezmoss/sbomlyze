package convert

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// conversion keeps diff empty
func TestConvertKeepsDiffEmpty(t *testing.T) {
	inputs := []string{
		"real-syft-alpine.json", "real-syft-python.json", "real-cyclonedx-alpine.json",
		"real-cyclonedx-node.json", "real-spdx-alpine.json", "cyclonedx-before.xml",
		"tamper-demo-head.spdx.json", "realworld/infisical-after.cdx.json",
		"depth-root-after.cdx.json",
	}
	for _, in := range inputs {
		comps, info, err := sbom.ParseFileWithInfo(testdataPath(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		comps = sbom.NormalizeComponents(comps)
		for _, target := range []Format{FormatCycloneDX, FormatSPDX, FormatSyft} {
			var buf bytes.Buffer
			if err := Convert(&buf, comps, info, target); err != nil {
				t.Fatalf("%s -> %s: %v", in, target, err)
			}
			got, gotInfo, err := sbom.ParseDataWithInfo(buf.Bytes())
			if err != nil {
				t.Fatalf("%s -> %s: re-parse: %v", in, target, err)
			}
			got = sbom.NormalizeComponents(got)
			r := analysis.DiffSBOMsWithRoots(comps, got, info.Files, gotInfo.Files, info.Root, gotInfo.Root)
			r.SourceChange = analysis.SourceChangeOf(info, gotInfo) // as the CLI does
			r.OSChange = analysis.OSChangeOf(info, gotInfo)
			for field, pair := range map[string][2]string{
				"source name": {info.SourceName, gotInfo.SourceName}, "source version": {info.SourceVersion, gotInfo.SourceVersion},
				"OS name": {info.OSName, gotInfo.OSName}, "OS version": {info.OSVersion, gotInfo.OSVersion},
			} {
				if pair[0] != "" && pair[0] != pair[1] {
					t.Errorf("%s -> %s: %s %q became %q", in, target, field, pair[0], pair[1])
				}
			}
			if len(r.Added)+len(r.Removed)+len(r.Changed)+len(r.Moved) > 0 {
				t.Errorf("%s->%s: a/r/c/m=%d/%d/%d/%d first=%+v",
					in, target, len(r.Added), len(r.Removed), len(r.Changed), len(r.Moved), firstChanges(r.Changed))
			}
			if len(r.FileChanges) > 0 || len(r.FilesAdded) > 0 || len(r.OwnedFileDrift) > 0 || r.SourceChange != nil || r.OSChange != nil {
				t.Errorf("%s->%s: fc/fa/ofd=%d/%d/%d src=%v os=%v",
					in, target, len(r.FileChanges), len(r.FilesAdded), len(r.OwnedFileDrift), r.SourceChange, r.OSChange)
			}
			// only SPDX drops files, only w/o SHA1
			for _, f := range r.FilesRemoved {
				if target != FormatSPDX || slices.ContainsFunc(sortedHashes(f.Hashes), isSHA1) {
					t.Errorf("%s -> %s: file %s lost (hashes %v)", in, target, f.Path, f.Hashes)
				}
			}
		}
	}
}

func firstChanges(c []analysis.ChangedComponent) any {
	if len(c) == 0 {
		return nil
	}
	return c[0].Changes
}

// ids never collide across element types
func TestConvertIDsUniqueAcrossElementTypes(t *testing.T) {
	sha1 := "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	comps := []sbom.Component{
		{ID: "x", Name: "File-1", Version: "", OwnedFiles: []string{"/a"}},
		{ID: "y", Name: "file-1", BOMRef: "file-1"},
		{ID: "z", Name: "DOCUMENT"},
	}
	info := sbom.SBOMInfo{Files: []sbom.FileEntry{{Path: "/a", Hashes: map[string]string{"SHA1": sha1}}}}
	for _, target := range []Format{FormatSPDX, FormatSyft} {
		var buf bytes.Buffer
		if err := Convert(&buf, comps, info, target); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			SPDXID   string `json:"SPDXID"`
			Packages []struct {
				SPDXID string `json:"SPDXID"`
			} `json:"packages"`
			Files []struct {
				SPDXID string `json:"SPDXID"`
				ID     string `json:"id"`
			} `json:"files"`
			Artifacts []struct {
				ID string `json:"id"`
			} `json:"artifacts"`
		}
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		all := []string{doc.SPDXID}
		for _, p := range doc.Packages {
			all = append(all, p.SPDXID)
		}
		for _, a := range doc.Artifacts {
			all = append(all, a.ID)
		}
		for _, f := range doc.Files {
			all = append(all, f.SPDXID+f.ID)
		}
		for _, id := range all {
			if id == "" {
				continue
			}
			if seen[id] {
				t.Errorf("%s: id %q used twice", target, id)
			}
			seen[id] = true
		}
	}
}

// relative locations and commas survive SPDX (exact annotations)
func TestSPDXKeepsRelativeLocations(t *testing.T) {
	comps := []sbom.Component{{ID: "pkg:npm/foo", Name: "foo", Version: "1", PURL: "pkg:npm/foo@1",
		Locations: []string{"node_modules/foo/package.json", "/x, y/package.json"}}}
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, comps, sbom.SBOMInfo{}); err != nil {
		t.Fatal(err)
	}
	got, _, err := sbom.ParseDataWithInfo(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(slices.Sorted(slices.Values(got[0].Locations)), []string{"/x, y/package.json", "node_modules/foo/package.json"}) {
		t.Errorf("locations = %v", got[0].Locations)
	}
}

// root deps survive CDX and SPDX
func TestConvertKeepsDescribedRootDependencies(t *testing.T) {
	comps, info, err := sbom.ParseFileWithInfo(testdataPath("depth-root-after.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Root == nil {
		t.Fatal("fixture has no described root")
	}
	comps = sbom.NormalizeComponents(comps)
	for _, target := range []Format{FormatCycloneDX, FormatSPDX} {
		var buf bytes.Buffer
		if err := Convert(&buf, comps, info, target); err != nil {
			t.Fatal(err)
		}
		_, got, err := sbom.ParseDataWithInfo(buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if got.Root == nil || !slices.Equal(got.Root.Deps, info.Root.Deps) {
			t.Errorf("%s: root = %+v, want deps %v", target, got.Root, info.Root.Deps)
		}
	}
}

// source bom-ref stays unique
func TestCycloneDXSourceRefUnique(t *testing.T) {
	comps := []sbom.Component{{ID: "a", Name: "a", BOMRef: "sbomlyze:source"}}
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, comps, sbom.SBOMInfo{SourceName: "img", SourceType: "image"}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Ref string `json:"bom-ref"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Ref string `json:"bom-ref"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component.Ref == doc.Components[0].Ref {
		t.Errorf("bom-ref %q used twice", doc.Components[0].Ref)
	}
}

// distinct names get distinct LicenseRefs
func TestSPDXLicenseRefsDistinctPerName(t *testing.T) {
	comps := []sbom.Component{
		{ID: "a", Name: "a", Version: "1", Licenses: []string{"Custom/A"}},
		{ID: "b", Name: "b", Version: "1", Licenses: []string{"Custom A"}},
		{ID: "c", Name: "c", Version: "1", Licenses: []string{"MIT AND LicenseRef-Custom-A"}},
	}
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, comps, sbom.SBOMInfo{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Packages []struct {
			Name     string `json:"name"`
			Declared string `json:"licenseDeclared"`
		} `json:"packages"`
		Refs []struct {
			ID   string `json:"licenseId"`
			Name string `json:"name"`
		} `json:"hasExtractedLicensingInfos"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	declared := map[string]string{}
	for _, p := range doc.Packages {
		declared[p.Name] = p.Declared
	}
	if declared["a"] == declared["b"] || declared["a"] == "LicenseRef-Custom-A" || declared["b"] == "LicenseRef-Custom-A" {
		t.Errorf("declared=%v: shared or reserved ref", declared)
	}
	names := map[string]string{}
	for _, r := range doc.Refs {
		names[r.ID] = r.Name
	}
	if names[declared["a"]] != "Custom/A" || names[declared["b"]] != "Custom A" {
		t.Errorf("definitions = %v", names)
	}
	// each reads back as its name
	got, _, err := sbom.ParseDataWithInfo(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range sbom.NormalizeComponents(got) {
		for _, orig := range comps {
			if orig.Name == c.Name && !sbom.SameLicenses(orig.Licenses, c.Licenses) {
				t.Errorf("%s: %v read back as %v", c.Name, orig.Licenses, c.Licenses)
			}
		}
	}
}

// CDX: folded ids, no suffix
func TestCycloneDXCustomNamesInExpressionRoundTrip(t *testing.T) {
	lics := []string{"Custom/A", "Custom A", "MIT OR Apache-2.0"}
	comps := []sbom.Component{{ID: "a", Name: "a", Version: "1", Licenses: lics}}
	for _, target := range []Format{FormatCycloneDX, FormatSPDX} {
		var buf bytes.Buffer
		if err := Convert(&buf, comps, sbom.SBOMInfo{}, target); err != nil {
			t.Fatal(err)
		}
		got, _, err := sbom.ParseDataWithInfo(buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		pk := sbom.PackageComponents(sbom.NormalizeComponents(got))
		if len(pk) != 1 || !sbom.SameLicenses(pk[0].Licenses, lics) {
			t.Errorf("%s: %v -> %v (%q vs %q)", target, lics, pk[0].Licenses, sbom.LicenseTerms(lics), sbom.LicenseTerms(pk[0].Licenses))
		}
	}
}

// compound operands stay grouped
func TestLicenseExpressionGroupsCompoundOperands(t *testing.T) {
	lics := []string{"(MIT)OR(Apache-2.0)", "BSD-3-Clause"}
	comps := []sbom.Component{{ID: "a", Name: "a", Version: "1", Licenses: lics}}
	for _, target := range []Format{FormatCycloneDX, FormatSPDX} {
		var buf bytes.Buffer
		if err := Convert(&buf, comps, sbom.SBOMInfo{}, target); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(buf.Bytes(), []byte(`((MIT)OR(Apache-2.0)) AND BSD-3-Clause`)) {
			t.Errorf("%s: compound operand not grouped:\n%s", target, buf.String())
		}
	}
}
