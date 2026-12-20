package sbom

import (
	"slices"
	"strings"
	"testing"
)

// Shapes taken from Trivy 0.77 SPDX 2.3 output.
const trivyStyleSPDX = `{
  "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
  "name": "img", "documentNamespace": "http://example.com/img",
  "creationInfo": {"created": "2026-12-20T16:11:02Z", "creators": ["Organization: Ex <ops@example.com>", "Tool: trivy-0.77.0"]},
  "packages": [
    {"name": "/in.tar", "SPDXID": "SPDXRef-ContainerImage-1", "downloadLocation": "NONE", "primaryPackagePurpose": "CONTAINER"},
    {"name": "alpine", "versionInfo": "3.21.10", "SPDXID": "SPDXRef-OperatingSystem-1", "downloadLocation": "NONE", "primaryPackagePurpose": "OPERATING-SYSTEM"},
    {"name": "busybox", "versionInfo": "1.37.0-r1", "SPDXID": "SPDXRef-Package-1", "downloadLocation": "NONE",
     "supplier": "Organization: Natanael Copa <ncopa@alpinelinux.org>",
     "licenseConcluded": "GPL-2.0-only AND LicenseRef-12c6 AND LicenseRef-AND AND LicenseRef-w1",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/busybox@1.37.0-r1"}],
     "primaryPackagePurpose": "LIBRARY"}
  ],
  "hasExtractedLicensingInfos": [
    {"licenseId": "LicenseRef-12c6", "name": "verbatim", "extractedText": "x"},
    {"licenseId": "LicenseRef-AND", "name": "AND", "extractedText": "x"},
    {"licenseId": "LicenseRef-w1", "name": "GPL-3.0-or-later WITH Bison-exception-2.2", "extractedText": "x"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-ContainerImage-1", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-ContainerImage-1", "relatedSpdxElement": "SPDXRef-OperatingSystem-1", "relationshipType": "CONTAINS"},
    {"spdxElementId": "SPDXRef-OperatingSystem-1", "relatedSpdxElement": "SPDXRef-Package-1", "relationshipType": "CONTAINS"}
  ]
}`

func TestSPDXTrivyShapes(t *testing.T) {
	comps, info, err := parseSPDXData([]byte(trivyStyleSPDX))
	if err != nil {
		t.Fatal(err)
	}
	if info.SourceName != "/in.tar" || info.SourceType != "image" {
		t.Errorf("source = %q/%q: CONTAINER root not recognized", info.SourceName, info.SourceType)
	}
	if info.OSName != "alpine" || info.OSVersion != "3.21.10" {
		t.Errorf("os = %q %q", info.OSName, info.OSVersion)
	}
	if info.SBOMAuthor != "Ex <ops@example.com>" {
		t.Errorf("author = %q: JSON escapes not decoded", info.SBOMAuthor)
	}
	pkgs := PackageComponents(comps)
	if len(pkgs) != 1 {
		t.Fatalf("packages = %+v, want busybox only", pkgs)
	}
	b := pkgs[0]
	if b.Supplier != "Natanael Copa <ncopa@alpinelinux.org>" {
		t.Errorf("supplier = %q", b.Supplier)
	}
	want := "GPL-2.0-only AND LicenseRef-verbatim AND LicenseRef-AND AND (GPL-3.0-or-later WITH Bison-exception-2.2)"
	if len(b.Licenses) != 1 || b.Licenses[0] != want {
		t.Errorf("licenses = %q, want %q", b.Licenses, want)
	}
	// expression-valued refs nest inside conjunctions and still flatten
	nested, _, err := parseSPDXData([]byte(strings.Replace(trivyStyleSPDX,
		`"name": "GPL-3.0-or-later WITH Bison-exception-2.2"`, `"name": "MIT AND ISC"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := LicenseTerms(PackageComponents(nested)[0].Licenses); !slices.Contains(got, "mit") || !slices.Contains(got, "isc") {
		t.Errorf("nested terms=%q, want mit+isc", got)
	}
	// invalid exception: name read, id kept
	invalid, _, err := parseSPDXData([]byte(strings.Replace(trivyStyleSPDX,
		`"name": "GPL-3.0-or-later WITH Bison-exception-2.2"`, `"name": "GPL-3.0-or-later WITH Bison-exception"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c := PackageComponents(invalid)[0]; !strings.HasSuffix(c.Licenses[0], "AND (GPL-3.0-or-later WITH Bison-exception)") ||
		len(c.LicensesAsWritten) != 1 || !strings.HasSuffix(c.LicensesAsWritten[0], "LicenseRef-w1") {
		t.Errorf("licenses = %q, as written %q", c.Licenses, c.LicensesAsWritten)
	}
	// same licenses as CDX list match
	cdx := []string{"GPL-2.0-only", "verbatim", "AND", "GPL-3.0-or-later WITH Bison-exception-2.2"}
	if !SameLicenses(b.Licenses, cdx) {
		t.Errorf("LicenseTerms differ: %q vs %q", LicenseTerms(b.Licenses), LicenseTerms(cdx))
	}
}

func TestLicenseTermsTopLevelAnd(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"A AND B", []string{"a", "b"}},
		{"A AND (B WITH C)", []string{"a", "b WITH c"}},
		{"(A AND B)", []string{"a", "b"}},
		{"A AND (B OR C)", []string{"a", "b OR c"}},
		{"A AND B OR C", []string{"a AND b OR c"}}, // top-level OR: one term
		{"A AND (B AND C)", []string{"a", "b", "c"}},
		{"(A AND B) AND (C AND (D AND E))", []string{"a", "b", "c", "d", "e"}},
		{"A AND ((B OR C))", []string{"a", "b OR c"}},
		{"AND", []string{"and"}},     // a license named AND
		{"A AND", []string{"A AND"}}, // malformed: whole
	}
	for _, tt := range tests {
		got := LicenseTerms([]string{tt.in})
		for i := range tt.want {
			tt.want[i] = LicenseKey(tt.want[i])
		}
		slices.Sort(tt.want)
		if !slices.Equal(got, tt.want) {
			t.Errorf("LicenseTerms(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
