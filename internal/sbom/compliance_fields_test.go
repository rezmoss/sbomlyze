package sbom

import (
	"reflect"
	"testing"
)

func TestCycloneDX_ComplianceMetadata(t *testing.T) {
	data := []byte(`{
	  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 3,
	  "metadata": {
	    "timestamp": "2026-12-06T10:00:00Z",
	    "lifecycles": [{"phase": "build"}, {"name": "custom-stage"}],
	    "authors": [{"name": "Acme Security Team", "email": "sbom@acme.example"}]
	  },
	  "components": [
	    {"type": "library", "name": "by-supplier", "version": "1",
	     "supplier": {"name": "Foo Org", "url": ["https://foo.example"], "contact": [{"name": "Sec", "email": "sec@foo.example"}]}},
	    {"type": "library", "name": "by-supplier-url", "version": "1",
	     "supplier": {"name": "Bar Org", "url": ["https://bar.example"]}},
	    {"type": "library", "name": "by-manufacturer", "version": "1",
	     "manufacturer": {"name": "Baz Org", "contact": [{"email": "baz@baz.example"}]}},
	    {"type": "library", "name": "by-author", "version": "1",
	     "authors": [{"name": "Jane Dev", "email": "jane@dev.example"}]},
	    {"type": "library", "name": "name-only", "version": "1", "supplier": {"name": "Qux Org"}}
	  ]
	}`)
	comps, info, err := ParseCycloneDXWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.SBOMAuthor != "Acme Security Team" || info.SBOMAuthorContact != "sbom@acme.example" {
		t.Errorf("author = %q / %q", info.SBOMAuthor, info.SBOMAuthorContact)
	}
	if info.DocVersion != "3" {
		t.Errorf("DocVersion = %q, want 3", info.DocVersion)
	}
	if want := []string{"build", "custom-stage"}; !reflect.DeepEqual(info.Lifecycles, want) {
		t.Errorf("Lifecycles = %v, want %v", info.Lifecycles, want)
	}
	if info.Signed {
		t.Error("Signed = true for an unsigned BOM")
	}

	want := map[string][2]string{
		// supplier is vendor, not creator
		"by-supplier":     {"Foo Org", ""},
		"by-supplier-url": {"Bar Org", ""},
		"by-manufacturer": {"Baz Org", "baz@baz.example"},
		"by-author":       {"Jane Dev", "jane@dev.example"},
		"name-only":       {"Qux Org", ""},
	}
	for _, c := range NormalizeComponents(comps) {
		w, ok := want[c.Name]
		if !ok {
			continue
		}
		if c.Supplier != w[0] || c.CreatorContact != w[1] {
			t.Errorf("%s: supplier=%q contact=%q, want %q / %q", c.Name, c.Supplier, c.CreatorContact, w[0], w[1])
		}
	}
}

func TestCycloneDX_CreatorContactDoesNotChangeIdentity(t *testing.T) {
	// contact data is compliance-only: Supplier (used in diff matching) and IDs stay as before
	plain := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	  {"type":"library","name":"a","version":"1","purl":"pkg:generic/a@1","supplier":{"name":"Foo Org"}}]}`)
	withContact := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	  {"type":"library","name":"a","version":"1","purl":"pkg:generic/a@1","supplier":{"name":"Foo Org","contact":[{"email":"sec@foo.example"}]}}]}`)
	a, _, err := ParseCycloneDXWithInfo(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := ParseCycloneDXWithInfo(withContact)
	if err != nil {
		t.Fatal(err)
	}
	if a[0].ID != b[0].ID || a[0].Supplier != b[0].Supplier {
		t.Errorf("contact changed identity: %q/%q vs %q/%q", a[0].ID, a[0].Supplier, b[0].ID, b[0].Supplier)
	}
}

func TestCycloneDX_SignedAndMetadataManufacturerContact(t *testing.T) {
	data := []byte(`{
	  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"manufacturer": {"name": "Acme", "url": ["https://acme.example"]}},
	  "components": [{"type": "library", "name": "a", "version": "1"}],
	  "signature": {"algorithm": "ES256", "value": "c2lnbmF0dXJl"}
	}`)
	_, info, err := ParseCycloneDXWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Signed {
		t.Error("Signed = false for a BOM with a JSF signature")
	}
	if info.SBOMAuthor != "Acme" || info.SBOMAuthorContact != "https://acme.example" {
		t.Errorf("author = %q / %q", info.SBOMAuthor, info.SBOMAuthorContact)
	}
}

// CDX metadata.supplier is not BOM author
func TestCycloneDX_MetadataSupplierIsNotAuthor(t *testing.T) {
	data := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"supplier": {"name": "Distributor", "url": ["https://dist.example"]}},
	  "components": [{"type": "library", "name": "a", "version": "1"}]}`)
	_, info, err := ParseCycloneDXWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.SBOMAuthor != "" || info.SBOMAuthorContact != "" {
		t.Errorf("author = %q / %q, want none", info.SBOMAuthor, info.SBOMAuthorContact)
	}
}

// BSI T8/T9 shapes: url/contact only, dist SHA-512
func TestCycloneDX_BSIMappingShapes(t *testing.T) {
	data := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"manufacturer": {"contact": [{"email": "sbom@acme.example"}]}},
	  "components": [{"type": "library", "name": "a", "version": "1",
	    "supplier": {"name": "Distributor"},
	    "manufacturer": {"url": ["https://maker.example"]},
	    "externalReferences": [
	      {"type": "website", "url": "https://maker.example", "hashes": [{"alg": "SHA-256", "content": "aa"}]},
	      {"type": "distribution", "url": "https://maker.example/a-1.tgz", "hashes": [{"alg": "SHA-512", "content": "bb"}]}]}]}`)
	comps, info, err := ParseCycloneDXWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.SBOMAuthor != "sbom@acme.example" || info.SBOMAuthorContact != "sbom@acme.example" {
		t.Errorf("author = %q / %q", info.SBOMAuthor, info.SBOMAuthorContact)
	}
	c := NormalizeComponents(comps)[0]
	if c.Supplier != "Distributor" || c.CreatorContact != "https://maker.example" {
		t.Errorf("supplier = %q contact = %q", c.Supplier, c.CreatorContact)
	}
	if !reflect.DeepEqual(c.DistributionHashes, map[string]string{"SHA-512": "bb"}) {
		t.Errorf("distribution hashes = %v", c.DistributionHashes)
	}
	if len(c.Hashes) != 0 {
		t.Errorf("hashes=%v: dist hashes leaked into drift", c.Hashes)
	}
}

func TestCycloneDX_ExplicitUnknownLicense(t *testing.T) {
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	  {"type":"library","name":"named-unknown","version":"1","licenses":[{"license":{"name":"unknown"}}]},
	  {"type":"library","name":"id-noassertion","version":"1","licenses":[{"license":{"id":"NOASSERTION"}}]},
	  {"type":"library","name":"real","version":"1","licenses":[{"license":{"id":"MIT"}}]},
	  {"type":"library","name":"absent","version":"1"}]}`)
	comps, err := ParseCycloneDX(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"named-unknown": true, "id-noassertion": true, "real": false, "absent": false}
	for _, c := range NormalizeComponents(comps) {
		if c.LicenseUnknown != want[c.Name] {
			t.Errorf("%s: LicenseUnknown=%v, want %v (licenses %v)", c.Name, c.LicenseUnknown, want[c.Name], c.Licenses)
		}
		if c.LicenseUnknown && len(c.Licenses) != 0 {
			t.Errorf("%s: placeholder kept as a licence: %v", c.Name, c.Licenses)
		}
	}
}

func TestSPDX_ExplicitUnknownLicenseAndSupplier(t *testing.T) {
	data := []byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x",
	  "documentNamespace":"https://example.com/x","creationInfo":{"created":"2026-12-06T10:00:00Z","creators":["Tool: syft-1.57.2"]},
	  "packages":[
	    {"name":"noassertion","SPDXID":"SPDXRef-a","versionInfo":"1","downloadLocation":"NOASSERTION",
	     "licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION","supplier":"NOASSERTION"},
	    {"name":"real","SPDXID":"SPDXRef-b","versionInfo":"1","downloadLocation":"NOASSERTION",
	     "licenseConcluded":"MIT","supplier":"Organization: Foo (sec@foo.example)"},
	    {"name":"absent","SPDXID":"SPDXRef-c","versionInfo":"1","downloadLocation":"NOASSERTION"}
	  ]}`)
	comps, _, err := parseSPDXData(data)
	if err != nil {
		t.Fatal(err)
	}
	type flags struct{ lic, sup bool }
	want := map[string]flags{"noassertion": {true, true}, "real": {false, false}, "absent": {false, false}}
	for _, c := range NormalizeComponents(comps) {
		got := flags{c.LicenseUnknown, c.SupplierUnknown}
		if got != want[c.Name] {
			t.Errorf("%s: LicenseUnknown=%v SupplierUnknown=%v, want %+v", c.Name, got.lic, got.sup, want[c.Name])
		}
	}
}

func TestCycloneDX_CreatorContactSources(t *testing.T) {
	data := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"authors": [{"name": "Alice"}, {"name": "Bob", "email": "bob@example.com"}],
	               "manufacturer": {"name": "Acme", "contact": [{"email": "sbom@acme.example"}]}},
	  "components": [
	    {"type": "library", "name": "distributor-only", "version": "1",
	     "supplier": {"name": "Distro", "contact": [{"email": "dist@distro.example"}]}},
	    {"type": "library", "name": "publisher", "version": "1", "publisher": "Jane Maint <jane@maint.example>"},
	    {"type": "library", "name": "legacy-author", "version": "1", "author": "https://author.example"},
	    {"type": "library", "name": "authors-second", "version": "1", "authors": [{"name": "A"}, {"name": "B", "email": "b@b.example"}]}]}`)
	comps, info, err := ParseCycloneDXWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	// name: first author; contact: first email
	if info.SBOMAuthor != "Alice" || info.SBOMAuthorContact != "bob@example.com" {
		t.Errorf("author = %q / %q", info.SBOMAuthor, info.SBOMAuthorContact)
	}
	want := map[string]string{
		"distributor-only": "",
		"publisher":        "Jane Maint <jane@maint.example>",
		"legacy-author":    "https://author.example",
		"authors-second":   "b@b.example",
	}
	for _, c := range NormalizeComponents(comps) {
		if c.CreatorContact != want[c.Name] {
			t.Errorf("%s: creator contact %q, want %q", c.Name, c.CreatorContact, want[c.Name])
		}
	}

	// name-only author: manufacturer contact counts
	_, info, err = ParseCycloneDXWithInfo([]byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"authors": [{"name": "Alice"}], "manufacturer": {"url": ["https://acme.example"]}},
	  "components": [{"type": "library", "name": "a", "version": "1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if info.SBOMAuthor != "Alice" || info.SBOMAuthorContact != "https://acme.example" {
		t.Errorf("author = %q / %q", info.SBOMAuthor, info.SBOMAuthorContact)
	}
}

func TestSPDX_CreatorContactFromOriginatorOnly(t *testing.T) {
	data := []byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x",
	  "documentNamespace":"https://example.com/x","creationInfo":{"created":"2026-12-06T10:00:00Z","creators":["Tool: t-1"]},
	  "packages":[
	    {"name":"supplied","SPDXID":"SPDXRef-a","versionInfo":"1","downloadLocation":"NONE","supplier":"Organization: Distro (dist@distro.example)"},
	    {"name":"originated","SPDXID":"SPDXRef-b","versionInfo":"1","downloadLocation":"NONE","originator":"Person: Jane (jane@example.com)"}]}`)
	comps, _, err := parseSPDXData(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"supplied": "", "originated": "Jane (jane@example.com)"}
	for _, c := range comps {
		if c.CreatorContact != want[c.Name] {
			t.Errorf("%s: creator contact %q, want %q", c.Name, c.CreatorContact, want[c.Name])
		}
	}
}

func TestDescribedRootDependencies(t *testing.T) {
	_, info, err := ParseCycloneDXWithInfo([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
	  "metadata":{"component":{"type":"application","name":"app","bom-ref":"root","purl":"pkg:npm/app@1"}},
	  "components":[{"type":"library","name":"a","version":"1","bom-ref":"a","purl":"pkg:npm/a@1"}],
	  "dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if info.Root == nil || info.Root.ID != "pkg:npm/app" || !reflect.DeepEqual(info.Root.Deps, []string{"pkg:npm/a"}) {
		t.Errorf("CycloneDX root = %+v", info.Root)
	}
	// syft declares no root deps
	_, info, _ = ParseCycloneDXWithInfo([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
	  "metadata":{"component":{"type":"file","name":"dir","bom-ref":"root"}},
	  "components":[{"type":"library","name":"a","version":"1","bom-ref":"a"}]}`))
	if info.Root != nil {
		t.Errorf("root without declared dependencies = %+v", info.Root)
	}
	// SPDX: DEPENDS_ON from the described root package
	_, info, err = parseSPDXData([]byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x",
	  "documentNamespace":"https://example.com/x","creationInfo":{"created":"2026-12-06T10:00:00Z","creators":["Tool: t-1"]},
	  "packages":[{"name":"img","SPDXID":"SPDXRef-root","downloadLocation":"NONE","primaryPackagePurpose":"CONTAINER"},
	    {"name":"a","SPDXID":"SPDXRef-a","versionInfo":"1","downloadLocation":"NONE","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/a@1"}]}],
	  "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-root","relationshipType":"DESCRIBES"},
	    {"spdxElementId":"SPDXRef-root","relatedSpdxElement":"SPDXRef-a","relationshipType":"DEPENDS_ON"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if info.Root == nil || !reflect.DeepEqual(info.Root.Deps, []string{"pkg:npm/a"}) {
		t.Errorf("SPDX root = %+v", info.Root)
	}
}

func TestReviewParserFixes(t *testing.T) {
	// sbomlyze:location read once
	comps, info, err := ParseCycloneDXWithInfo([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
	  "metadata":{"component":{"type":"application","name":"app","bom-ref":"root"}},
	  "components":[{"type":"library","name":"a","version":"1","bom-ref":"a","properties":[{"name":"sbomlyze:location","value":"/x"}]}],
	  "dependencies":[{"ref":"root","dependsOn":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(comps[0].Locations, []string{"/x"}) {
		t.Errorf("locations = %q", comps[0].Locations)
	}
	// explicit empty dependsOn: declared leaf root
	if info.Root == nil || len(info.Root.Deps) != 0 {
		t.Errorf("CDX root = %+v", info.Root)
	}
	// SPDX DEPENDS_ON NONE root; expression name without spaces
	_, info, err = parseSPDXData([]byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x",
	  "documentNamespace":"https://example.com/x","creationInfo":{"created":"2026-12-06T10:00:00Z","creators":["Tool: t-1"]},
	  "packages":[{"name":"img","SPDXID":"SPDXRef-root","downloadLocation":"NONE","primaryPackagePurpose":"CONTAINER"},
	    {"name":"a","SPDXID":"SPDXRef-a","versionInfo":"1","downloadLocation":"NONE","licenseConcluded":"LicenseRef-x"}],
	  "hasExtractedLicensingInfos":[{"licenseId":"LicenseRef-x","name":"(MIT)OR(Apache-2.0)","extractedText":"x"}],
	  "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-root","relationshipType":"DESCRIBES"},
	    {"spdxElementId":"SPDXRef-root","relatedSpdxElement":"NONE","relationshipType":"DEPENDS_ON"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if info.Root == nil || len(info.Root.Deps) != 0 {
		t.Errorf("SPDX root = %+v", info.Root)
	}
	spdxComps, _, _ := parseSPDXData([]byte(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x",
	  "documentNamespace":"https://example.com/x","creationInfo":{"created":"2026-12-06T10:00:00Z","creators":["Tool: t-1"]},
	  "packages":[{"name":"a","SPDXID":"SPDXRef-a","versionInfo":"1","downloadLocation":"NONE","licenseConcluded":"LicenseRef-x"}],
	  "hasExtractedLicensingInfos":[{"licenseId":"LicenseRef-x","name":"(MIT)OR(Apache-2.0)","extractedText":"x"}]}`))
	// read as the expression, equal to the same text in CycloneDX
	if len(spdxComps) != 1 || !SameLicenses(spdxComps[0].Licenses, []string{"(MIT)OR(Apache-2.0)"}) {
		t.Errorf("licenses = %q, want (MIT)OR(Apache-2.0)", spdxComps[0].Licenses)
	}
}
