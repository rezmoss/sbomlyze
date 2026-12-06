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
		"by-supplier":     {"Foo Org", "sec@foo.example"},
		"by-supplier-url": {"Bar Org", "https://bar.example"},
		"by-manufacturer": {"Baz Org", "baz@baz.example"},
		"by-author":       {"Jane Dev", "jane@dev.example"},
		"name-only":       {"Qux Org", ""},
	}
	for _, c := range NormalizeComponents(comps) {
		w, ok := want[c.Name]
		if !ok {
			continue
		}
		if c.Supplier != w[0] || c.SupplierContact != w[1] {
			t.Errorf("%s: supplier=%q contact=%q, want %q / %q", c.Name, c.Supplier, c.SupplierContact, w[0], w[1])
		}
	}
}

func TestCycloneDX_SupplierContactDoesNotChangeIdentity(t *testing.T) {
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

func TestCycloneDX_SignedAndMetadataSupplierContact(t *testing.T) {
	data := []byte(`{
	  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
	  "metadata": {"supplier": {"name": "Acme", "url": ["https://acme.example"]}},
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
