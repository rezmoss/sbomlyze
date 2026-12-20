package sbom

import "testing"

func TestCycloneDXXMLSpecVersionFromNamespace(t *testing.T) {
	for ns, want := range map[string]string{
		"http://cyclonedx.org/schema/bom/1.4": "1.4",
		"http://cyclonedx.org/schema/bom/1.7": "1.7",
		"urn:example:other":                   "",
	} {
		doc := `<?xml version="1.0"?><bom xmlns="` + ns + `" version="1"><components><component type="library"><name>a</name><version>1</version></component></components></bom>`
		_, info, err := ParseCycloneDXXMLWithInfo([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
		if info.SpecVersion != want {
			t.Errorf("%s: spec version %q, want %q", ns, info.SpecVersion, want)
		}
	}
}
