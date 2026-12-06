package compliance

import (
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func findCheck(t *testing.T, fr *FrameworkResult, id string) CheckResult {
	t.Helper()
	if fr == nil {
		t.Fatalf("framework result is nil, want check %s", id)
	}
	for _, c := range fr.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %s not found", id)
	return CheckResult{}
}

func TestValidTimestamp(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"2026-12-06T10:00:00Z", true},
		{"2026-12-06T10:00:00.123456Z", true},
		{"2026-12-06T10:00:00+02:00", true},
		{"2026-12-06t10:00:00z", true},                         // RFC 3339 allows lower case
		{"2026-12-06T10:00:00+01:00[Europe/Paris]", true},      // RFC 9557 suffix
		{"2026-12-06T10:00:00Z[u-ca=iso8601][!foo=bar]", true}, // several suffix tags
		{"  2026-12-06T10:00:00Z  ", true},
		{"garbage", false},
		{"2026-12-06", false}, // date only
		{"2026-12-06 10:00:00", false},
		{"[Europe/Paris]", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := validTimestamp(tc.in); got != tc.want {
			t.Errorf("validTimestamp(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestEvaluate_InvalidTimestampFailsEveryFramework(t *testing.T) {
	comps := []sbom.Component{{Name: "a", Version: "1"}}
	report := Evaluate(comps, sbom.SBOMInfo{SBOMTimestamp: "garbage"})
	for _, check := range []CheckResult{
		findCheck(t, report.NTIA, "ntia-timestamp"),
		findCheck(t, report.CISA, "cisa-timestamp"),
		findCheck(t, report.BSI, "bsi-timestamp"),
	} {
		if check.Passed {
			t.Errorf("%s passed for an invalid timestamp", check.ID)
		}
		if check.Details != "invalid: garbage" {
			t.Errorf("%s details = %q, want %q", check.ID, check.Details, "invalid: garbage")
		}
	}

	missing := findCheck(t, Evaluate(comps, sbom.SBOMInfo{}).NTIA, "ntia-timestamp")
	if missing.Passed || missing.Details != "missing" {
		t.Errorf("empty timestamp: passed=%v details=%q, want failed/missing", missing.Passed, missing.Details)
	}
}

func TestEvaluate_EmptyHashValueDoesNotCount(t *testing.T) {
	comps := []sbom.Component{{Name: "a", Version: "1", Hashes: map[string]string{"SHA-512": ""}}}
	report := Evaluate(comps, sbom.SBOMInfo{})
	if findCheck(t, report.BSI, "bsi-sha512").Passed {
		t.Error("bsi-sha512 passed with an empty SHA-512 value")
	}
	if findCheck(t, report.CISA, "cisa-hash").Passed {
		t.Error("cisa-hash passed with an empty hash value")
	}
}

func TestEvaluate_SHA512AlgorithmSpellings(t *testing.T) {
	const v = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
	for _, alg := range []string{"SHA-512", "SHA512", "sha512"} {
		comps := []sbom.Component{{Name: "a", Version: "1", Hashes: map[string]string{alg: v}}}
		if !findCheck(t, Evaluate(comps, sbom.SBOMInfo{}).BSI, "bsi-sha512").Passed {
			t.Errorf("bsi-sha512 failed for algorithm %q", alg)
		}
	}
}

func TestEvaluate_CISAHashValueAndAlgorithm(t *testing.T) {
	cases := []struct {
		name      string
		hashes    map[string]string
		wantValue bool
		wantAlg   bool
	}{
		{"sha256 hex", map[string]string{"SHA-256": "ABCDEF0123"}, true, true},
		{"sha3 hex", map[string]string{"SHA3-512": "abcdef"}, true, true},
		{"md5 only", map[string]string{"MD5": "abcdef"}, true, false},
		{"sha1 only", map[string]string{"SHA1": "abcdef"}, true, false},
		{"md5 plus sha256", map[string]string{"MD5": "abcdef", "SHA-256": "abcdef"}, true, true},
		{"not hex", map[string]string{"SHA-256": "h1:UbZz4pLOvn600D6Oh6GGEI6VAmndrEBLv8/6BEXzyus="}, false, false},
		{"empty", map[string]string{"SHA-256": ""}, false, false},
		{"none", nil, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comps := []sbom.Component{{Name: "a", Version: "1", Hashes: tc.hashes}}
			report := Evaluate(comps, sbom.SBOMInfo{})
			if got := findCheck(t, report.CISA, "cisa-hash").Passed; got != tc.wantValue {
				t.Errorf("cisa-hash passed=%v, want %v", got, tc.wantValue)
			}
			if got := findCheck(t, report.CISA, "cisa-hash-alg").Passed; got != tc.wantAlg {
				t.Errorf("cisa-hash-alg passed=%v, want %v", got, tc.wantAlg)
			}
		})
	}
}

func TestEvaluate_CISAGoModuleDigestIsNotAComponentHash(t *testing.T) {
	// go.sum h1: is base64 over source files, not a hex hash of the executable artifact
	comps := []sbom.Component{{Name: "golang.org/x/text", Version: "v0.41.0",
		Digests: map[string]string{sbom.DigestGoH1: "h1:UbZz4pLOvn600D6Oh6GGEI6VAmndrEBLv8/6BEXzyus="}}}
	if findCheck(t, Evaluate(comps, sbom.SBOMInfo{}).CISA, "cisa-hash").Passed {
		t.Error("cisa-hash passed on a go-h1 digest")
	}
}

func TestEvaluate_CISAExplicitUnknowns(t *testing.T) {
	comps := []sbom.Component{
		{Name: "known", Version: "1", Supplier: "Acme", Licenses: []string{"MIT"}},
		{Name: "unknown", Version: "1", SupplierUnknown: true, LicenseUnknown: true},
	}
	report := Evaluate(comps, sbom.SBOMInfo{})

	lic := findCheck(t, report.CISA, "cisa-license")
	if !lic.Passed || lic.Details != "All 2 components (1 explicitly unknown)" {
		t.Errorf("cisa-license: passed=%v details=%q", lic.Passed, lic.Details)
	}
	prod := findCheck(t, report.CISA, "cisa-supplier")
	if !prod.Passed || prod.Details != "All 2 components (1 explicitly unknown)" {
		t.Errorf("cisa-supplier: passed=%v details=%q", prod.Passed, prod.Details)
	}

	// explicit unknowns satisfy CISA only: NTIA supplier and BSI SPDX licences still need real data
	if findCheck(t, report.NTIA, "ntia-supplier").Passed {
		t.Error("ntia-supplier passed on an explicitly unknown supplier")
	}
	if findCheck(t, report.BSI, "bsi-license").Passed {
		t.Error("bsi-license passed on an explicitly unknown licence")
	}
}

func TestEvaluate_CISAAbsentLicenseStillFails(t *testing.T) {
	comps := []sbom.Component{{Name: "a", Version: "1"}}
	lic := findCheck(t, Evaluate(comps, sbom.SBOMInfo{}).CISA, "cisa-license")
	if lic.Passed {
		t.Error("cisa-license passed with no licence statement at all")
	}
	if strings.Contains(lic.Details, "explicitly unknown") {
		t.Errorf("details mention explicit unknowns when there are none: %q", lic.Details)
	}
}

func TestEvaluate_CISADocumentMetadata(t *testing.T) {
	comps := []sbom.Component{{Name: "a", Version: "1"}}

	full := sbom.SBOMInfo{Format: "CycloneDX", SpecVersion: "1.6", DocVersion: "3",
		Lifecycles: []string{"pre-build", "build"}, Signed: true, ToolName: "syft", ToolVersion: "1.57.2"}
	report := Evaluate(comps, full)
	for id, details := range map[string]string{
		"cisa-format-name":    "CycloneDX",
		"cisa-format-version": "1.6",
		"cisa-sbom-version":   "3",
		"cisa-context":        "pre-build, build",
		"cisa-signature":      "embedded signature present",
		"cisa-tool":           "syft",
		"cisa-tool-version":   "1.57.2",
	} {
		c := findCheck(t, report.CISA, id)
		if !c.Passed || c.Details != details {
			t.Errorf("%s: passed=%v details=%q, want passed with %q", id, c.Passed, c.Details, details)
		}
	}

	spdx := Evaluate(comps, sbom.SBOMInfo{Format: "SPDX", SpecVersion: "SPDX-2.3", ToolName: "syft"})
	for id, details := range map[string]string{
		"cisa-sbom-version": "missing (SPDX SPDX-2.3 has no document version field)",
		"cisa-context":      "missing (SPDX SPDX-2.3 has no lifecycle field)",
		"cisa-signature":    "no embedded signature (detached signatures are not visible in the document)",
		"cisa-tool-version": "missing",
	} {
		c := findCheck(t, spdx.CISA, id)
		if c.Passed || c.Details != details {
			t.Errorf("SPDX %s: passed=%v details=%q, want failed with %q", id, c.Passed, c.Details, details)
		}
	}

	cdx := Evaluate(comps, sbom.SBOMInfo{Format: "CycloneDX", SpecVersion: "1.6"})
	if c := findCheck(t, cdx.CISA, "cisa-context"); c.Passed || c.Details != "missing (metadata.lifecycles)" {
		t.Errorf("CycloneDX cisa-context: passed=%v details=%q", c.Passed, c.Details)
	}
}

func TestEvaluate_BSIContactFromSeparateFields(t *testing.T) {
	comps := []sbom.Component{{Name: "a", Version: "1", Supplier: "Foo Org", SupplierContact: "sec@foo.example"}}
	info := sbom.SBOMInfo{SBOMAuthor: "Acme Security Team", SBOMAuthorContact: "sbom@acme.example"}
	report := Evaluate(comps, info)

	if !findCheck(t, report.BSI, "bsi-creator").Passed {
		t.Error("bsi-creator failed although the supplier has a separate contact email")
	}
	author := findCheck(t, report.BSI, "bsi-author")
	if !author.Passed || author.Details != "Acme Security Team <sbom@acme.example>" {
		t.Errorf("bsi-author: passed=%v details=%q", author.Passed, author.Details)
	}

	urlOnly := Evaluate([]sbom.Component{{Name: "a", Version: "1", Supplier: "Foo", SupplierContact: "https://foo.example"}}, sbom.SBOMInfo{})
	if !findCheck(t, urlOnly.BSI, "bsi-creator").Passed {
		t.Error("bsi-creator failed with a separate URL contact")
	}

	nameOnly := Evaluate([]sbom.Component{{Name: "a", Version: "1", Supplier: "Foo"}}, sbom.SBOMInfo{SBOMAuthor: "Acme"})
	if findCheck(t, nameOnly.BSI, "bsi-creator").Passed || findCheck(t, nameOnly.BSI, "bsi-author").Passed {
		t.Error("name-only supplier/author must still fail BSI contact checks")
	}
}
