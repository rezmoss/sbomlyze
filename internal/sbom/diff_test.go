package sbom

import (
	"strings"
	"testing"
)

func TestCompareComponents_NoChanges(t *testing.T) {
	c := Component{
		Version:  "1.0.0",
		Licenses: []string{"MIT"},
		Hashes:   map[string]string{"SHA256": "abc"},
	}
	changes := CompareComponents(c, c)
	if len(changes) != 0 {
		t.Errorf("expected no changes, got %v", changes)
	}
}

func TestCompareComponents_VersionChange(t *testing.T) {
	before := Component{Version: "1.0.0"}
	after := Component{Version: "2.0.0"}
	changes := CompareComponents(before, after)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %v", len(changes), changes)
	}
	if changes[0] != "version: 1.0.0 -> 2.0.0" {
		t.Errorf("unexpected change: %s", changes[0])
	}
}

func TestCompareComponents_LicenseChange(t *testing.T) {
	before := Component{Licenses: []string{"MIT"}}
	after := Component{Licenses: []string{"Apache-2.0"}}
	changes := CompareComponents(before, after)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %v", len(changes), changes)
	}
	if changes[0] != "licenses: [MIT] -> [Apache-2.0]" {
		t.Errorf("unexpected change: %s", changes[0])
	}
}

func TestCompareComponents_HashChange(t *testing.T) {
	before := Component{Hashes: map[string]string{"SHA256": "abc"}}
	after := Component{Hashes: map[string]string{"SHA256": "xyz"}}
	changes := CompareComponents(before, after)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %v", len(changes), changes)
	}
	if changes[0] != "hash[SHA256]: abc -> xyz" {
		t.Errorf("unexpected change: %s", changes[0])
	}
}

func TestCompareComponents_MultipleChanges(t *testing.T) {
	before := Component{
		Version:  "1.0.0",
		Licenses: []string{"MIT"},
		Hashes:   map[string]string{"SHA256": "abc"},
	}
	after := Component{
		Version:  "2.0.0",
		Licenses: []string{"Apache-2.0"},
		Hashes:   map[string]string{"SHA256": "xyz"},
	}
	changes := CompareComponents(before, after)
	if len(changes) != 3 {
		t.Errorf("expected 3 changes, got %d: %v", len(changes), changes)
	}
}

func TestCompareComponents_HashAdded(t *testing.T) {
	before := Component{Hashes: map[string]string{"SHA256": "abc"}}
	after := Component{Hashes: map[string]string{"SHA256": "abc", "SHA1": "def"}}
	changes := CompareComponents(before, after)
	// Added hash in after should NOT be flagged as a change
	if len(changes) != 0 {
		t.Errorf("expected no changes for added hash, got %v", changes)
	}
}

func TestCompareComponents_DigestKindsFoldAcrossFormats(t *testing.T) {
	cdx := Component{Version: "1", Hashes: map[string]string{"SHA-256": "aaaa"}}
	spdx := Component{Version: "1", Hashes: map[string]string{"SHA256": "bbbb"}}
	if changes := CompareComponents(cdx, spdx); len(changes) != 1 {
		t.Errorf("SHA-256 vs SHA256 change not reported: %v", changes)
	}
	full := Component{Version: "1", Hashes: map[string]string{"SHA-256": strings.Repeat("a", 64)}}
	same := Component{Version: "1", Hashes: map[string]string{"sha256": strings.Repeat("A", 64)}}
	if changes := CompareComponents(full, same); len(changes) != 0 {
		t.Errorf("same hex digest in other case/kind spelling reported: %v", changes)
	}
	b64a := Component{Version: "1", Digests: map[string]string{DigestGoH1: "h1:abcD="}}
	b64b := Component{Version: "1", Digests: map[string]string{DigestGoH1: "h1:abcd="}}
	if changes := CompareComponents(b64a, b64b); len(changes) != 1 {
		t.Errorf("base64 digests must stay case-sensitive: %v", changes)
	}
}

func TestCompareComponents_SupplierChange(t *testing.T) {
	before := Component{Version: "1", Supplier: "Acme"}
	after := Component{Version: "1", Supplier: "Mallory"}
	changes := CompareComponents(before, after)
	if len(changes) != 1 || changes[0] != `supplier: "Acme" -> "Mallory"` {
		t.Errorf("supplier change not reported: %v", changes)
	}
}

// conflicting alias can't hide change, both ways
func TestCompareComponents_ConflictingDigestAliases(t *testing.T) {
	one := Component{Version: "1", Hashes: map[string]string{"SHA256": "aaaa"}}
	two := Component{Version: "1", Hashes: map[string]string{"SHA-256": "aaaa", "SHA256": "bbbb"}}
	if changes := CompareComponents(one, two); len(changes) != 1 {
		t.Errorf("one -> two: want a hash change, got %v", changes)
	}
	if changes := CompareComponents(two, one); len(changes) != 1 {
		t.Errorf("two -> one: want a hash change, got %v", changes)
	}
	full := Component{Version: "1", Hashes: map[string]string{"SHA256": strings.Repeat("a", 64)}}
	same := Component{Version: "1", Hashes: map[string]string{"sha256": strings.Repeat("A", 64), "SHA-256": strings.Repeat("a", 64)}}
	if changes := CompareComponents(full, same); len(changes) != 0 {
		t.Errorf("same value, two spellings reported: %v", changes)
	}
}

// hex-looking base64 stays case-sensitive
func TestCompareComponents_HexLookingBase64(t *testing.T) {
	upper := Component{Version: "1", Hashes: map[string]string{"SHA-384": strings.Repeat("A", 64)}}
	lower := Component{Version: "1", Hashes: map[string]string{"SHA-384": strings.Repeat("a", 64)}}
	if changes := CompareComponents(upper, lower); len(changes) != 1 {
		t.Errorf("base64 SHA-384 case change missed: %v", changes)
	}
	hexUpper := Component{Version: "1", Hashes: map[string]string{"SHA-384": strings.Repeat("A", 96)}}
	hexLower := Component{Version: "1", Hashes: map[string]string{"sha384": strings.Repeat("a", 96)}}
	if changes := CompareComponents(hexUpper, hexLower); len(changes) != 0 {
		t.Errorf("hex SHA-384 case change reported: %v", changes)
	}
}

func TestHashKind_SlashTruncatedSHA512(t *testing.T) {
	for _, alg := range []string{"SHA512/256", "SHA-512/256", "SHA512-256", "sha512_256"} {
		if got := HashKind(alg); got != "sha512256" {
			t.Errorf("HashKind(%q) = %q, want sha512256", alg, got)
		}
	}
	hex := strings.Repeat("ab", 32)
	a := Component{Version: "1", Hashes: map[string]string{"SHA512/256": strings.ToUpper(hex)}}
	b := Component{Version: "1", Hashes: map[string]string{"SHA512-256": hex}}
	if changes := CompareComponents(a, b); len(changes) != 0 {
		t.Errorf("same 64-hex SHA512/256 in other case/spelling reported: %v", changes)
	}
	c := Component{Version: "1", Hashes: map[string]string{"SHA512-256": strings.Repeat("cd", 32)}}
	if changes := CompareComponents(a, c); len(changes) != 1 {
		t.Errorf("SHA512/256 vs SHA512-256 change hidden: %v", changes)
	}
}

// cross-format: missing/reformatted supplier isn't a change
func TestSameSupplier(t *testing.T) {
	cases := []struct {
		a, b string
		same bool
	}{
		{"Acme", "Mallory", false},
		{"Acme", "", true},
		{"", "Acme", true},
		{"Santiago Vila <sanvila@debian.org>", "Santiago Vila (sanvila@debian.org)", true},
		{"APT  Team", "APT Team", true},
		{"https://vendor.example/TeamA", "https://vendor.example/teama", false}, // URL paths are case-sensitive
		{"https://vendor.example/team()", "https://vendor.example/team", false},
		{"https://vendor.example/(a@b)", "https://vendor.example/<a@b>", false}, // no space: not an email wrapper
		{"Ann ()", "Ann <>", true},
		{"Ann (a@x.org)", "Ann <b@x.org>", false},
		{"A <a@x.org>, B <b@x.org>", "A (a@x.org), B (b@x.org)", true}, // multiple maintainers
		{"A <a@x.org>, B <b@x.org>", "A (a@x.org), C (c@x.org)", false},
		{"Acme (Team)", "Acme <Team>", false}, // not an email
	}
	for _, tc := range cases {
		if got := SameSupplier(tc.a, tc.b); got != tc.same {
			t.Errorf("SameSupplier(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}
