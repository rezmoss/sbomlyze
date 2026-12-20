package analysis

import (
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestClassifyDrift(t *testing.T) {
	t.Run("version drift when only version changes", func(t *testing.T) {
		before := sbom.Component{
			ID:      "pkg:npm/lodash",
			Name:    "lodash",
			Version: "4.17.20",
			Hashes:  map[string]string{"SHA256": "abc123"},
		}
		after := sbom.Component{
			ID:      "pkg:npm/lodash",
			Name:    "lodash",
			Version: "4.17.21",
			Hashes:  map[string]string{"SHA256": "def456"},
		}

		drift := ClassifyDrift(before, after)

		if drift.Type != DriftTypeVersion {
			t.Errorf("expected version drift, got %s", drift.Type)
		}
	})

	t.Run("integrity drift when hash changes without version change", func(t *testing.T) {
		before := sbom.Component{
			ID:      "pkg:npm/lodash",
			Name:    "lodash",
			Version: "4.17.20",
			Hashes:  map[string]string{"SHA256": "abc123"},
		}
		after := sbom.Component{
			ID:      "pkg:npm/lodash",
			Name:    "lodash",
			Version: "4.17.20",
			Hashes:  map[string]string{"SHA256": "def456"},
		}

		drift := ClassifyDrift(before, after)

		if drift.Type != DriftTypeIntegrity {
			t.Errorf("expected integrity drift, got %s", drift.Type)
		}
	})

	t.Run("metadata drift when only license changes", func(t *testing.T) {
		before := sbom.Component{
			ID:       "pkg:npm/lodash",
			Name:     "lodash",
			Version:  "4.17.20",
			Licenses: []string{"MIT"},
		}
		after := sbom.Component{
			ID:       "pkg:npm/lodash",
			Name:     "lodash",
			Version:  "4.17.20",
			Licenses: []string{"Apache-2.0"},
		}

		drift := ClassifyDrift(before, after)

		if drift.Type != DriftTypeMetadata {
			t.Errorf("expected metadata drift, got %s", drift.Type)
		}
	})

	t.Run("no drift when identical", func(t *testing.T) {
		comp := sbom.Component{
			ID:      "pkg:npm/lodash",
			Name:    "lodash",
			Version: "4.17.20",
			Hashes:  map[string]string{"SHA256": "abc123"},
		}

		drift := ClassifyDrift(comp, comp)

		if drift.Type != DriftTypeNone {
			t.Errorf("expected no drift, got %s", drift.Type)
		}
	})

	t.Run("multiple drift types reports most severe", func(t *testing.T) {
		before := sbom.Component{
			ID:       "pkg:npm/lodash",
			Name:     "lodash",
			Version:  "4.17.20",
			Hashes:   map[string]string{"SHA256": "abc123"},
			Licenses: []string{"MIT"},
		}
		after := sbom.Component{
			ID:       "pkg:npm/lodash",
			Name:     "lodash",
			Version:  "4.17.20",
			Hashes:   map[string]string{"SHA256": "def456"}, // integrity change
			Licenses: []string{"Apache-2.0"},                // metadata change
		}

		drift := ClassifyDrift(before, after)

		// Integrity drift is more severe than metadata drift
		if drift.Type != DriftTypeIntegrity {
			t.Errorf("expected integrity drift (most severe), got %s", drift.Type)
		}
	})
}

func TestDiffComponents_CrossNamespaceRPM(t *testing.T) {
	// RPM packages with different distro namespaces should match after PURL normalization
	// e.g. pkg:rpm/amzn/bash@4.2 and pkg:rpm/bash@4.2 both normalize to pkg:rpm/bash
	before := []sbom.Component{
		{
			ID:      "pkg:rpm/bash",
			Name:    "bash",
			Version: "4.2.46",
			PURL:    "pkg:rpm/amzn/bash@4.2.46",
		},
	}
	after := []sbom.Component{
		{
			ID:      "pkg:rpm/bash",
			Name:    "bash",
			Version: "5.1.8",
			PURL:    "pkg:rpm/bash@5.1.8",
		},
	}

	result := DiffComponents(before, after)

	if len(result.Added) != 0 {
		t.Errorf("expected 0 added (cross-namespace match), got %d", len(result.Added))
	}
	if len(result.Removed) != 0 {
		t.Errorf("expected 0 removed (cross-namespace match), got %d", len(result.Removed))
	}
	if len(result.Changed) != 1 {
		t.Errorf("expected 1 changed (version drift), got %d", len(result.Changed))
	}
}

func TestHashDiff(t *testing.T) {
	t.Run("detects added hash", func(t *testing.T) {
		before := map[string]string{}
		after := map[string]string{"SHA256": "abc123"}

		diff := DiffHashes(before, after)

		if len(diff.Added) != 1 {
			t.Errorf("expected 1 added hash, got %d", len(diff.Added))
		}
	})

	t.Run("detects removed hash", func(t *testing.T) {
		before := map[string]string{"SHA256": "abc123"}
		after := map[string]string{}

		diff := DiffHashes(before, after)

		if len(diff.Removed) != 1 {
			t.Errorf("expected 1 removed hash, got %d", len(diff.Removed))
		}
	})

	t.Run("detects changed hash", func(t *testing.T) {
		before := map[string]string{"SHA256": "abc123"}
		after := map[string]string{"SHA256": "def456"}

		diff := DiffHashes(before, after)

		if len(diff.Changed) != 1 {
			t.Errorf("expected 1 changed hash, got %d", len(diff.Changed))
		}
		if diff.Changed["SHA256"].Before != "abc123" || diff.Changed["SHA256"].After != "def456" {
			t.Errorf("unexpected change values: %+v", diff.Changed["SHA256"])
		}
	})

	t.Run("no changes for identical hashes", func(t *testing.T) {
		hashes := map[string]string{"SHA256": "abc123", "SHA512": "xyz789"}

		diff := DiffHashes(hashes, hashes)

		if !diff.IsEmpty() {
			t.Error("expected empty diff for identical hashes")
		}
	})
}

func TestDriftSummary(t *testing.T) {
	t.Run("summarizes drift by type", func(t *testing.T) {
		changes := []ChangedComponent{
			{ID: "a", Drift: &DriftInfo{Type: DriftTypeVersion}},
			{ID: "b", Drift: &DriftInfo{Type: DriftTypeVersion}},
			{ID: "c", Drift: &DriftInfo{Type: DriftTypeIntegrity}},
			{ID: "d", Drift: &DriftInfo{Type: DriftTypeMetadata}},
		}

		summary := SummarizeDrift(changes)

		if summary.VersionDrift != 2 {
			t.Errorf("expected 2 version drifts, got %d", summary.VersionDrift)
		}
		if summary.IntegrityDrift != 1 {
			t.Errorf("expected 1 integrity drift, got %d", summary.IntegrityDrift)
		}
		if summary.MetadataDrift != 1 {
			t.Errorf("expected 1 metadata drift, got %d", summary.MetadataDrift)
		}
	})
}

// #60: SHA-256 vs SHA256 still flags integrity drift
func TestDiffComponents_CrossFormatIntegrityDrift(t *testing.T) {
	before := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Hashes: map[string]string{"SHA-256": "aaaa"}}}
	after := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Hashes: map[string]string{"SHA256": "bbbb"}}}
	result := DiffComponents(before, after)
	if len(result.Changed) != 1 || result.Changed[0].Drift == nil || result.Changed[0].Drift.Type != DriftTypeIntegrity {
		t.Fatalf("expected integrity drift, got %+v", result.Changed)
	}
	if hc := result.Changed[0].Drift.HashChanges; hc == nil || len(hc.Changed) != 1 || len(hc.Added)+len(hc.Removed) != 0 {
		t.Errorf("hash change should be one changed kind, got %+v", hc)
	}
}

// #58: supplier-only change reaches result.Changed
func TestDiffComponents_SupplierOnlyChange(t *testing.T) {
	before := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Supplier: "Acme"}}
	after := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Supplier: "Mallory"}}
	result := DiffComponents(before, after)
	if len(result.Changed) != 1 || result.Changed[0].Drift.Type != DriftTypeMetadata {
		t.Fatalf("expected one metadata change, got %+v", result.Changed)
	}
}

func TestDiffHashes_ConflictingAliases(t *testing.T) {
	one := map[string]string{"SHA256": "aaaa"}
	two := map[string]string{"SHA-256": "aaaa", "SHA256": "bbbb"}
	for name, d := range map[string]HashDiff{"one->two": DiffHashes(one, two), "two->one": DiffHashes(two, one)} {
		if len(d.Changed) == 0 {
			t.Errorf("%s: conflicting alias hid the change: %+v", name, d)
		}
	}
	full := map[string]string{"SHA256": strings.Repeat("a", 64)}
	if d := DiffHashes(full, map[string]string{"sha-256": strings.Repeat("A", 64)}); !d.IsEmpty() {
		t.Errorf("same digest, other spelling: %+v", d)
	}
}

// moved pkg supplier change reaches result.Changed
func TestDiffComponents_MovedSupplierChange(t *testing.T) {
	before := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Supplier: "Acme", Locations: []string{"/app/node_modules/a"}}}
	after := []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Supplier: "Mallory", Locations: []string{"/srv/node_modules/a"}}}
	result := DiffComponents(before, after)
	if len(result.Moved) != 1 {
		t.Fatalf("expected a move, got moved=%+v changed=%+v", result.Moved, result.Changed)
	}
	if len(result.Changed) != 1 || result.Changed[0].Drift.Type != DriftTypeMetadata {
		t.Fatalf("supplier change on moved package lost: %+v", result.Changed)
	}
}

// supplier gained/lost: no diff, kept for policy
func TestDiffComponents_SupplierPresenceOnly(t *testing.T) {
	mk := func(s string) []sbom.Component {
		return []sbom.Component{{ID: "pkg:npm/a@1", Name: "a", Version: "1", PURL: "pkg:npm/a@1", Supplier: s}}
	}
	for _, tc := range [][2]string{{"Acme", ""}, {"", "Acme"}} {
		r := DiffComponents(mk(tc[0]), mk(tc[1]))
		if r.HasChanges() || len(r.Changed) != 0 {
			t.Errorf("%q -> %q: presence-only counted as change: %+v", tc[0], tc[1], r.Changed)
		}
		if len(r.SupplierPresence) != 1 || r.SupplierPresence[0].Before != tc[0] || r.SupplierPresence[0].After != tc[1] {
			t.Errorf("%q -> %q: presence = %+v", tc[0], tc[1], r.SupplierPresence)
		}
	}
	if r := DiffComponents(mk("Acme"), mk("Acme")); len(r.SupplierPresence) != 0 {
		t.Errorf("unchanged supplier recorded: %+v", r.SupplierPresence)
	}
}
