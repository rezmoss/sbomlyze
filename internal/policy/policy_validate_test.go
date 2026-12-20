package policy

import (
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestLoadRejectsOutOfRangeValues(t *testing.T) {
	for _, tc := range []struct{ json, want string }{
		{`{"max_added": -1}`, "max_added"},
		{`{"max_depth": -3}`, "max_depth"},
		{`{"min_ntia_score": 101}`, "min_ntia_score"},
		{`{"min_overall_compliance": -5}`, "min_overall_compliance"},
		{`{"deny_licenses": ["MIT", " "]}`, "empty entry"},
	} {
		if _, err := Load([]byte(tc.json)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.json, err, tc.want)
		}
	}
	if _, err := Load([]byte(`{"max_added": 0, "min_bsi_score": 100}`)); err != nil {
		t.Errorf("valid bounds rejected: %v", err)
	}
}

func TestDiffOnlyRules(t *testing.T) {
	p := Policy{DenyLicenses: []string{"MIT"}, MinNTIAScore: 80, DenyDuplicates: true}
	got := strings.Join(DiffOnlyRules(p), ",")
	if got != "deny_licenses,deny_duplicates" {
		t.Errorf("DiffOnlyRules = %q", got)
	}
	if len(DiffOnlyRules(Policy{MinCISAScore: 50})) != 0 {
		t.Error("compliance thresholds are not diff-only")
	}
}

// README denies deprecated ids
func TestDenyLicensesMatchesDeprecatedIDs(t *testing.T) {
	added := func(lic string) analysis.DiffResult {
		return analysis.DiffResult{Added: []sbom.Component{{Name: "x", Version: "1", Licenses: []string{lic}}}}
	}
	cases := []struct {
		deny, lic string
		want      bool
	}{
		{"GPL-3.0", "GPL-3.0-only", true},
		{"GPL-3.0-only", "GPL-3.0", true},
		{"GPL-2.0+", "GPL-2.0-or-later", true},
		{"AGPL-3.0", "AGPL-3.0-only", true},
		{"GPL-2.0-only", "GPL-2.0-with-classpath-exception", true},
		{"GPL-3.0", "GPL-3.0-or-later", false}, // different SPDX licenses
		{"GPL-3.0", "LGPL-3.0-only", false},
	}
	for _, tc := range cases {
		v := Evaluate(Policy{DenyLicenses: []string{tc.deny}}, added(tc.lic))
		if got := len(v) > 0; got != tc.want {
			t.Errorf("deny %q, license %q: violation=%v, want %v (%v)", tc.deny, tc.lic, got, tc.want, v)
		}
	}
}

func TestDenyAGPLPlusAlias(t *testing.T) {
	r := analysis.DiffResult{Added: []sbom.Component{{Name: "x", Version: "1", Licenses: []string{"AGPL-3.0+"}}}}
	if len(Evaluate(Policy{DenyLicenses: []string{"AGPL-3.0-or-later"}}, r)) == 0 {
		t.Error("AGPL-3.0+ bypassed deny AGPL-3.0-or-later")
	}
}
