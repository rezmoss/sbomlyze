package output

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/policy"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestGenerateSARIF(t *testing.T) {
	t.Run("generates valid SARIF structure", func(t *testing.T) {
		result := analysis.DiffResult{
			Changed: []analysis.ChangedComponent{
				{
					Name: "suspicious-pkg",
					Drift: &analysis.DriftInfo{
						Type: analysis.DriftTypeIntegrity,
					},
				},
			},
			DriftSummary: &analysis.DriftSummary{
				IntegrityDrift: 1,
			},
		}
		violations := []policy.Violation{
			{Rule: "test", Message: "test message", Severity: policy.SeverityError},
		}

		sarif := GenerateSARIF(result, violations, "test.json")

		if sarif.Version != "2.1.0" {
			t.Errorf("expected SARIF version 2.1.0, got %s", sarif.Version)
		}
		if len(sarif.Runs) != 1 {
			t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
		}
		if sarif.Runs[0].Tool.Driver.Name != "sbomlyze" {
			t.Error("expected tool name sbomlyze")
		}
		if len(sarif.Runs[0].Results) == 0 {
			t.Error("expected at least one result")
		}
	})

	t.Run("includes integrity drift results", func(t *testing.T) {
		result := analysis.DiffResult{
			Changed: []analysis.ChangedComponent{
				{
					Name: "pkg1",
					Drift: &analysis.DriftInfo{
						Type: analysis.DriftTypeIntegrity,
					},
				},
			},
			DriftSummary: &analysis.DriftSummary{
				IntegrityDrift: 1,
			},
		}

		sarif := GenerateSARIF(result, nil, "test.json")

		found := false
		for _, r := range sarif.Runs[0].Results {
			if r.RuleID == "integrity-drift" {
				found = true
				if r.Level != "error" {
					t.Error("integrity drift should be error level")
				}
			}
		}
		if !found {
			t.Error("expected integrity-drift result")
		}
	})

	t.Run("includes deep dependency results", func(t *testing.T) {
		result := analysis.DiffResult{
			Dependencies: &analysis.DependencyDiff{
				TransitiveNew: []analysis.TransitiveDep{
					{Target: "deep-lib", Depth: 4},
				},
			},
		}

		sarif := GenerateSARIF(result, nil, "test.json")

		found := false
		for _, r := range sarif.Runs[0].Results {
			if r.RuleID == "deep-dependency" {
				found = true
				if r.Level != "warning" {
					t.Error("deep dependency should be warning level")
				}
			}
		}
		if !found {
			t.Error("expected deep-dependency result")
		}
	})

	t.Run("SARIF is valid JSON", func(t *testing.T) {
		sarif := GenerateSARIF(analysis.DiffResult{}, nil, "test.json")

		data, err := json.Marshal(sarif)
		if err != nil {
			t.Fatalf("failed to marshal SARIF: %v", err)
		}
		if len(data) == 0 {
			t.Error("SARIF JSON should not be empty")
		}
	})
}

func TestGenerateJUnit(t *testing.T) {
	t.Run("generates valid JUnit structure", func(t *testing.T) {
		result := analysis.DiffResult{}
		violations := []policy.Violation{}

		junit := GenerateJUnit(result, violations)

		if junit.Name != "sbomlyze" {
			t.Errorf("expected name sbomlyze, got %s", junit.Name)
		}
		if len(junit.TestSuite) != 1 {
			t.Fatalf("expected 1 test suite, got %d", len(junit.TestSuite))
		}
	})

	t.Run("counts failures correctly", func(t *testing.T) {
		result := analysis.DiffResult{
			DriftSummary: &analysis.DriftSummary{
				IntegrityDrift: 2,
			},
		}
		violations := []policy.Violation{
			{Rule: "test", Severity: policy.SeverityError},
		}

		junit := GenerateJUnit(result, violations)

		if junit.Failures < 2 {
			t.Errorf("expected at least 2 failures, got %d", junit.Failures)
		}
	})

	t.Run("JUnit is valid XML", func(t *testing.T) {
		junit := GenerateJUnit(analysis.DiffResult{}, nil)

		data, err := xml.Marshal(junit)
		if err != nil {
			t.Fatalf("failed to marshal JUnit: %v", err)
		}
		if len(data) == 0 {
			t.Error("JUnit XML should not be empty")
		}
	})
}

func TestGenerateMarkdown(t *testing.T) {
	t.Run("generates markdown with summary", func(t *testing.T) {
		result := analysis.DiffResult{
			Added:   []sbom.Component{{Name: "lib1", Version: "1.0"}},
			Removed: []sbom.Component{{Name: "lib2", Version: "2.0"}},
			Changed: []analysis.ChangedComponent{
				{
					Name:   "lib3",
					Before: sbom.Component{Version: "1.0"},
					After:  sbom.Component{Version: "2.0"},
					Drift:  &analysis.DriftInfo{Type: analysis.DriftTypeVersion},
				},
			},
		}

		md := GenerateMarkdown(result, nil)

		if !strings.Contains(md, "## 📦 SBOM Diff Report") {
			t.Error("expected markdown header")
		}
		if !strings.Contains(md, "| Added | 1 |") {
			t.Error("expected added count in summary")
		}
		if !strings.Contains(md, "lib1") {
			t.Error("expected added component name")
		}
	})

	t.Run("includes drift summary", func(t *testing.T) {
		result := analysis.DiffResult{
			DriftSummary: &analysis.DriftSummary{
				VersionDrift:   5,
				IntegrityDrift: 1,
			},
		}

		md := GenerateMarkdown(result, nil)

		if !strings.Contains(md, "Drift Summary") {
			t.Error("expected drift summary section")
		}
		if !strings.Contains(md, "Integrity") {
			t.Error("expected integrity drift in summary")
		}
	})

	t.Run("includes policy violations", func(t *testing.T) {
		violations := []policy.Violation{
			{Rule: "test-error", Message: "error message", Severity: policy.SeverityError},
			{Rule: "test-warn", Message: "warn message", Severity: policy.SeverityWarning},
		}

		md := GenerateMarkdown(analysis.DiffResult{}, violations)

		if !strings.Contains(md, "Policy Errors") {
			t.Error("expected policy errors section")
		}
		if !strings.Contains(md, "Policy Warnings") {
			t.Error("expected policy warnings section")
		}
	})

	t.Run("uses collapsible sections", func(t *testing.T) {
		result := analysis.DiffResult{
			Added: []sbom.Component{{Name: "lib1", Version: "1.0"}},
		}

		md := GenerateMarkdown(result, nil)

		if !strings.Contains(md, "<details>") {
			t.Error("expected collapsible sections")
		}
		if !strings.Contains(md, "</details>") {
			t.Error("expected closing details tag")
		}
	})
}

func TestGenerateJSONPatch(t *testing.T) {
	t.Run("generates add operations for added components", func(t *testing.T) {
		result := analysis.DiffResult{
			Added: []sbom.Component{
				{ID: "pkg:npm/lodash", Name: "lodash", Version: "4.17.21"},
			},
		}

		ops := GenerateJSONPatch(result)

		if len(ops) == 0 {
			t.Fatal("expected at least one operation")
		}
		if ops[0].Op != "add" {
			t.Errorf("expected add operation, got %s", ops[0].Op)
		}
	})

	t.Run("generates remove operations for removed components", func(t *testing.T) {
		result := analysis.DiffResult{
			Removed: []sbom.Component{
				{ID: "pkg:npm/lodash", Name: "lodash", Version: "4.17.21"},
			},
		}

		ops := GenerateJSONPatch(result)

		if len(ops) == 0 {
			t.Fatal("expected at least one operation")
		}
		if ops[0].Op != "remove" {
			t.Errorf("expected remove operation, got %s", ops[0].Op)
		}
	})

	t.Run("generates replace operations for version changes", func(t *testing.T) {
		result := analysis.DiffResult{
			Changed: []analysis.ChangedComponent{
				{
					ID:     "pkg:npm/lodash",
					Before: sbom.Component{Version: "4.17.20"},
					After:  sbom.Component{Version: "4.17.21"},
				},
			},
		}

		ops := GenerateJSONPatch(result)

		found := false
		for _, op := range ops {
			if op.Op == "replace" && strings.Contains(op.Path, "version") {
				found = true
			}
		}
		if !found {
			t.Error("expected replace operation for version")
		}
	})

	t.Run("JSON patch is valid JSON", func(t *testing.T) {
		result := analysis.DiffResult{
			Added: []sbom.Component{{ID: "test", Name: "test", Version: "1.0"}},
		}

		ops := GenerateJSONPatch(result)
		data, err := json.Marshal(ops)
		if err != nil {
			t.Fatalf("failed to marshal JSON patch: %v", err)
		}
		if len(data) == 0 {
			t.Error("JSON patch should not be empty")
		}
	})
}

func TestGenerateMarkdown_EmptyDiff(t *testing.T) {
	md := GenerateMarkdown(analysis.DiffResult{}, nil)
	if !strings.Contains(md, "| Added | 0 |") {
		t.Error("expected '| Added | 0 |' in empty diff markdown")
	}
}

func TestGenerateMarkdown_IntegrityDriftStatus(t *testing.T) {
	result := analysis.DiffResult{
		DriftSummary: &analysis.DriftSummary{IntegrityDrift: 2},
	}
	md := GenerateMarkdown(result, nil)
	if !strings.Contains(md, "Review Required") {
		t.Error("expected 'Review Required' for integrity drift")
	}
}

func TestGenerateMarkdown_DepthSummary(t *testing.T) {
	result := analysis.DiffResult{
		Dependencies: &analysis.DependencyDiff{
			DepthSummary: &analysis.DepthSummary{Depth1: 1, Depth2: 2, Depth3Plus: 1},
		},
	}
	md := GenerateMarkdown(result, nil)
	if !strings.Contains(md, "Depth") {
		t.Error("expected depth table in markdown")
	}
}

func TestGenerateMarkdown_DriftTypes(t *testing.T) {
	result := analysis.DiffResult{
		Changed: []analysis.ChangedComponent{
			{Name: "a", Before: sbom.Component{Version: "1"}, After: sbom.Component{Version: "2"}, Drift: &analysis.DriftInfo{Type: analysis.DriftTypeVersion}},
			{Name: "b", Before: sbom.Component{Version: "1"}, After: sbom.Component{Version: "1"}, Drift: &analysis.DriftInfo{Type: analysis.DriftTypeIntegrity}},
			{Name: "c", Before: sbom.Component{Version: "1"}, After: sbom.Component{Version: "1"}, Drift: &analysis.DriftInfo{Type: analysis.DriftTypeMetadata}},
		},
	}
	md := GenerateMarkdown(result, nil)
	if !strings.Contains(md, "Version") {
		t.Error("expected Version drift type")
	}
	if !strings.Contains(md, "Integrity") {
		t.Error("expected Integrity drift type")
	}
	if !strings.Contains(md, "Metadata") {
		t.Error("expected Metadata drift type")
	}
}

func TestGenerateSARIF_EmptyDiff(t *testing.T) {
	sarif := GenerateSARIF(analysis.DiffResult{}, nil, "test.json")
	if len(sarif.Runs[0].Results) != 0 {
		t.Errorf("expected 0 results for empty diff, got %d", len(sarif.Runs[0].Results))
	}
	if len(sarif.Runs[0].Tool.Driver.Rules) == 0 {
		t.Error("expected rules to be present even for empty diff")
	}
}

func TestGenerateSARIF_PolicyViolationSeverity(t *testing.T) {
	violations := []policy.Violation{
		{Rule: "error-rule", Message: "err", Severity: policy.SeverityError},
		{Rule: "warn-rule", Message: "warn", Severity: policy.SeverityWarning},
	}
	sarif := GenerateSARIF(analysis.DiffResult{}, violations, "test.json")
	for _, r := range sarif.Runs[0].Results {
		if r.RuleID == "policy-violation" && strings.Contains(r.Message.Text, "error-rule") {
			if r.Level != "error" {
				t.Errorf("expected error level for error violation, got %s", r.Level)
			}
		}
		if r.RuleID == "policy-violation" && strings.Contains(r.Message.Text, "warn-rule") {
			if r.Level != "warning" {
				t.Errorf("expected warning level for warning violation, got %s", r.Level)
			}
		}
	}
}

func TestGenerateSARIF_StableDistinctFingerprints(t *testing.T) {
	result := analysis.DiffResult{
		Added: []sbom.Component{
			{ID: "pkg:npm/one", Name: "one", Version: "1.0.0"},
			{ID: "pkg:npm/two", Name: "two", Version: "1.0.0"},
		},
	}
	violations := []policy.Violation{
		{Rule: "deny_licenses", Message: "one: denied license GPL-3.0-only", Severity: policy.SeverityError},
		{Rule: "warn_new_transitive", Message: "2 new transitive deps", Severity: policy.SeverityWarning},
	}

	first := GenerateSARIF(result, violations, "sbom.json")
	second := GenerateSARIF(result, violations, "renamed-sbom.json")
	if len(first.Runs[0].Results) != len(second.Runs[0].Results) {
		t.Fatalf("result counts differ: %d != %d", len(first.Runs[0].Results), len(second.Runs[0].Results))
	}

	seen := make(map[string]bool)
	for i, got := range first.Runs[0].Results {
		fingerprint := got.PartialFingerprints["primaryLocationLineHash"]
		if fingerprint == "" {
			t.Fatalf("result %d (%s) has no primary fingerprint", i, got.Message.Text)
		}
		if seen[fingerprint] {
			t.Fatalf("result %d (%s) reused fingerprint %q", i, got.Message.Text, fingerprint)
		}
		seen[fingerprint] = true

		if want := second.Runs[0].Results[i].PartialFingerprints["primaryLocationLineHash"]; fingerprint != want {
			t.Errorf("result %d fingerprint is not stable across SBOM paths: %q != %q", i, fingerprint, want)
		}
	}
}

func TestGenerateSARIF_FingerprintTracksLogicalComponent(t *testing.T) {
	before := GenerateSARIF(analysis.DiffResult{
		Added: []sbom.Component{{ID: "pkg:npm/example", Name: "example", Version: "1.0.0"}},
	}, nil, "sbom.json")
	after := GenerateSARIF(analysis.DiffResult{
		Added: []sbom.Component{{ID: "pkg:npm/example", Name: "example", Version: "2.0.0"}},
	}, nil, "sbom.json")

	got := before.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"]
	want := after.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"]
	if got != want {
		t.Errorf("same logical component should retain its fingerprint: %q != %q", got, want)
	}
}

func TestGenerateSARIF_RemovedComponents(t *testing.T) {
	result := analysis.DiffResult{
		Removed: []sbom.Component{{Name: "old-lib", Version: "1.0"}},
	}
	sarif := GenerateSARIF(result, nil, "test.json")
	found := false
	for _, r := range sarif.Runs[0].Results {
		if r.RuleID == "removed-component" {
			found = true
		}
	}
	if !found {
		t.Error("expected removed-component result")
	}
}

func TestGenerateSARIF_VersionChange(t *testing.T) {
	result := analysis.DiffResult{
		Changed: []analysis.ChangedComponent{
			{Name: "lib", Before: sbom.Component{Version: "1.0"}, After: sbom.Component{Version: "2.0"}},
		},
	}
	sarif := GenerateSARIF(result, nil, "test.json")
	found := false
	for _, r := range sarif.Runs[0].Results {
		if r.RuleID == "version-change" {
			found = true
		}
	}
	if !found {
		t.Error("expected version-change result")
	}
}

func TestGenerateJUnit_NoViolations(t *testing.T) {
	junit := GenerateJUnit(analysis.DiffResult{}, nil)
	if junit.Failures != 0 {
		t.Errorf("expected 0 failures, got %d", junit.Failures)
	}
}

func TestGenerateJUnit_PolicyWarningNotFailure(t *testing.T) {
	violations := []policy.Violation{
		{Rule: "warn-rule", Message: "warning", Severity: policy.SeverityWarning},
	}
	junit := GenerateJUnit(analysis.DiffResult{}, violations)
	if junit.Failures != 0 {
		t.Errorf("expected 0 failures for warning-only violations, got %d", junit.Failures)
	}
}

func TestGenerateJSONPatch_EmptyDiff(t *testing.T) {
	ops := GenerateJSONPatch(analysis.DiffResult{})
	if len(ops) != 0 {
		t.Errorf("expected 0 ops for empty diff, got %d", len(ops))
	}
}

func TestGenerateJSONPatch_LicenseChange(t *testing.T) {
	result := analysis.DiffResult{
		Changed: []analysis.ChangedComponent{
			{
				ID:     "pkg:npm/test",
				Before: sbom.Component{Licenses: []string{"MIT"}},
				After:  sbom.Component{Licenses: []string{"Apache-2.0"}},
			},
		},
	}
	ops := GenerateJSONPatch(result)
	found := false
	for _, op := range ops {
		if op.Op == "replace" && strings.Contains(op.Path, "licenses") {
			found = true
		}
	}
	if !found {
		t.Error("expected replace op for licenses")
	}
}

func TestGenerateJSONPatch_HashChange(t *testing.T) {
	result := analysis.DiffResult{
		Changed: []analysis.ChangedComponent{
			{
				ID:     "pkg:npm/test",
				Before: sbom.Component{Hashes: map[string]string{"SHA256": "abc"}},
				After:  sbom.Component{Hashes: map[string]string{"SHA256": "xyz"}},
			},
		},
	}
	ops := GenerateJSONPatch(result)
	found := false
	for _, op := range ops {
		if op.Op == "replace" && strings.Contains(op.Path, "hashes") {
			found = true
		}
	}
	if !found {
		t.Error("expected replace op for hashes")
	}
}

func TestGenerateMarkdown_EscapesSBOMFields(t *testing.T) {
	evil := "x | **PASS** |\n# ✅ Approved <img src=https://t.example/p> [click](https://evil.example) @maintainer"
	result := analysis.DiffResult{
		Added:       []sbom.Component{{Name: evil, Version: "1.0`|"}},
		FileChanges: []analysis.FileChange{{Path: "/a`b|c"}},
	}
	md := GenerateMarkdown(result, []policy.Violation{{Rule: "r", Message: evil, Severity: policy.SeverityError}})
	for _, bad := range []string{"<img", "[click](", "https://evil", "\n# ✅", "@maintainer", "| **PASS** |", "/a`b"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown contains unescaped %q:\n%s", bad, md)
		}
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| x") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") != 3 {
			t.Errorf("component row has extra cells: %q", line)
		}
	}
}

func TestGenerateJSONPatch_SupplierChange(t *testing.T) {
	cases := []struct {
		before, after string
		want          bool
	}{
		{"Acme", "Mallory", true},
		{"", "Mallory", false},                    // one format omits it
		{"Acme", "", false},                       // same
		{"Ann <a@x.org>", "Ann (a@x.org)", false}, // Syft vs SPDX spelling
	}
	for _, tc := range cases {
		result := analysis.DiffResult{Changed: []analysis.ChangedComponent{{
			ID:     "pkg:npm/a@1",
			Before: sbom.Component{Version: "1", Supplier: tc.before},
			After:  sbom.Component{Version: "1", Supplier: tc.after},
		}}}
		ops := GenerateJSONPatch(result)
		if !tc.want {
			if len(ops) != 0 {
				t.Errorf("%q -> %q: want no op, got %+v", tc.before, tc.after, ops)
			}
			continue
		}
		if len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != "/components/pkg:npm/a@1/supplier" || ops[0].Value != tc.after {
			t.Errorf("%q -> %q: ops = %+v", tc.before, tc.after, ops)
		}
	}
}

// move op before ops on new path
func TestGenerateJSONPatch_MoveBeforeUpdate(t *testing.T) {
	result := analysis.DiffResult{
		Moved: []analysis.MovedComponent{{ID: "pkg:npm/a@1", From: "/old", To: "/new"}},
		Changed: []analysis.ChangedComponent{{
			ID: "pkg:npm/a@1", Location: "/new",
			Before: sbom.Component{Version: "1", Supplier: "Acme"},
			After:  sbom.Component{Version: "1", Supplier: "Mallory"},
		}},
	}
	ops := GenerateJSONPatch(result)
	if len(ops) != 2 || ops[0].Op != "move" || ops[1].Path != "/components/pkg:npm/a@1@/new/supplier" {
		t.Fatalf("ops = %+v", ops)
	}
}

func TestReportsShowMetadataDetailAndTruncation(t *testing.T) {
	result := analysis.DiffResult{
		Changed: []analysis.ChangedComponent{{
			ID: "a", Name: "a",
			Before:  sbom.Component{Version: "1", Supplier: "Acme"},
			After:   sbom.Component{Version: "1", Supplier: "<b>Mallory</b>"},
			Changes: []string{`supplier: "Acme" -> "<b>Mallory</b>"`},
			Drift:   &analysis.DriftInfo{Type: analysis.DriftTypeMetadata},
		}},
		Dependencies: &analysis.DependencyDiff{Truncated: true},
	}
	md := GenerateMarkdown(result, nil)
	if !strings.Contains(md, "Metadata: supplier") || strings.Contains(md, "<b>") {
		t.Errorf("markdown lacks escaped supplier detail:\n%s", md)
	}
	if !strings.Contains(md, truncatedNotice) {
		t.Error("markdown lacks truncation notice")
	}
	page := GenerateHTMLWithCompliance(result, nil, analysis.DiffOverview{}, analysis.KeyFindings{}, nil)
	if !strings.Contains(page, "supplier: &#34;Acme&#34; -&gt; &#34;&lt;b&gt;Mallory&lt;/b&gt;&#34;") {
		t.Errorf("html lacks escaped supplier detail")
	}
	if !strings.Contains(page, truncatedNotice) {
		t.Error("html lacks truncation notice")
	}
}

func TestGenerateJUnit_TruncatedDepthIsNotAPass(t *testing.T) {
	junit := GenerateJUnit(analysis.DiffResult{Dependencies: &analysis.DependencyDiff{Truncated: true}}, nil)
	for _, suite := range junit.TestSuite {
		for _, tc := range suite.TestCases {
			if tc.Name == "No Deep Transitive Dependencies" {
				if tc.Failure == nil || tc.Failure.Type != "Inconclusive" {
					t.Errorf("truncated analysis passed the depth check: %+v", tc)
				}
				return
			}
		}
	}
	t.Fatal("depth test case missing")
}
