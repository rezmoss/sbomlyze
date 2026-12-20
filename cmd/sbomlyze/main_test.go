package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var binaryPath string

func TestMain(m *testing.M) {
	dir, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	projectRoot := filepath.Join(dir, "..", "..")
	binaryPath = filepath.Join(projectRoot, "sbomlyze-test")

	cmd := exec.Command("go", "build", "-o", binaryPath, "./cmd/sbomlyze")
	cmd.Dir = projectRoot
	if output, err := cmd.CombinedOutput(); err != nil {
		panic("Failed to build binary: " + string(output))
	}

	code := m.Run()

	_ = os.Remove(binaryPath)

	os.Exit(code)
}

func runCLI(args ...string) (stdout, stderr string, exitCode int) {
	return runCLIWithStdin("", args...)
}

func runCLIWithStdin(stdin string, args ...string) (stdout, stderr string, exitCode int) {
	cmd := exec.Command(binaryPath, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	exitCode = 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		exitCode = exitErr.ExitCode()
	} else if err != nil {
		exitCode = 1
	}

	return outBuf.String(), errBuf.String(), exitCode
}

func testdataPath(filename string) string {
	dir, _ := os.Getwd()
	return filepath.Join(dir, "..", "..", "testdata", filename)
}

func TestVersionFlag(t *testing.T) {
	tests := []struct {
		name string
		flag string
	}{
		{"long flag", "--version"},
		{"short flag", "-v"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, _, exitCode := runCLI(tt.flag)

			if exitCode != 0 {
				t.Errorf("expected exit code 0, got %d", exitCode)
			}
			if !strings.Contains(stdout, "sbomlyze") {
				t.Errorf("expected version output to contain 'sbomlyze', got: %s", stdout)
			}
		})
	}
}

func TestHelpFlag(t *testing.T) {
	tests := []struct {
		name string
		flag string
	}{
		{"long flag", "--help"},
		{"short flag", "-h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, exitCode := runCLI(tt.flag)

			if exitCode != 0 {
				t.Errorf("expected exit code 0, got %d", exitCode)
			}
			if !strings.Contains(stderr, "Usage:") {
				t.Errorf("expected help output to contain 'Usage:', got: %s", stderr)
			}
			if !strings.Contains(stderr, "--json") {
				t.Errorf("expected help to mention --json flag")
			}
			if !strings.Contains(stderr, "--policy") {
				t.Errorf("expected help to mention --policy flag")
			}
		})
	}
}

func TestNoArgsShowsHelp(t *testing.T) {
	_, stderr, exitCode := runCLI()

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for no args, got %d", exitCode)
	}
	if !strings.Contains(stderr, "Usage:") {
		t.Errorf("expected usage message in stderr")
	}
}

func TestStatsModeText(t *testing.T) {
	stdout, _, exitCode := runCLI(testdataPath("cyclonedx-before.json"))

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
	if !strings.Contains(stdout, "SBOM Statistics") {
		t.Errorf("expected stats output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Total Components:") {
		t.Errorf("expected 'Total Components:' in output")
	}
}

func TestStatsModeJSON(t *testing.T) {
	stdout, _, exitCode := runCLI(testdataPath("cyclonedx-before.json"), "--json")

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var result struct {
		Stats struct {
			TotalComponents int `json:"total_components"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON output: %v", err)
	}
	if result.Stats.TotalComponents != 3 {
		t.Errorf("expected 3 components, got %d", result.Stats.TotalComponents)
	}
}

func TestStatsModeFromStdin(t *testing.T) {
	data, err := os.ReadFile(testdataPath("cyclonedx-before.json"))
	if err != nil {
		t.Fatal(err)
	}

	stdout, stderr, exitCode := runCLIWithStdin(string(data), "-", "--json")
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d: %s", exitCode, stderr)
	}

	var result struct {
		Stats struct {
			TotalComponents int `json:"total_components"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON output: %v", err)
	}
	if result.Stats.TotalComponents != 3 {
		t.Errorf("expected 3 components, got %d", result.Stats.TotalComponents)
	}
}

func TestStatsModeWithDifferentFormats(t *testing.T) {
	tests := []struct {
		name     string
		file     string
		expected int
	}{
		{"CycloneDX", "cyclonedx-before.json", 3},
		{"SPDX", "spdx-sample.json", 2},
		{"Syft", "syft-sample.json", 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, _, exitCode := runCLI(testdataPath(tt.file), "--json")

			if exitCode != 0 {
				t.Errorf("expected exit code 0, got %d", exitCode)
			}

			var result struct {
				Stats struct {
					TotalComponents int `json:"total_components"`
				} `json:"stats"`
			}
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Fatalf("failed to parse JSON: %v", err)
			}
			if result.Stats.TotalComponents != tt.expected {
				t.Errorf("expected %d components, got %d", tt.expected, result.Stats.TotalComponents)
			}
		})
	}
}

func TestDiffModeText(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 (differences found), got %d", exitCode)
	}

	// Check for expected diff output
	if !strings.Contains(stdout, "Added") {
		t.Errorf("expected 'Added' in diff output")
	}
	if !strings.Contains(stdout, "Removed") {
		t.Errorf("expected 'Removed' in diff output")
	}
	if !strings.Contains(stdout, "Changed") {
		t.Errorf("expected 'Changed' in diff output")
	}
	if !strings.Contains(stdout, "new-package") {
		t.Errorf("expected 'new-package' to be shown as added")
	}
	if !strings.Contains(stdout, "old-package") {
		t.Errorf("expected 'old-package' to be shown as removed")
	}
}

func TestDiffModeJSON(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--json",
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	var result struct {
		Diff struct {
			Added   []interface{} `json:"added"`
			Removed []interface{} `json:"removed"`
			Changed []interface{} `json:"changed"`
		} `json:"diff"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	if len(result.Diff.Added) != 1 {
		t.Errorf("expected 1 added, got %d", len(result.Diff.Added))
	}
	if len(result.Diff.Removed) != 1 {
		t.Errorf("expected 1 removed, got %d", len(result.Diff.Removed))
	}
	if len(result.Diff.Changed) != 1 {
		t.Errorf("expected 1 changed, got %d", len(result.Diff.Changed))
	}
}

func TestDiffModeWithStdin(t *testing.T) {
	data, err := os.ReadFile(testdataPath("cyclonedx-before.json"))
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"-", testdataPath("cyclonedx-after.json"), "--json"},
		{testdataPath("cyclonedx-after.json"), "-", "--json"},
	} {
		stdout, stderr, exitCode := runCLIWithStdin(string(data), args...)
		if exitCode != 1 {
			t.Fatalf("expected diff exit code 1, got %d: %s", exitCode, stderr)
		}
		if !json.Valid([]byte(stdout)) {
			t.Fatalf("expected valid JSON diff, got: %s", stdout)
		}
	}
}

func TestRejectsMultipleStdinInputs(t *testing.T) {
	_, stderr, exitCode := runCLIWithStdin("{}", "-", "-")
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, "may only be used once") {
		t.Fatalf("expected duplicate stdin error, got: %s", stderr)
	}
}

func TestDiffNoDifferences(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-before.json"),
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0 (no differences), got %d", exitCode)
	}
	if !strings.Contains(stdout, "No differences found") {
		t.Errorf("expected 'No differences found' message")
	}
}

func TestFormatSARIF(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--format", "sarif",
	)

	var sarif struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(stdout), &sarif); err != nil {
		t.Fatalf("failed to parse SARIF: %v", err)
	}
	if sarif.Version != "2.1.0" {
		t.Errorf("expected SARIF version 2.1.0, got %s", sarif.Version)
	}
	if len(sarif.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
	}
	if sarif.Runs[0].Tool.Driver.Name != "sbomlyze" {
		t.Errorf("expected tool name 'sbomlyze', got %s", sarif.Runs[0].Tool.Driver.Name)
	}
}

func TestFormatJUnit(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--format", "junit",
	)

	if !strings.Contains(stdout, "<?xml") {
		t.Errorf("expected XML header in JUnit output")
	}

	// Parse XML
	var junit struct {
		XMLName xml.Name `xml:"testsuites"`
		Name    string   `xml:"name,attr"`
	}
	if err := xml.Unmarshal([]byte(stdout), &junit); err != nil {
		t.Fatalf("failed to parse JUnit XML: %v", err)
	}
	if junit.Name != "sbomlyze" {
		t.Errorf("expected testsuites name 'sbomlyze', got %s", junit.Name)
	}
}

func TestFormatMarkdown(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--format", "markdown",
	)

	if !strings.Contains(stdout, "## 📦 SBOM Diff Report") {
		t.Errorf("expected markdown header")
	}
	if !strings.Contains(stdout, "### Summary") {
		t.Errorf("expected Summary section")
	}
	if !strings.Contains(stdout, "<details>") {
		t.Errorf("expected collapsible details sections")
	}
}

func TestFormatPatch(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--format", "patch",
	)

	var patch []struct {
		Op   string `json:"op"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal([]byte(stdout), &patch); err != nil {
		t.Fatalf("failed to parse JSON Patch: %v", err)
	}
	if len(patch) == 0 {
		t.Errorf("expected non-empty patch operations")
	}

	hasAdd := false
	hasRemove := false
	for _, op := range patch {
		if op.Op == "add" {
			hasAdd = true
		}
		if op.Op == "remove" {
			hasRemove = true
		}
	}
	if !hasAdd {
		t.Errorf("expected 'add' operation in patch")
	}
	if !hasRemove {
		t.Errorf("expected 'remove' operation in patch")
	}
}

func TestUnknownOutputFormat(t *testing.T) {
	_, stderr, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-before.json"),
		"--format", "not-a-format",
	)
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, `unknown output format "not-a-format"`) {
		t.Fatalf("expected unknown-format error, got: %s", stderr)
	}
}

func TestDiffOutputFormatRequiresTwoSBOMs(t *testing.T) {
	_, stderr, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		"--format", "sarif",
	)
	if exitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, `output format "sarif" requires two SBOMs`) {
		t.Fatalf("expected single-SBOM format error, got: %s", stderr)
	}
}

func TestPolicyPass(t *testing.T) {
	_, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--policy", testdataPath("test-policy.json"),
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 (differences exist), got %d", exitCode)
	}
}

func TestPolicyViolation(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--policy", testdataPath("strict-test-policy.json"),
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stdout, "Policy Errors") {
		t.Errorf("expected 'Policy Errors' in output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "deny_licenses") {
		t.Errorf("expected 'deny_licenses' violation in output")
	}
}

func TestPolicyWithJSON(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--policy", testdataPath("strict-test-policy.json"),
		"--json",
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}

	var result struct {
		Violations []struct {
			Rule     string `json:"rule"`
			Severity string `json:"severity"`
			Message  string `json:"message"`
		} `json:"violations"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON: %v\nOutput was: %s", err, stdout)
	}
	if len(result.Violations) == 0 {
		t.Errorf("expected policy violations in output, got: %s", stdout)
	}
	if result.Violations[0].Rule != "deny_licenses" {
		t.Errorf("expected deny_licenses rule, got %s", result.Violations[0].Rule)
	}
}

func TestStrictModeWithInvalidFile(t *testing.T) {
	_, stderr, exitCode := runCLI(
		testdataPath("invalid.json"),
		"--strict",
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for invalid file in strict mode, got %d", exitCode)
	}
	if !strings.Contains(stderr, "err") {
		t.Errorf("expected error message in stderr")
	}
}

func TestTolerantModeWithInvalidFile(t *testing.T) {
	stdout, _, exitCode := runCLI(
		testdataPath("invalid.json"),
		"--tolerant",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0 in tolerant mode, got %d", exitCode)
	}
	if !strings.Contains(stdout, "Total Components: 0") {
		t.Errorf("expected 0 components for invalid file in tolerant mode")
	}
}

func TestTolerantModeShowsWarnings(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("invalid.json"),
		"--tolerant",
	)

	if !strings.Contains(stdout, "Parse Warnings") {
		t.Errorf("expected parse warnings in tolerant mode output")
	}
}

func TestIntegrityDriftDetection(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-integrity-drift.json"),
		"--json",
	)

	var result struct {
		Diff struct {
			DriftSummary struct {
				IntegrityDrift int `json:"integrity_drift"`
			} `json:"drift_summary"`
		} `json:"diff"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	if result.Diff.DriftSummary.IntegrityDrift != 1 {
		t.Errorf("expected 1 integrity drift, got %d", result.Diff.DriftSummary.IntegrityDrift)
	}
}

func TestVersionDriftDetection(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--json",
	)

	var result struct {
		Diff struct {
			Changed []struct {
				Drift struct {
					Type string `json:"type"`
				} `json:"drift"`
			} `json:"changed"`
		} `json:"diff"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	if len(result.Diff.Changed) == 0 {
		t.Fatalf("expected changed components")
	}
	if result.Diff.Changed[0].Drift.Type != "version" {
		t.Errorf("expected version drift type, got %s", result.Diff.Changed[0].Drift.Type)
	}
}

func TestNonExistentFile(t *testing.T) {
	_, stderr, exitCode := runCLI("nonexistent.json", "--strict")

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for nonexistent file, got %d", exitCode)
	}
	if !strings.Contains(stderr, "err") {
		t.Errorf("expected error message for nonexistent file, got stderr: %s", stderr)
	}
}

func TestInvalidPolicyFile(t *testing.T) {
	_, stderr, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--policy", testdataPath("malformed.json"),
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1 for invalid policy, got %d", exitCode)
	}
	if !strings.Contains(stderr, "err") {
		t.Errorf("expected error message for invalid policy, got stderr: %s", stderr)
	}
}

func TestNonExistentPolicyFile(t *testing.T) {
	_, stderr, exitCode := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--policy", "nonexistent-policy.json",
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, "err") {
		t.Errorf("expected error message for nonexistent policy file")
	}
}

func TestFormatFlagShortcut(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"-f", "markdown",
	)

	if !strings.Contains(stdout, "## 📦 SBOM Diff Report") {
		t.Errorf("expected markdown output with -f shortcut")
	}
}

func TestMarkdownFormatAlias(t *testing.T) {
	stdout, _, _ := runCLI(
		testdataPath("cyclonedx-before.json"),
		testdataPath("cyclonedx-after.json"),
		"--format", "md",
	)

	if !strings.Contains(stdout, "## 📦 SBOM Diff Report") {
		t.Errorf("expected markdown output with 'md' alias")
	}
}

func TestConvertCycloneDXToSPDX(t *testing.T) {
	stdout, _, exitCode := runCLI(
		"convert", testdataPath("cyclonedx-before.json"), "--to", "spdx",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["spdxVersion"] != "SPDX-2.3" {
		t.Errorf("expected spdxVersion SPDX-2.3, got %v", result["spdxVersion"])
	}
	if result["dataLicense"] != "CC0-1.0" {
		t.Errorf("expected dataLicense CC0-1.0, got %v", result["dataLicense"])
	}
}

func TestConvertFromStdin(t *testing.T) {
	data, err := os.ReadFile(testdataPath("cyclonedx-before.json"))
	if err != nil {
		t.Fatal(err)
	}

	stdout, stderr, exitCode := runCLIWithStdin(string(data), "convert", "-", "--to", "spdx")
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d: %s", exitCode, stderr)
	}
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["spdxVersion"] != "SPDX-2.3" {
		t.Errorf("expected spdxVersion SPDX-2.3, got %v", result["spdxVersion"])
	}
}

func TestConvertSPDXToCycloneDX(t *testing.T) {
	stdout, _, exitCode := runCLI(
		"convert", testdataPath("spdx-sample.json"), "--to", "cyclonedx",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["bomFormat"] != "CycloneDX" {
		t.Errorf("expected bomFormat CycloneDX, got %v", result["bomFormat"])
	}
}

func TestConvertSyftToCycloneDX(t *testing.T) {
	stdout, _, exitCode := runCLI(
		"convert", testdataPath("syft-sample.json"), "--to", "cdx",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["bomFormat"] != "CycloneDX" {
		t.Errorf("expected bomFormat CycloneDX, got %v", result["bomFormat"])
	}
}

func TestConvertToFile(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "output.json")
	_, _, exitCode := runCLI(
		"convert", testdataPath("cyclonedx-before.json"), "--to", "spdx", "-o", tmpFile,
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	data, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("output file is not valid JSON: %v", err)
	}
	if result["spdxVersion"] != "SPDX-2.3" {
		t.Errorf("expected spdxVersion SPDX-2.3 in output file")
	}
}

func TestConvertNoTargetFormat(t *testing.T) {
	_, stderr, exitCode := runCLI(
		"convert", testdataPath("cyclonedx-before.json"),
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, "--to") {
		t.Errorf("expected error about --to flag, got: %s", stderr)
	}
}

func TestConvertNoInput(t *testing.T) {
	_, stderr, exitCode := runCLI("convert", "--to", "spdx")

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, "no input") {
		t.Errorf("expected error about no input file, got: %s", stderr)
	}
}

func TestConvertInvalidFormat(t *testing.T) {
	_, stderr, exitCode := runCLI(
		"convert", testdataPath("cyclonedx-before.json"), "--to", "bogus",
	)

	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
	if !strings.Contains(stderr, "unknown format") {
		t.Errorf("expected 'unknown format' error, got: %s", stderr)
	}
}

func TestConvertSameFormat(t *testing.T) {
	stdout, _, exitCode := runCLI(
		"convert", testdataPath("cyclonedx-before.json"), "--to", "cyclonedx",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0 for same-format conversion, got %d", exitCode)
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["bomFormat"] != "CycloneDX" {
		t.Errorf("expected CycloneDX output for self-conversion")
	}
}

func TestConvertStdoutIsValidJSON(t *testing.T) {
	stdout, _, exitCode := runCLI(
		"convert", testdataPath("syft-sample.json"), "--to", "spdx",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}

	var result interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not valid JSON: %v", err)
	}
}

// #59: malformed Syft artifact must not vanish
func TestSyftMalformedArtifact(t *testing.T) {
	doc := `{"descriptor":{"name":"syft","version":"1.0.0"},"schema":{"version":"16.0.0"},"source":{"type":"image","metadata":{}},
"artifacts":[
 {"id":"a","name":"good","version":"1.0","type":"npm","purl":"pkg:npm/good@1.0"},
 {"id":"b","name":"hidden","version":"1.0","type":"npm","licenses":"GPL-3.0"}
]}`
	path := filepath.Join(t.TempDir(), "syft.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr, code := runCLI(path, "--strict", "--no-pager")
	if code == 0 || !strings.Contains(stderr, "skipped 1 malformed artifact") {
		t.Errorf("strict: want skip failure, got %d %q", code, stderr)
	}

	stdout, _, code := runCLI(path, "--tolerant", "--no-pager")
	if code != 0 || !strings.Contains(stdout, "Total Components: 1") || !strings.Contains(stdout, "Parse Warnings") {
		t.Errorf("tolerant: want 1 comp + warning, got %d:\n%s", code, stdout)
	}
}

// structured formats: warnings to stderr
func TestStructuredFormatsReportParseWarnings(t *testing.T) {
	doc := `{"descriptor":{"name":"syft","version":"1.0.0"},"schema":{"version":"16.0.0"},"source":{"type":"image","metadata":{}},
"artifacts":[{"id":"a","name":"good","version":"1.0","type":"npm"},null]}`
	path := filepath.Join(t.TempDir(), "syft.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"markdown", "html", "sarif", "junit", "patch"} {
		stdout, stderr, _ := runCLI(path, path, "--format", format, "--tolerant", "--no-pager")
		if !strings.Contains(stderr, "Parse Warnings") {
			t.Errorf("%s: warnings missing from stderr", format)
		}
		if strings.Contains(stdout, "Parse Warnings") {
			t.Errorf("%s: warnings leaked into report stdout", format)
		}
	}
	_, stderr, _ := runCLI(path, "--format", "html", "--tolerant", "--no-pager")
	if !strings.Contains(stderr, "Parse Warnings") {
		t.Error("single-file html: warnings missing from stderr")
	}
}

// same image, 3 formats: no diff (showcase)
func TestCrossFormatSameImageNoDiff(t *testing.T) {
	file := func(ext string) string {
		return testdataPath(filepath.Join("showcase", "nginx-1.28.0-dec."+ext+".json"))
	}
	for _, pair := range [][2]string{{"syft", "cdx"}, {"syft", "spdx"}, {"cdx", "spdx"}} {
		stdout, stderr, code := runCLI(file(pair[0]), file(pair[1]), "--no-pager")
		if code != 0 || !strings.Contains(stdout, "No differences found") {
			t.Errorf("%s vs %s: exit %d, stderr %q\n%s", pair[0], pair[1], code, stderr, firstLines(stdout, 15))
		}
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	return strings.Join(lines[:min(n, len(lines))], "\n")
}

func TestMissingInputIsFatalInTolerantMode(t *testing.T) {
	for _, args := range [][]string{
		{"nonexistent.json"},
		{testdataPath("cyclonedx-before.json"), "nonexistent.json"},
		{"nonexistent-a.json", "nonexistent-b.json", "--json"},
	} {
		stdout, stderr, exitCode := runCLI(append(args, "--no-pager")...)
		if exitCode != 1 || !strings.Contains(stderr, "no such file") {
			t.Errorf("%v: exit=%d stderr=%q, want read err", args, exitCode, stderr)
		}
		if strings.Contains(stdout, "No differences found") {
			t.Errorf("%v: reported no differences for a missing input", args)
		}
	}
}

func TestMistypedFlagIsRejected(t *testing.T) {
	_, stderr, exitCode := runCLI(testdataPath("cyclonedx-before.json"), "--polcy", testdataPath("test-policy.json"))
	if exitCode != 1 || !strings.Contains(stderr, `unknown flag "--polcy"`) {
		t.Fatalf("exit=%d stderr=%q", exitCode, stderr)
	}
}

func TestConvertDashOutputWritesStdout(t *testing.T) {
	stdout, stderr, exitCode := runCLI("convert", testdataPath("syft-sample.json"), "--to", "spdx", "-o", "-")
	if exitCode != 0 || !json.Valid([]byte(stdout)) {
		t.Fatalf("exit=%d stderr=%q", exitCode, stderr)
	}
	if _, err := os.Stat("-"); err == nil {
		_ = os.Remove("-")
		t.Fatal("created a file named -")
	}
}

func TestStatsCountPackagesNotFileEntries(t *testing.T) {
	stdout, stderr, exitCode := runCLI(testdataPath("real-cyclonedx-alpine.json"), "--json")
	if exitCode != 0 {
		t.Fatalf("exit=%d stderr=%s", exitCode, stderr)
	}
	var out struct {
		Stats struct {
			Total      int            `json:"total_components"`
			ByType     map[string]int `json:"by_type"`
			WithHashes int            `json:"with_hashes"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	// 96 comps: 15 libs, 1 OS, 80 files
	if out.Stats.Total != 15 || out.Stats.ByType["file"] != 0 || out.Stats.ByType["operating-system"] != 0 {
		t.Errorf("stats=%+v, want 15 pkgs, no file/os", out.Stats)
	}
	if out.Stats.WithHashes != 0 {
		t.Errorf("with_hashes=%d: file digests counted", out.Stats.WithHashes)
	}
}

// README depth example: app is metadata.component
func TestDependencyDepthFromDescribedComponent(t *testing.T) {
	stdout, stderr, _ := runCLI(testdataPath("depth-root-before.cdx.json"), testdataPath("depth-root-after.cdx.json"), "--json")
	var out struct {
		Diff struct {
			Dependencies struct {
				TransitiveNew []struct {
					Target string   `json:"target"`
					Via    []string `json:"via"`
					Depth  int      `json:"depth"`
				} `json:"transitive_new"`
				DepthSummary map[string]int `json:"depth_summary"`
			} `json:"dependencies"`
		} `json:"diff"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("%v; stderr=%s", err, stderr)
	}
	want := map[string]int{"pkg:npm/lodash": 2, "pkg:npm/underscore": 3, "pkg:npm/deep-lib": 4}
	got := map[string]int{}
	for _, d := range out.Diff.Dependencies.TransitiveNew {
		got[d.Target] = d.Depth
		if d.Via[0] != "pkg:npm/app" {
			t.Errorf("%s via %v, want path from pkg:npm/app", d.Target, d.Via)
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s depth %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	if s := out.Diff.Dependencies.DepthSummary; s["depth_2"] != 1 || s["depth_3_plus"] != 2 {
		t.Errorf("depth_summary = %v", s)
	}
}
