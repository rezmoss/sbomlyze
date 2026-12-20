package output

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/policy"
)

type JUnitTestSuites struct {
	XMLName   xml.Name         `xml:"testsuites"`
	Name      string           `xml:"name,attr"`
	Tests     int              `xml:"tests,attr"`
	Failures  int              `xml:"failures,attr"`
	Errors    int              `xml:"errors,attr"`
	Time      float64          `xml:"time,attr"`
	TestSuite []JUnitTestSuite `xml:"testsuite"`
}

type JUnitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Time      float64         `xml:"time,attr"`
	TestCases []JUnitTestCase `xml:"testcase"`
}

type JUnitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Time      float64       `xml:"time,attr"`
	Failure   *JUnitFailure `xml:"failure,omitempty"`
	Skipped   *JUnitSkipped `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type JUnitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Content string `xml:",chardata"`
}

type JUnitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

func pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// diffSummary: one-line change counts
func diffSummary(r analysis.DiffResult) string {
	parts := []string{
		fmt.Sprintf("added %d", len(r.Added)),
		fmt.Sprintf("removed %d", len(r.Removed)),
		fmt.Sprintf("changed %d", len(r.Changed)),
	}
	if len(r.Moved) > 0 {
		parts = append(parts, fmt.Sprintf("moved %d", len(r.Moved)))
	}
	if n := len(r.FileChanges) + len(r.FilesAdded) + len(r.FilesRemoved); n > 0 {
		parts = append(parts, fmt.Sprintf("file changes %d", n))
	}
	if d := r.DriftSummary; d != nil {
		parts = append(parts, fmt.Sprintf("drift: version %d, integrity %d, metadata %d", d.VersionDrift, d.IntegrityDrift, d.MetadataDrift))
	}
	return strings.Join(parts, ", ")
}

// GenerateJUnit: checks untimed, time 0
func GenerateJUnit(result analysis.DiffResult, violations []policy.Violation) JUnitTestSuites {
	var testCases []JUnitTestCase
	failures := 0
	errors := 0

	integrityDrift := 0
	if result.DriftSummary != nil {
		integrityDrift = result.DriftSummary.IntegrityDrift
	}
	tc := JUnitTestCase{
		Name:      "No Integrity Drift",
		ClassName: "sbomlyze.security",
	}
	if integrityDrift > 0 {
		var lines []string
		for _, c := range result.Changed {
			if c.Drift != nil && c.Drift.Type == analysis.DriftTypeIntegrity {
				lines = append(lines, fmt.Sprintf("%s %s%s: %s", c.Name, c.Before.Version, atLocation(c.Location), strings.Join(c.Changes, "; ")))
			}
		}
		tc.Failure = &JUnitFailure{
			Message: fmt.Sprintf("%d %s hash changes without version changes", integrityDrift, pick(integrityDrift, "component has", "components have")),
			Type:    "IntegrityDrift",
			Content: strings.Join(lines, "\n"),
		}
		failures++
	}
	testCases = append(testCases, tc)

	if result.FileCoverage != nil && (result.FileCoverage.OwnedFilesAfter > 0 || len(result.OwnedFileDrift) > 0) {
		tc = JUnitTestCase{
			Name:      "No Owned File Drift",
			ClassName: "sbomlyze.security",
		}
		if n := len(result.OwnedFileDrift); n > 0 {
			var lines []string
			for _, d := range result.OwnedFileDrift {
				lines = append(lines, fmt.Sprintf("%s %s%s: %d files", d.Name, d.Version, atLocation(d.Location), len(d.Files)))
			}
			tc.Failure = &JUnitFailure{
				Message: fmt.Sprintf("%d %s owned files without a version change", n, pick(n, "package changed", "packages changed")),
				Type:    "OwnedFileDrift",
				Content: strings.Join(lines, "\n"),
			}
			failures++
		}
		testCases = append(testCases, tc)
	}

	deepDeps := 0
	if result.Dependencies != nil && result.Dependencies.DepthSummary != nil {
		deepDeps = result.Dependencies.DepthSummary.Depth3Plus
	}
	tc = JUnitTestCase{
		Name:      "No Deep Transitive Dependencies",
		ClassName: "sbomlyze.dependencies",
	}
	switch {
	case deepDeps > 0:
		var lines []string
		for _, td := range result.Dependencies.TransitiveNew {
			if td.Depth >= 3 {
				lines = append(lines, fmt.Sprintf("%s (depth %d) via %s", td.Target, td.Depth, strings.Join(td.Via, " -> ")))
			}
		}
		tc.Failure = &JUnitFailure{
			Message: fmt.Sprintf("%d new %s at depth 3+", deepDeps, pick(deepDeps, "dependency", "dependencies")),
			Type:    "DeepDependency",
			Content: strings.Join(lines, "\n"),
		}
		failures++
	case result.Dependencies != nil && result.Dependencies.Truncated:
		// fail closed: depth not verified
		tc.Failure = &JUnitFailure{Message: truncatedNotice, Type: "Inconclusive"}
		failures++
	}
	testCases = append(testCases, tc)

	for _, v := range violations {
		tc := JUnitTestCase{
			Name:      fmt.Sprintf("Policy: %s", v.Rule),
			ClassName: "sbomlyze.policy",
		}
		if v.Severity == policy.SeverityError {
			tc.Failure = &JUnitFailure{
				Message: v.Message,
				Type:    "PolicyViolation",
			}
			failures++
		} else {
			tc.SystemOut = "warning: " + v.Message // warnings pass but stay visible
		}
		testCases = append(testCases, tc)
	}

	tc = JUnitTestCase{
		Name:      "SBOM Diff Summary",
		ClassName: "sbomlyze.diff",
		SystemOut: diffSummary(result),
	}
	testCases = append(testCases, tc)

	return JUnitTestSuites{
		Name:     "sbomlyze",
		Tests:    len(testCases),
		Failures: failures,
		Errors:   errors,
		TestSuite: []JUnitTestSuite{{
			Name:      "SBOM Analysis",
			Tests:     len(testCases),
			Failures:  failures,
			Errors:    errors,
			TestCases: testCases,
		}},
	}
}
