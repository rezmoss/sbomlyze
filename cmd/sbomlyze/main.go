package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/cli"
	"github.com/rezmoss/sbomlyze/internal/compliance"
	"github.com/rezmoss/sbomlyze/internal/convert"
	"github.com/rezmoss/sbomlyze/internal/output"
	"github.com/rezmoss/sbomlyze/internal/pager"
	"github.com/rezmoss/sbomlyze/internal/policy"
	"github.com/rezmoss/sbomlyze/internal/progress"
	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/tui"
	"github.com/rezmoss/sbomlyze/internal/version"
	"github.com/rezmoss/sbomlyze/internal/web"
)

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-v" {
			fmt.Println(version.Info())
			os.Exit(0)
		}
		if arg == "--help" || arg == "-h" {
			cli.PrintUsage()
			os.Exit(0)
		}
	}

	if len(os.Args) < 2 {
		cli.PrintUsage()
		os.Exit(1)
	}

	opts, err := cli.ParseArgs(os.Args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "err: %v\n", err)
		os.Exit(1)
	}

	stdinInputs := 0
	for _, path := range opts.Files {
		if path == "-" {
			stdinInputs++
		}
	}
	if stdinInputs > 1 {
		fmt.Fprintln(os.Stderr, "err: standard input ('-') may only be used once")
		os.Exit(1)
	}

	if opts.WebServer {
		port := opts.WebPort
		if port == 0 {
			port = 8080
		}
		fmt.Printf("Starting sbomlyze web server at http://localhost:%d\n", port)
		if err := web.Serve(port); err != nil {
			fmt.Fprintf(os.Stderr, "err: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if opts.Convert {
		if len(opts.Files) == 0 {
			fmt.Fprintf(os.Stderr, "err: no input for convert\n")
			os.Exit(1)
		}
		if opts.TargetFormat == "" {
			fmt.Fprintf(os.Stderr, "err: --to flag required\n")
			os.Exit(1)
		}
		targetFmt, err := convert.ParseFormat(opts.TargetFormat)
		if err != nil {
			fmt.Fprintf(os.Stderr, "err: %v\n", err)
			os.Exit(1)
		}
		comps, info, err := parseInputWithInfo(opts.Files[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "err: parse %s: %v\n", opts.Files[0], err)
			os.Exit(1)
		}
		comps = sbom.NormalizeComponents(comps)

		var w *os.File
		if opts.OutputFile != "" && opts.OutputFile != "-" {
			w, err = os.Create(opts.OutputFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "err: create output: %v\n", err)
				os.Exit(1)
			}
			defer func() { _ = w.Close() }()
		} else {
			w = os.Stdout
		}
		if err := convert.Convert(w, comps, info, targetFmt); err != nil {
			fmt.Fprintf(os.Stderr, "err: convert: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(opts.Files) == 0 {
		fmt.Fprintf(os.Stderr, "err: no input files\n")
		os.Exit(1)
	}

	if err := validateOutputFormat(opts.Format, len(opts.Files) == 1); err != nil {
		fmt.Fprintf(os.Stderr, "err: %v\n", err)
		os.Exit(1)
	}

	parseOpts := cli.ParseOptions{Strict: opts.Strict}

	if len(opts.Files) == 1 {
		spin := progress.New(opts.JSONOutput || opts.Interactive)

		spin.Start("Parsing...")
		comps, sbomInfo, err := parseFileWithOptionsAndInfo(opts.Files[0], &parseOpts)
		if err != nil {
			spin.Stop()
			fmt.Fprintf(os.Stderr, "err: parse %s: %v\n", opts.Files[0], err)
			os.Exit(1)
		}
		spin.Done(fmt.Sprintf("Parsed %d components", len(comps)))

		spin.Start("Analyzing...")
		comps = sbom.NormalizeComponents(comps)
		// file/OS entries are evidence, not pkgs
		stats := analysis.ComputeStats(sbom.PackageComponents(comps))
		findings := analysis.ComputeSingleFindings(stats, sbomInfo, comps)
		spin.Done("Done")

		if opts.Interactive {
			var warnings []string
			for _, w := range parseOpts.Warnings {
				warnings = append(warnings, w.Message)
			}
			if err := tui.Run(comps, stats, sbomInfo, warnings); err != nil {
				fmt.Fprintf(os.Stderr, "err: interactive mode: %v\n", err)
				os.Exit(1)
			}
			cli.PrintWarnings(parseOpts.Warnings) // stays visible after alt screen
			return
		}

		// Load policy when given so path/parse errors surface
		var pol policy.Policy
		havePolicy := opts.PolicyFile != ""
		if havePolicy {
			policyData, err := os.ReadFile(opts.PolicyFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "err: read policy: %v\n", err)
				os.Exit(1)
			}
			pol, err = policy.Load(policyData)
			if err != nil {
				fmt.Fprintf(os.Stderr, "err: parse policy: %v\n", err)
				os.Exit(1)
			}
			if rules := policy.DiffOnlyRules(pol); len(rules) > 0 {
				fmt.Fprintf(os.Stderr, "warning: diff-only policy rules ignored: %s\n", strings.Join(rules, ", "))
			}
		}

		p := pager.Start(opts.NoPager) // after policy errors, which exit
		defer p.Stop()

		// Evaluate on --compliance, or when policy has score thresholds (so
		// they can't be skipped by omitting the flag). Shown only on --compliance.
		var complianceReport *compliance.Report
		var complianceViolations []policy.Violation
		if opts.Compliance || (havePolicy && policy.HasComplianceRules(pol)) {
			r := compliance.Evaluate(comps, sbomInfo)
			if opts.Compliance {
				complianceReport = &r
			}
			if havePolicy {
				complianceViolations = policy.EvaluateCompliance(pol, r)
			}
		}

		switch opts.Format {
		case "json":
			out := struct {
				Info       sbom.SBOMInfo        `json:"info"`
				Findings   analysis.KeyFindings `json:"findings"`
				Stats      analysis.Stats       `json:"stats"`
				Violations []policy.Violation   `json:"violations,omitempty"`
				Compliance *compliance.Report   `json:"compliance,omitempty"`
				Warnings   []cli.ParseWarning   `json:"warnings,omitempty"`
			}{
				Info:       sbomInfo,
				Findings:   findings,
				Stats:      stats,
				Violations: complianceViolations,
				Compliance: complianceReport,
				Warnings:   parseOpts.Warnings,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(out); err != nil {
				p.Stop()
				fmt.Fprintf(os.Stderr, "err: encode JSON: %v\n", err)
				os.Exit(1)
			}
		case "html":
			fmt.Println(output.GenerateHTMLStatsWithCompliance(stats, sbomInfo, findings, complianceReport))
			cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings) // html can't carry them
		default:
			output.PrintSingleScanContext(sbomInfo)
			output.PrintKeyFindings(findings)
			analysis.PrintStats(stats)
			cli.PrintWarnings(parseOpts.Warnings)
			if complianceReport != nil {
				compliance.PrintReport(*complianceReport)
			}
		}

		if len(complianceViolations) > 0 {
			// Policy violations go to stderr (single-file mode). For non-text
			// formats, printing to stdout would corrupt the JSON/HTML output.
			w := os.Stdout
			if opts.Format == "json" || opts.Format == "html" {
				w = os.Stderr
			}
			output.PrintViolationsTo(w, complianceViolations)
			if policy.HasErrors(complianceViolations) {
				p.Stop() // os.Exit skips defer; stop pager first
				os.Exit(1)
			}
		}

		return
	}

	file1, file2 := opts.Files[0], opts.Files[1]
	spin := progress.New(opts.Format != "" && opts.Format != "text")

	spin.Start("Parsing first...")
	comps1, info1, err := parseFileWithOptionsAndInfo(file1, &parseOpts)
	if err != nil {
		spin.Stop()
		fmt.Fprintf(os.Stderr, "err: parse %s: %v\n", file1, err)
		os.Exit(1)
	}
	spin.Done(fmt.Sprintf("Parsed %d components", len(comps1)))

	spin.Start("Parsing second...")
	comps2, info2, err := parseFileWithOptionsAndInfo(file2, &parseOpts)
	if err != nil {
		spin.Stop()
		fmt.Fprintf(os.Stderr, "err: parse %s: %v\n", file2, err)
		os.Exit(1)
	}
	spin.Done(fmt.Sprintf("Parsed %d components", len(comps2)))

	spin.Start("Comparing...")
	comps1 = sbom.NormalizeComponents(comps1)
	comps2 = sbom.NormalizeComponents(comps2)

	overview := analysis.ComputeDiffOverview(file1, file2, comps1, comps2, info1, info2)
	result := analysis.DiffSBOMsWithRoots(comps1, comps2, info1.Files, info2.Files, info1.Root, info2.Root)
	result.SourceChange = analysis.SourceChangeOf(info1, info2)
	result.OSChange = analysis.OSChangeOf(info1, info2)
	analysis.ComputePackageSamples(&result)
	findings := analysis.ComputeKeyFindings(result, overview)
	spin.Done("Done")

	var violations []policy.Violation
	var pol policy.Policy
	if opts.PolicyFile != "" {
		policyData, err := os.ReadFile(opts.PolicyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "err: read policy: %v\n", err)
			os.Exit(1)
		}
		pol, err = policy.Load(policyData)
		if err != nil {
			fmt.Fprintf(os.Stderr, "err: parse policy: %v\n", err)
			os.Exit(1)
		}
		violations = policy.Evaluate(pol, result)
	}

	sbomFile := ""
	if len(opts.Files) > 1 {
		sbomFile = opts.Files[1]
	}

	// Evaluate on "after" SBOM (2nd file) on --compliance, or when policy has
	// score thresholds (can't skip via no flag). Shown only on --compliance.
	var complianceReport *compliance.Report
	if opts.Compliance || (opts.PolicyFile != "" && policy.HasComplianceRules(pol)) {
		r := compliance.Evaluate(comps2, info2)
		if opts.Compliance {
			complianceReport = &r
		}
		if opts.PolicyFile != "" {
			violations = append(violations, policy.EvaluateCompliance(pol, r)...)
		}
	}

	p := pager.Start(opts.NoPager)

	switch opts.Format {
	case "json":
		out := struct {
			Overview   analysis.DiffOverview `json:"overview"`
			Findings   analysis.KeyFindings  `json:"findings"`
			Diff       analysis.DiffResult   `json:"diff"`
			Violations []policy.Violation    `json:"violations,omitempty"`
			Compliance *compliance.Report    `json:"compliance,omitempty"`
			Warnings   []cli.ParseWarning    `json:"warnings,omitempty"`
		}{
			Overview:   overview,
			Findings:   findings,
			Diff:       result,
			Violations: violations,
			Compliance: complianceReport,
			Warnings:   parseOpts.Warnings,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			p.Stop()
			fmt.Fprintf(os.Stderr, "err: encode JSON: %v\n", err)
			os.Exit(1)
		}

	case "sarif":
		sarif := output.GenerateSARIF(result, violations, sbomFile)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sarif); err != nil {
			p.Stop()
			fmt.Fprintf(os.Stderr, "err: encode SARIF: %v\n", err)
			os.Exit(1)
		}
		cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings)

	case "junit":
		junit := output.GenerateJUnit(result, violations)
		out, err := xml.MarshalIndent(junit, "", "  ")
		if err != nil {
			p.Stop()
			fmt.Fprintf(os.Stderr, "err: encode JUnit: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(xml.Header + string(out))
		cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings)

	case "markdown", "md":
		fmt.Println(output.GenerateMarkdownWithOverviewAndCompliance(result, violations, overview, findings, complianceReport))
		cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings)

	case "html":
		fmt.Println(output.GenerateHTMLWithCompliance(result, violations, overview, findings, complianceReport))
		cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings)

	case "patch":
		patch := output.GenerateJSONPatch(result, comps1, comps2)
		out, err := json.MarshalIndent(patch, "", "  ")
		if err != nil {
			p.Stop()
			fmt.Fprintf(os.Stderr, "err: encode patch: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(out))
		cli.PrintWarningsTo(os.Stderr, parseOpts.Warnings)

	default: // text
		output.PrintDiffOverview(overview)
		output.PrintScanContext(overview)
		output.PrintKeyFindings(findings)
		output.PrintPackageSamples(result.AddedByType, result.RemovedByType)
		output.PrintTextDiff(result)
		output.PrintViolations(violations)
		cli.PrintWarnings(parseOpts.Warnings)
		if complianceReport != nil {
			compliance.PrintReport(*complianceReport)
		}
	}

	p.Stop()

	hasDiff := result.HasChanges()
	hasPolicyErrors := policy.HasErrors(violations)
	if hasDiff || hasPolicyErrors {
		os.Exit(1)
	}
}

func parseFileWithOptionsAndInfo(path string, opts *cli.ParseOptions) ([]sbom.Component, sbom.SBOMInfo, error) {
	comps, info, err := parseInputWithInfo(path)
	if err != nil {
		// unreadable input: always fatal, never a warning
		var readErr readInputError
		if opts.Strict || errors.As(err, &readErr) {
			return nil, sbom.SBOMInfo{}, err
		}
		opts.AddWarning(path, err.Error(), "")
		// partial parse: keep what was read
		if skipped := (*sbom.SkippedError)(nil); errors.As(err, &skipped) {
			return comps, info, nil
		}
		return []sbom.Component{}, sbom.SBOMInfo{}, nil
	}
	return comps, info, nil
}

// readInputError: read failed, not parse
type readInputError struct{ error }

func (e readInputError) Unwrap() error { return e.error }

func parseInputWithInfo(path string) ([]sbom.Component, sbom.SBOMInfo, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, sbom.SBOMInfo{}, readInputError{err}
	}
	return sbom.ParseDataWithInfo(data)
}

func validateOutputFormat(format string, singleSBOM bool) error {
	switch format {
	case "text", "json", "html":
		return nil
	case "sarif", "junit", "markdown", "md", "patch":
		if singleSBOM {
			return fmt.Errorf("output format %q requires two SBOMs", format)
		}
		return nil
	default:
		return fmt.Errorf("unknown output format %q (supported: text, json, sarif, junit, markdown (md), html, patch)", format)
	}
}
