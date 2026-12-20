package output

import (
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/policy"
	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/textsafe"
)

func formatFileSize(size int64) string {
	const (
		kb = 1024
		mb = kb * 1024
		gb = mb * 1024
	)
	switch {
	case size >= gb:
		return fmt.Sprintf("%.1f GB", float64(size)/float64(gb))
	case size >= mb:
		return fmt.Sprintf("%.0f MB", float64(size)/float64(mb))
	case size >= kb:
		return fmt.Sprintf("%.0f KB", float64(size)/float64(kb))
	default:
		return fmt.Sprintf("%d B", size)
	}
}

func formatPct(count, total int) string {
	if total == 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", float64(count)/float64(total)*100)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// PrintDiffOverview prints the side-by-side comparison.
func PrintDiffOverview(overview analysis.DiffOverview) {
	b := overview.Before
	a := overview.After

	sep := strings.Repeat("=", 70)
	rows := [][3]string{
		{"File:", filepath.Base(b.FileName), filepath.Base(a.FileName)},
		{"File Size:", formatFileSize(b.FileSize), formatFileSize(a.FileSize)},
		{"Format:", orNone(formatLabel(b.Info)), orNone(formatLabel(a.Info))},
		{"Generator:", orNone(generatorLabel(b.Info)), orNone(generatorLabel(a.Info))},
		{"OS:", orNone(analysis.OSLabel(b.Info)), orNone(analysis.OSLabel(a.Info))},
		{"Source:", orNone(b.Info.SourceName), orNone(a.Info.SourceName)},
		{"Source Type:", orNone(b.Info.SourceType), orNone(a.Info.SourceType)},
	}
	// widen Before column to fit, capped; longer values keep their tail
	w := 24
	for _, r := range rows {
		w = max(w, min(len(r[1])+2, 40))
	}
	for i := range rows {
		rows[i][1] = tailTrim(rows[i][1], w-2)
	}
	row := fmt.Sprintf("%%-24s%%-%ds%%s\n", w)
	textsafe.Printf("\nSBOM Comparison\n%s\n", sep)
	textsafe.Printf(row, "", "Before", "After")
	for _, r := range rows {
		textsafe.Printf(row, r[0], r[1], r[2])
	}
	textsafe.Printf(row, "Total Components:",
		fmt.Sprintf("%d", b.Stats.TotalComponents),
		fmt.Sprintf("%d", a.Stats.TotalComponents))

	allTypes := make(map[string]bool)
	for t := range b.Stats.ByType {
		allTypes[t] = true
	}
	for t := range a.Stats.ByType {
		allTypes[t] = true
	}
	if len(allTypes) > 0 {
		types := analysis.SortedByValue(b.Stats.ByType)
		afterOnly := analysis.SortedByValue(a.Stats.ByType)
		seen := make(map[string]bool)
		for _, t := range types {
			seen[t] = true
		}
		for _, t := range afterOnly {
			if !seen[t] {
				types = append(types, t)
			}
		}
		for _, t := range types {
			bCount := b.Stats.ByType[t]
			aCount := a.Stats.ByType[t]
			diff := aCount - bCount
			diffStr := ""
			if diff > 0 {
				diffStr = fmt.Sprintf("+%d", diff)
			} else if diff < 0 {
				diffStr = fmt.Sprintf("%d", diff)
			}
			label := fmt.Sprintf("  %s:", t)
			textsafe.Printf(fmt.Sprintf("%%-24s%%-%ds%%-16s%%s\n", w), label,
				fmt.Sprintf("%d", bCount),
				fmt.Sprintf("%d", aCount),
				diffStr)
		}
	}

	textsafe.Printf("Data Quality:\n")
	textsafe.Printf(row, "  PURL Coverage:",
		formatPct(b.Stats.WithPURL, b.Stats.TotalComponents),
		formatPct(a.Stats.WithPURL, a.Stats.TotalComponents))
	textsafe.Printf(row, "  License Coverage:",
		formatPct(b.Stats.TotalComponents-b.Stats.WithoutLicense, b.Stats.TotalComponents),
		formatPct(a.Stats.TotalComponents-a.Stats.WithoutLicense, a.Stats.TotalComponents))
	textsafe.Printf(row, "  Hash Coverage:",
		formatPct(b.Stats.WithHashes, b.Stats.TotalComponents),
		formatPct(a.Stats.WithHashes, a.Stats.TotalComponents))
	textsafe.Printf(row, "  CPE Coverage:",
		formatPct(b.Stats.WithCPEs, b.Stats.TotalComponents),
		formatPct(a.Stats.WithCPEs, a.Stats.TotalComponents))
	textsafe.Printf("%s\n", sep)
}

// PrintSingleScanContext prints scan context.
func PrintSingleScanContext(info sbom.SBOMInfo) {
	hasAny := info.SchemaVersion != "" || info.SearchScope != "" || info.ToolName != "" || info.SourceType != ""
	if !hasAny {
		return
	}

	textsafe.Printf("\nScan Context:\n")
	if info.ToolName != "" {
		tool := info.ToolName
		if info.ToolVersion != "" {
			tool += " " + info.ToolVersion
		}
		textsafe.Printf("  %-20s%s\n", "Tool:", tool)
	}
	if info.SchemaVersion != "" {
		textsafe.Printf("  %-20s%s\n", "Schema:", info.SchemaVersion)
	}
	if info.SearchScope != "" {
		textsafe.Printf("  %-20s%s\n", "Scan Scope:", info.SearchScope)
	}
	if info.SourceType != "" {
		textsafe.Printf("  %-20s%s\n", "Source Type:", info.SourceType)
	}
	if info.SourceName != "" {
		textsafe.Printf("  %-20s%s\n", "Source:", info.SourceName)
	}
}

// PrintScanContext prints scan context comparison.
func PrintScanContext(overview analysis.DiffOverview) {
	b := overview.Before.Info
	a := overview.After.Info

	hasSchema := b.SchemaVersion != "" || a.SchemaVersion != ""
	hasScope := b.SearchScope != "" || a.SearchScope != ""

	if !hasSchema && !hasScope {
		return
	}

	w := max(24, len(b.SchemaVersion)+2, len(b.SearchScope)+2)
	row := fmt.Sprintf("  %%-24s%%-%ds%%s\n", w)
	textsafe.Printf("\nScan Context:\n")
	if hasSchema {
		textsafe.Printf(row, "Schema:", orNone(b.SchemaVersion), orNone(a.SchemaVersion))
	}
	if hasScope {
		textsafe.Printf(row, "Scan Scope:", orNone(b.SearchScope), orNone(a.SearchScope))
	}
}

// PrintKeyFindings prints key findings.
func PrintKeyFindings(findings analysis.KeyFindings) {
	if len(findings.Findings) == 0 {
		return
	}

	textsafe.Printf("\nKey Findings:\n")
	for _, f := range findings.Findings {
		textsafe.Printf("  %s %s\n", f.Icon, f.Message)
	}
}

// PrintPackageSamples prints package samples by type.
func PrintPackageSamples(added, removed []analysis.PackageSamplesByType) {
	if len(added) > 0 {
		textsafe.Printf("\n+ Added by type (up to 5 samples each):\n")
		for _, group := range added {
			textsafe.Printf("  %s (%d total):\n", group.Type, group.Total)
			for _, s := range group.Samples {
				textsafe.Printf("    + %s %s\n", s.Name, s.Version)
				for _, loc := range s.Locations {
					textsafe.Printf("      %s\n", loc)
				}
			}
			remaining := group.Total - len(group.Samples)
			if remaining > 0 {
				textsafe.Printf("    ...and %d more\n", remaining)
			}
		}
	}

	if len(removed) > 0 {
		textsafe.Printf("\n- Removed by type (up to 5 samples each):\n")
		for _, group := range removed {
			textsafe.Printf("  %s (%d total):\n", group.Type, group.Total)
			for _, s := range group.Samples {
				textsafe.Printf("    - %s %s\n", s.Name, s.Version)
				for _, loc := range s.Locations {
					textsafe.Printf("      %s\n", loc)
				}
			}
			remaining := group.Total - len(group.Samples)
			if remaining > 0 {
				textsafe.Printf("    ...and %d more\n", remaining)
			}
		}
	}
}

// PrintTextDiff prints the diff in text format.
func PrintTextDiff(result analysis.DiffResult) {
	if !result.HasChanges() && result.Duplicates == nil && result.Dependencies == nil {
		fmt.Println("No differences found")
		return
	}

	if result.DriftSummary != nil {
		fmt.Println("\n📊 Drift Summary:")
		if result.DriftSummary.VersionDrift > 0 {
			textsafe.Printf("  📦 Version drift:   %s\n", nouns(result.DriftSummary.VersionDrift, "component", "components"))
		}
		if result.DriftSummary.IntegrityDrift > 0 {
			textsafe.Printf("  ⚠️  Integrity drift: %s (hash changed without version change!)\n", nouns(result.DriftSummary.IntegrityDrift, "component", "components"))
		}
		if result.DriftSummary.MetadataDrift > 0 {
			textsafe.Printf("  📝 Metadata drift:  %s\n", nouns(result.DriftSummary.MetadataDrift, "component", "components"))
		}
		if result.DriftSummary.UnknownDirection > 0 {
			textsafe.Printf("  ❓ Unknown direction: %s\n", nouns(result.DriftSummary.UnknownDirection, "version change", "version changes"))
		}
		if result.DriftSummary.FileChanges > 0 {
			textsafe.Printf("  📄 File changes:    %s (not package drift)\n", nouns(result.DriftSummary.FileChanges, "file entry", "file entries"))
		}
		if result.DriftSummary.OwnedFileDrift > 0 {
			textsafe.Printf("  ⚠️  Owned file drift: %s (%s changed without a version change)\n", nouns(result.DriftSummary.OwnedFileDrift, "package", "packages"), nouns(result.DriftSummary.OwnedFilesChanged, "file", "files"))
		}
	}

	if len(result.Added) > 0 {
		textsafe.Printf("\n+ Added (%d):\n", len(result.Added))
		for _, c := range result.Added {
			textsafe.Printf("  + %s %s\n", c.Name, c.Version)
		}
	}

	if len(result.Removed) > 0 {
		textsafe.Printf("\n- Removed (%d):\n", len(result.Removed))
		for _, c := range result.Removed {
			textsafe.Printf("  - %s %s\n", c.Name, c.Version)
		}
	}

	if len(result.VersionSetChanges) > 0 {
		textsafe.Printf("\n± Version set changes (%d, listed in added/removed):\n", len(result.VersionSetChanges))
		for _, v := range result.VersionSetChanges {
			textsafe.Printf("  ± %s %v -> %v%s\n", v.Name, v.RemovedVersions, v.AddedVersions, atLocation(v.Location))
		}
	}

	if len(result.Moved) > 0 {
		textsafe.Printf("\n> Moved (%d):\n", len(result.Moved))
		for _, m := range result.Moved {
			textsafe.Printf("  > %s %s: %s -> %s\n", m.Name, m.Version, m.From, m.To)
		}
	}

	if len(result.OwnedFileDrift) > 0 {
		textsafe.Printf("\n⚠️  Owned file drift (%s, same version, files changed):\n", nouns(len(result.OwnedFileDrift), "package", "packages"))
		for _, d := range result.OwnedFileDrift {
			textsafe.Printf("  ! %s %s%s\n", d.Name, d.Version, atLocation(d.Location))
			for _, f := range d.Files {
				cfg := ""
				if f.Config == analysis.ConfigYes {
					cfg = " (config)"
				}
				textsafe.Printf("      %s %s%s\n", f.Change, f.Path, cfg)
			}
		}
	}

	if len(result.FileChanges) > 0 {
		textsafe.Printf("\n📄 File changes (%d):\n", len(result.FileChanges))
		for _, f := range result.FileChanges {
			owners := ""
			if len(f.Owners) > 0 {
				owners = " (" + strings.Join(f.Owners, ", ") + ")"
			}
			textsafe.Printf("  ~ %s%s\n", f.Path, owners)
		}
	}
	if n := len(result.FilesAdded) + len(result.FilesRemoved); n > 0 {
		textsafe.Printf("\n📄 Files added: %d, removed: %d\n", len(result.FilesAdded), len(result.FilesRemoved))
	}

	if len(result.Changed) > 0 {
		textsafe.Printf("\n~ Changed (%d):\n", len(result.Changed))
		for _, c := range result.Changed {
			driftIndicator := ""
			if c.Drift != nil {
				switch c.Drift.Type {
				case analysis.DriftTypeIntegrity:
					driftIndicator = " ⚠️  [INTEGRITY]"
				case analysis.DriftTypeVersion:
					if c.Drift.Direction == analysis.DirectionDowngrade || c.Drift.Direction == analysis.DirectionUnknown {
						driftIndicator = " [" + c.Drift.Direction + "]"
					}
				case analysis.DriftTypeMetadata:
					driftIndicator = " [metadata]"
				}
			}
			textsafe.Printf("  ~ %s%s%s\n", c.Name, atLocation(c.Location), driftIndicator)
			for _, ch := range c.Changes {
				textsafe.Printf("      %s\n", ch)
			}
		}
	}

	if result.Duplicates != nil {
		if len(result.Duplicates.Before) > 0 {
			textsafe.Printf("\n! Duplicates in first SBOM (%d):\n", len(result.Duplicates.Before))
			for _, d := range result.Duplicates.Before {
				textsafe.Printf("  ! %s: %v\n", d.Name, d.Versions)
			}
		}
		if len(result.Duplicates.After) > 0 {
			textsafe.Printf("\n! Duplicates in second SBOM (%d):\n", len(result.Duplicates.After))
			for _, d := range result.Duplicates.After {
				textsafe.Printf("  ! %s: %v\n", d.Name, d.Versions)
			}
		}
		if result.Duplicates.VersionDiff != nil {
			vd := result.Duplicates.VersionDiff
			if len(vd.NewDuplicates) > 0 {
				textsafe.Printf("\n++ New duplicate groups (%d):\n", len(vd.NewDuplicates))
				for _, d := range vd.NewDuplicates {
					textsafe.Printf("  ++ %s: %v\n", d.Name, d.Versions)
				}
			}
			if len(vd.ResolvedDuplicates) > 0 {
				textsafe.Printf("\n-- Resolved duplicate groups (%d):\n", len(vd.ResolvedDuplicates))
				for _, d := range vd.ResolvedDuplicates {
					textsafe.Printf("  -- %s: %v\n", d.Name, d.Versions)
				}
			}
			if len(vd.VersionsAdded) > 0 {
				textsafe.Printf("\n+v Versions added to duplicates:\n")
				for id, versions := range vd.VersionsAdded {
					textsafe.Printf("  %s: +%v\n", id, versions)
				}
			}
			if len(vd.VersionsRemoved) > 0 {
				textsafe.Printf("\n-v Versions removed from duplicates:\n")
				for id, versions := range vd.VersionsRemoved {
					textsafe.Printf("  %s: -%v\n", id, versions)
				}
			}
		}
		if len(result.Duplicates.Collisions) > 0 {
			textsafe.Printf("\n⚠️  Identity Collisions (%d):\n", len(result.Duplicates.Collisions))
			for _, c := range result.Duplicates.Collisions {
				textsafe.Printf("  [%s] %s\n", c.Reason, c.ID)
				for _, comp := range c.Components {
					textsafe.Printf("    - %s %s\n", comp.Name, comp.Version)
				}
			}
		}
	}

	if result.Dependencies != nil {
		if len(result.Dependencies.AddedDeps) > 0 {
			textsafe.Printf("\n>> Added dependencies:\n")
			for _, comp := range slices.Sorted(maps.Keys(result.Dependencies.AddedDeps)) {
				deps := result.Dependencies.AddedDeps[comp]
				textsafe.Printf("  %s: +%v\n", comp, deps)
			}
		}
		if len(result.Dependencies.RemovedDeps) > 0 {
			textsafe.Printf("\n<< Removed dependencies:\n")
			for _, comp := range slices.Sorted(maps.Keys(result.Dependencies.RemovedDeps)) {
				deps := result.Dependencies.RemovedDeps[comp]
				textsafe.Printf("  %s: -%v\n", comp, deps)
			}
		}

		if len(result.Dependencies.TransitiveNew) > 0 {
			textsafe.Printf("\n🔗 New transitive dependencies (%d):\n", len(result.Dependencies.TransitiveNew))
			for _, td := range result.Dependencies.TransitiveNew {
				textsafe.Printf("  + %s (depth %d)\n", td.Target, td.Depth)
				if len(td.Via) > 0 {
					textsafe.Printf("    via: %v\n", td.Via)
				}
			}
		}
		if len(result.Dependencies.TransitiveLost) > 0 {
			textsafe.Printf("\n🔓 Removed transitive dependencies (%d):\n", len(result.Dependencies.TransitiveLost))
			for _, td := range result.Dependencies.TransitiveLost {
				textsafe.Printf("  - %s (depth %d)\n", td.Target, td.Depth)
			}
		}

		if result.Dependencies.Truncated {
			textsafe.Printf("\n⚠️  Dep graph too large; transitive lists may be partial\n")
		}

		if result.Dependencies.DepthSummary != nil {
			ds := result.Dependencies.DepthSummary
			if ds.Depth1 > 0 || ds.Depth2 > 0 || ds.Depth3Plus > 0 {
				textsafe.Printf("\n📊 New deps by depth:\n")
				if ds.Depth1 > 0 {
					textsafe.Printf("  Depth 1 (direct):     %d\n", ds.Depth1)
				}
				if ds.Depth2 > 0 {
					textsafe.Printf("  Depth 2:              %d\n", ds.Depth2)
				}
				if ds.Depth3Plus > 0 {
					textsafe.Printf("  Depth 3+ (risky):     %d ⚠️\n", ds.Depth3Plus)
				}
			}
		}
	}

	fmt.Println()
}

// PrintViolations prints policy violations.
func PrintViolations(violations []policy.Violation) {
	if len(violations) == 0 {
		return
	}

	var errors, warnings []policy.Violation
	for _, v := range violations {
		if v.Severity == policy.SeverityWarning {
			warnings = append(warnings, v)
		} else {
			errors = append(errors, v)
		}
	}

	if len(errors) > 0 {
		textsafe.Printf("\n❌ Policy Errors (%d):\n", len(errors))
		for _, v := range errors {
			textsafe.Printf("  [%s] %s\n", v.Rule, v.Message)
		}
	}
	if len(warnings) > 0 {
		textsafe.Printf("\n⚠️  Policy Warnings (%d):\n", len(warnings))
		for _, v := range warnings {
			textsafe.Printf("  [%s] %s\n", v.Rule, v.Message)
		}
	}
	fmt.Println()
}

// PrintViolationsTo writes policy violations to the given writer (use os.Stderr
// to avoid corrupting structured output formats like JSON/HTML on stdout).
func PrintViolationsTo(w io.Writer, violations []policy.Violation) {
	if len(violations) == 0 {
		return
	}

	var errors, warnings []policy.Violation
	for _, v := range violations {
		if v.Severity == policy.SeverityWarning {
			warnings = append(warnings, v)
		} else {
			errors = append(errors, v)
		}
	}

	if len(errors) > 0 {
		textsafe.Fprintf(w, "\n❌ Policy Errors (%d):\n", len(errors))
		for _, v := range errors {
			textsafe.Fprintf(w, "  [%s] %s\n", v.Rule, v.Message)
		}
	}
	if len(warnings) > 0 {
		textsafe.Fprintf(w, "\n⚠️  Policy Warnings (%d):\n", len(warnings))
		for _, v := range warnings {
			textsafe.Fprintf(w, "  [%s] %s\n", v.Rule, v.Message)
		}
	}
	_, _ = fmt.Fprintln(w)
}

// nouns: "1 component", "2 components"
func nouns(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func atLocation(loc string) string {
	if loc == "" {
		return ""
	}
	return " @ " + loc
}

// tailTrim shortens s to n runes, keeping the end ("…/app/proxy").
func tailTrim(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}
