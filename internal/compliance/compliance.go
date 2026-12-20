// Package compliance scores SBOM completeness vs NTIA Minimum Elements (2021),
// CISA 2026 Minimum Elements, and BSI TR-03183-2 (v2.1.0).
package compliance

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/textsafe"
)

// Standard identifies a compliance framework.
type Standard string

const (
	StandardNTIA Standard = "NTIA"
	StandardCISA Standard = "CISA"
	StandardBSI  Standard = "BSI-TR-03183"
)

// CheckResult holds the result of a single compliance check.
type CheckResult struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Passed      bool   `json:"passed"`
	Details     string `json:"details,omitempty"`
}

// FrameworkResult holds all check results for one standard.
type FrameworkResult struct {
	Standard Standard      `json:"standard"`
	Score    int           `json:"score"`     // 0-100 percentage
	MaxScore int           `json:"max_score"` // always 100
	Passed   int           `json:"passed"`
	Total    int           `json:"total"`
	Checks   []CheckResult `json:"checks"`
}

// Report holds compliance results across all standards.
type Report struct {
	NTIA    *FrameworkResult `json:"ntia,omitempty"`
	CISA    *FrameworkResult `json:"cisa,omitempty"`
	BSI     *FrameworkResult `json:"bsi_tr03183,omitempty"`
	Overall int              `json:"overall_score"` // average across evaluated standards
}

// Evaluate scores SBOM completeness vs all standards. file/os comps excluded.
func Evaluate(comps []sbom.Component, info sbom.SBOMInfo) Report {
	comps = sbom.PackageComponents(comps)
	report := Report{
		NTIA: evaluateNTIA(comps, info),
		CISA: evaluateCISA(comps, info),
		BSI:  evaluateBSI(comps, info),
	}

	var sum int
	var count int
	if report.NTIA != nil {
		sum += report.NTIA.Score
		count++
	}
	if report.CISA != nil {
		sum += report.CISA.Score
		count++
	}
	if report.BSI != nil {
		sum += report.BSI.Score
		count++
	}
	if count > 0 {
		report.Overall = sum / count
	}

	return report
}

// --- NTIA Minimum Elements (2021) ---
// 7 data fields: supplier name, component name, version, other unique IDs,
// dependency relationship, SBOM author, timestamp. Report has no § numbers.

func evaluateNTIA(comps []sbom.Component, info sbom.SBOMInfo) *FrameworkResult {
	if len(comps) == 0 {
		return nil
	}

	total := len(comps)

	withName := countWith(comps, func(c sbom.Component) bool { return c.Name != "" })
	withVersion := countWith(comps, func(c sbom.Component) bool { return c.Version != "" })
	withSupplier := countWith(comps, func(c sbom.Component) bool { return c.Supplier != "" })
	withUniqueID := countWith(comps, hasLookupIdentifier)
	depCoverage := depGraphCoverage(comps)
	// NTIA allows the author to be a tool, so ToolName qualifies
	hasAuthor := info.SBOMAuthor != "" || info.ToolName != ""

	checks := []CheckResult{
		componentCheck("ntia-name", "Component Name",
			"NTIA Minimum Elements (2021) requires the name assigned to each component by its supplier",
			withName, total),
		componentCheck("ntia-version", "Component Version",
			"NTIA Minimum Elements (2021) requires a version identifier for each component",
			withVersion, total),
		componentCheck("ntia-supplier", "Supplier Name",
			"NTIA Minimum Elements (2021) requires the name of the entity that creates and identifies each component",
			withSupplier, total),
		componentCheck("ntia-unique-id", "Other Unique Identifiers",
			"NTIA Minimum Elements (2021) lists lookup identifiers (PURL, CPE, SWID) to include where they exist",
			withUniqueID, total),
		componentCheck("ntia-dep-relation", "Dependency Relationship",
			"NTIA Minimum Elements (2021) requires dependency relationships covering at least all top-level dependencies",
			depCoverage, total),
		sbomCheck("ntia-author", "SBOM Author",
			"NTIA Minimum Elements (2021) requires the entity (or tool) that created the SBOM data",
			hasAuthor, authorValue(info)),
		timestampCheck("ntia-timestamp", "SBOM Timestamp",
			"NTIA Minimum Elements (2021) requires the date and time of SBOM data assembly",
			info.SBOMTimestamp),
	}

	return buildFrameworkResult(StandardNTIA, checks)
}

// --- CISA 2026 Minimum Elements (v2.1, July 2026) ---
// 17 data fields: 9 SBOM metadata, 8 component data. Where the guidance asks the
// author to state "unknown" (producer, licence), an explicit unknown counts.
// Generation context is read from CycloneDX metadata.lifecycles; SPDX 2.x and
// Syft JSON have no equivalent field. Only embedded signatures are visible.

func evaluateCISA(comps []sbom.Component, info sbom.SBOMInfo) *FrameworkResult {
	if len(comps) == 0 {
		return nil
	}

	total := len(comps)

	withName := countWith(comps, func(c sbom.Component) bool { return c.Name != "" })
	withVersion := countWith(comps, func(c sbom.Component) bool { return c.Version != "" })
	withProducer := countWith(comps, func(c sbom.Component) bool { return c.Supplier != "" || c.SupplierUnknown })
	unknownProducer := countWith(comps, func(c sbom.Component) bool { return c.Supplier == "" && c.SupplierUnknown })
	withUniqueID := countWith(comps, hasLookupIdentifier)
	withLicense := countWith(comps, func(c sbom.Component) bool { return len(c.Licenses) > 0 || c.LicenseUnknown })
	unknownLicense := countWith(comps, func(c sbom.Component) bool { return len(c.Licenses) == 0 && c.LicenseUnknown })
	withHash := countWith(comps, func(c sbom.Component) bool { return hasHexHash(c, nil) })
	withApprovedHash := countWith(comps, func(c sbom.Component) bool { return hasHexHash(c, isApprovedHashAlgorithm) })
	depCoverage := depGraphCoverage(comps)

	checks := []CheckResult{
		componentCheck("cisa-name", "Component Name",
			"CISA 2026 Minimum Elements requires the name assigned to each component by its producer",
			withName, total),
		componentCheck("cisa-version", "Component Version",
			"CISA 2026 Minimum Elements requires a version identifier for each component (or an explicit unknown)",
			withVersion, total),
		componentCheckUnknown("cisa-supplier", "Component Producer",
			"CISA 2026 Minimum Elements requires the entity that created each component, or an explicit statement that the producer is unknown",
			withProducer, unknownProducer, total),
		componentCheck("cisa-unique-id", "Component Identifiers",
			"CISA 2026 Minimum Elements requires at least one software identifier per component (PURL and CPE preferred)",
			withUniqueID, total),
		componentCheck("cisa-dep-relation", "Dependency Relationship",
			"CISA 2026 Minimum Elements requires relationships between components to build a dependency graph",
			depCoverage, total),
		componentCheckUnknown("cisa-license", "Component License",
			"CISA 2026 Minimum Elements requires the licence(s) of each component, or an explicit statement that they are unknown",
			withLicense, unknownLicense, total),
		componentCheck("cisa-hash", "Component Hash Value",
			"CISA 2026 Minimum Elements requires a hex-encoded cryptographic hash of each executable component artifact",
			withHash, total),
		componentCheck("cisa-hash-alg", "Component Hash Algorithm",
			"CISA 2026 Minimum Elements requires the hash algorithm, which should be NIST-approved (SHA-2 or SHA-3)",
			withApprovedHash, total),
		sbomCheck("cisa-author", "SBOM Author",
			"CISA 2026 Minimum Elements requires the entity that created the SBOM data (distinct from the tool)",
			info.SBOMAuthor != "", info.SBOMAuthor),
		sbomCheckDetail("cisa-signature", "SBOM Author Signature",
			"CISA 2026 Minimum Elements requires a digital signature attributable to the SBOM author",
			info.Signed, signatureDetail(info)),
		sbomCheck("cisa-format-name", "SBOM Data Format Name",
			"CISA 2026 Minimum Elements requires the name of the SBOM data format",
			info.Format != "", info.Format),
		sbomCheck("cisa-format-version", "SBOM Data Format Version",
			"CISA 2026 Minimum Elements requires the version of the SBOM data format",
			info.SpecVersion != "", info.SpecVersion),
		sbomCheckDetail("cisa-context", "SBOM Generation Context",
			"CISA 2026 Minimum Elements requires the lifecycle phase the SBOM was generated in (e.g. before build, build, after build)",
			len(info.Lifecycles) > 0, generationContextDetail(info)),
		timestampCheck("cisa-timestamp", "SBOM Timestamp",
			"CISA 2026 Minimum Elements requires the date and time of the most recent SBOM update (RFC 9557)",
			info.SBOMTimestamp),
		sbomCheck("cisa-tool", "SBOM Tool Name",
			"CISA 2026 Minimum Elements requires the name of the tool used to generate the SBOM",
			info.ToolName != "", info.ToolName),
		sbomCheck("cisa-tool-version", "SBOM Tool Version",
			"CISA 2026 Minimum Elements requires the version of the tool used to generate the SBOM",
			info.ToolVersion != "", info.ToolVersion),
		sbomCheckDetail("cisa-sbom-version", "SBOM Version",
			"CISA 2026 Minimum Elements requires a version identifier for the SBOM document itself",
			info.DocVersion != "", sbomVersionDetail(info)),
	}

	return buildFrameworkResult(StandardCISA, checks)
}

// --- BSI TR-03183-2 (v2.1.0, 2025) ---
// §4: CycloneDX 1.6+ or SPDX 3.0.1+. §5.2.1: SBOM creator (email/URL), timestamp. §5.2.2: component creator,
// name, version, deps w/ completeness, SPDX licences (§6.1), SHA-512 hash.
// §5.2.4: CPE/PURL if they exist.
// Not parsed, so unchecked: filename, exec/archive/structured props, dep
// completeness flags, source/deployable URIs.

func evaluateBSI(comps []sbom.Component, info sbom.SBOMInfo) *FrameworkResult {
	if len(comps) == 0 {
		return nil
	}

	total := len(comps)

	withName := countWith(comps, func(c sbom.Component) bool { return c.Name != "" })
	withVersion := countWith(comps, func(c sbom.Component) bool { return c.Version != "" })
	// BSI 5.2.2: creator email/URL, not supplier
	withCreatorContact := countWith(comps, func(c sbom.Component) bool {
		return hasContact(c.CreatorContact)
	})
	withUniqueID := countWith(comps, hasLookupIdentifier)
	withLicense := countWith(comps, hasValidSPDXLicenses)
	withSHA512 := countWith(comps, func(c sbom.Component) bool { return hasHashValue(c, isSHA512) })
	depCoverage := depGraphCoverage(comps)
	// §5.2.1 needs creator email (or URL); a bare name/tool fails
	hasCreatorContact := hasContact(info.SBOMAuthor) || hasContact(info.SBOMAuthorContact)

	formatOK, formatDetail := bsiFormat(info)
	checks := []CheckResult{
		sbomCheckDetail("bsi-format", "SBOM Format",
			"BSI TR-03183-2 §4 requires CycloneDX 1.6 or higher, or SPDX 3.0.1 or higher, in JSON or XML",
			formatOK, formatDetail),
		componentCheck("bsi-name", "Component Name",
			"BSI TR-03183-2 §5.2.2 requires a component name (or the actual filename if unnamed)",
			withName, total),
		componentCheck("bsi-version", "Component Version",
			"BSI TR-03183-2 §5.2.2 requires a version identifier",
			withVersion, total),
		componentCheck("bsi-creator", "Component Creator",
			"BSI TR-03183-2 §5.2.2 requires the creator of each component (email or URL contact)",
			withCreatorContact, total),
		componentCheck("bsi-unique-id", "Unique Identifiers",
			"BSI TR-03183-2 §5.2.4 requires identifiers such as CPE or PURL where they exist",
			withUniqueID, total),
		componentCheck("bsi-license", "Distribution Licences",
			"BSI TR-03183-2 §5.2.2 requires distribution licences, expressed as SPDX identifiers per §6.1 (custom ids as LicenseRef-<entity>-... or LicenseRef-scancode-...)",
			withLicense, total),
		componentCheck("bsi-sha512", "SHA-512 Hash",
			"BSI TR-03183-2 §5.2.2 requires a SHA-512 checksum of each deployable component",
			withSHA512, total),
		componentCheck("bsi-dep-relation", "Dependency Relationship",
			"BSI TR-03183-2 §5.2.2 requires per-component dependency enumeration with completeness indication",
			depCoverage, total),
		sbomCheck("bsi-author", "SBOM Creator Contact",
			"BSI TR-03183-2 §5.2.1 requires the email address (or URL) of the SBOM creator — a tool name does not qualify",
			hasCreatorContact, creatorContactValue(info)),
		timestampCheck("bsi-timestamp", "SBOM Timestamp",
			"BSI TR-03183-2 §5.2.1 requires the date/time of SBOM compilation",
			info.SBOMTimestamp),
	}

	return buildFrameworkResult(StandardBSI, checks)
}

// bsiFormat: BSI 4: CDX>=1.6, SPDX>=3.0.1
func bsiFormat(info sbom.SBOMInfo) (bool, string) {
	label := formatLabel(info)
	var minimum []int
	switch info.Format {
	case "CycloneDX":
		minimum = []int{1, 6}
	case "SPDX":
		minimum = []int{3, 0, 1}
	default:
		return false, label + " (needs CycloneDX 1.6+ or SPDX 3.0.1+)"
	}
	v, ok := parseVersion(strings.TrimPrefix(info.SpecVersion, "SPDX-"))
	if !ok {
		return false, label + " (unknown format version)"
	}
	if compareVersions(v, minimum) < 0 {
		return false, label + " (needs CycloneDX 1.6+ or SPDX 3.0.1+)"
	}
	return true, label
}

func parseVersion(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	var out []int
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// compareVersions: numeric, missing parts are 0
func compareVersions(a, b []int) int {
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return cmp.Compare(x, y)
		}
	}
	return 0
}

// --- Helpers ---

// authorValue returns the best author identifier for display.
func authorValue(info sbom.SBOMInfo) string {
	if info.SBOMAuthor != "" {
		return info.SBOMAuthor
	}
	return info.ToolName
}

// creatorContactValue: author with its separately stored contact, e.g. "Acme <sbom@acme.example>"
func creatorContactValue(info sbom.SBOMInfo) string {
	if info.SBOMAuthorContact == "" || strings.Contains(info.SBOMAuthor, info.SBOMAuthorContact) {
		return info.SBOMAuthor
	}
	if info.SBOMAuthor == "" {
		return info.SBOMAuthorContact
	}
	return info.SBOMAuthor + " <" + info.SBOMAuthorContact + ">"
}

func signatureDetail(info sbom.SBOMInfo) string {
	if info.Signed {
		return "embedded signature present"
	}
	return "no embedded signature (detached signatures are not visible in the document)"
}

func generationContextDetail(info sbom.SBOMInfo) string {
	if len(info.Lifecycles) > 0 {
		return strings.Join(info.Lifecycles, ", ")
	}
	if info.Format == "CycloneDX" {
		return "missing (metadata.lifecycles)"
	}
	return "missing (" + formatLabel(info) + " has no lifecycle field)"
}

func sbomVersionDetail(info sbom.SBOMInfo) string {
	if info.DocVersion != "" {
		return info.DocVersion
	}
	if info.Format == "CycloneDX" {
		return "missing"
	}
	return "missing (" + formatLabel(info) + " has no document version field)"
}

func formatLabel(info sbom.SBOMInfo) string {
	if info.Format == "" {
		return "this format"
	}
	return strings.TrimSpace(info.Format + " " + info.SpecVersion)
}

// hasContact: has email or URL
func hasContact(s string) bool {
	return strings.Contains(s, "@") ||
		strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "https://")
}

// hasLookupIdentifier: external lookup key (PURL/CPE). bom-ref/SPDXID excluded
// on purpose — every doc has them, so they'd make the check always pass.
func hasLookupIdentifier(c sbom.Component) bool {
	return c.PURL != "" || len(c.CPEs) > 0
}

// hasValidSPDXLicenses: valid SPDX, namespaced LicenseRefs
func hasValidSPDXLicenses(c sbom.Component) bool {
	lics := c.Licenses
	if len(c.LicensesAsWritten) > 0 {
		lics = c.LicensesAsWritten // the document's ids, before name resolution
	}
	if len(lics) == 0 || len(c.NonSPDXLicenses) > 0 {
		return false
	}
	if valid, _ := spdxexp.ValidateLicenses(lics); !valid {
		return false
	}
	for _, l := range lics {
		for _, w := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(l)) {
			if !bsiLicenseRef(w) {
				return false
			}
		}
	}
	return true
}

// bsiLicenseRef: BSI 6.1 needs LicenseRef-<ns>-<id>
func bsiLicenseRef(word string) bool {
	if _, ref, ok := strings.Cut(word, ":"); ok && strings.HasPrefix(word, "DocumentRef-") {
		word = ref
	}
	rest, ok := strings.CutPrefix(word, "LicenseRef-")
	if !ok {
		return true
	}
	ns, id, ok := strings.Cut(rest, "-")
	return ok && ns != "" && id != ""
}

// artifactHashes: comp + distribution hashes (BSI T9)
func artifactHashes(c sbom.Component) []map[string]string {
	return []map[string]string{c.Hashes, c.DistributionHashes}
}

// hasHashValue: a non-empty hash value, optionally limited to some algorithms
func hasHashValue(c sbom.Component, algo func(string) bool) bool {
	for _, hashes := range artifactHashes(c) {
		for a, v := range hashes {
			if strings.TrimSpace(v) != "" && (algo == nil || algo(a)) {
				return true
			}
		}
	}
	return false
}

var hexValue = regexp.MustCompile(`^[0-9A-Fa-f]+$`)

// hasHexHash: a hex-encoded hash value (CISA 2026), optionally limited to some algorithms
func hasHexHash(c sbom.Component, algo func(string) bool) bool {
	for _, hashes := range artifactHashes(c) {
		for a, v := range hashes {
			if hexValue.MatchString(strings.TrimSpace(v)) && (algo == nil || algo(a)) {
				return true
			}
		}
	}
	return false
}

func hashAlgorithmKey(a string) string {
	return strings.NewReplacer("-", "", "_", "", "/", "", " ", "").Replace(strings.ToUpper(a))
}

func isSHA512(a string) bool { return hashAlgorithmKey(a) == "SHA512" }

// isApprovedHashAlgorithm: NIST-approved SHA-2 (FIPS 180-4) and SHA-3 (FIPS 202);
// MD5, SHA-1 and non-NIST hashes do not qualify
func isApprovedHashAlgorithm(a string) bool {
	switch hashAlgorithmKey(a) {
	case "SHA224", "SHA256", "SHA384", "SHA512", "SHA512224", "SHA512256",
		"SHA3224", "SHA3256", "SHA3384", "SHA3512":
		return true
	}
	return false
}

// rfc9557Suffix: trailing RFC 9557 suffix tags, e.g. "[Europe/Paris][u-ca=iso8601]"
var rfc9557Suffix = regexp.MustCompile(`(\[[^\[\]]*\])+$`)

// validTimestamp: RFC 3339 date-time, optionally with RFC 9557 suffix tags.
// CycloneDX (date-time) and SPDX (created) both require RFC 3339.
func validTimestamp(s string) bool {
	s = rfc9557Suffix.ReplaceAllString(strings.TrimSpace(s), "")
	if s == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339, strings.ToUpper(s))
	return err == nil
}

// depGraphCoverage counts components in the dep graph (declare deps or are
// a dep of another). One stray edge isn't enough — all must be covered.
func depGraphCoverage(comps []sbom.Component) int {
	children := make(map[string]bool)
	for _, c := range comps {
		for _, d := range c.Dependencies {
			children[d] = true
		}
	}
	n := 0
	for _, c := range comps {
		if c.DepsDeclared || len(c.Dependencies) > 0 || children[c.ID] {
			n++
		}
	}
	return n
}

func countWith(comps []sbom.Component, pred func(sbom.Component) bool) int {
	n := 0
	for _, c := range comps {
		if pred(c) {
			n++
		}
	}
	return n
}

func componentCheck(id, name, desc string, passedCount, total int) CheckResult {
	passed := passedCount == total
	details := fmt.Sprintf("%d/%d components", passedCount, total)
	if passed {
		details = fmt.Sprintf("All %d components", total)
	}
	return CheckResult{
		ID:          id,
		Name:        name,
		Description: desc,
		Passed:      passed,
		Details:     details,
	}
}

// componentCheckUnknown: componentCheck that reports how many passed only via an explicit unknown
func componentCheckUnknown(id, name, desc string, passedCount, unknownCount, total int) CheckResult {
	r := componentCheck(id, name, desc, passedCount, total)
	if unknownCount > 0 {
		r.Details += fmt.Sprintf(" (%d explicitly unknown)", unknownCount)
	}
	return r
}

func sbomCheck(id, name, desc string, passed bool, value string) CheckResult {
	details := "present"
	if !passed {
		details = "missing"
	}
	if value != "" && passed {
		details = value
	}
	return sbomCheckDetail(id, name, desc, passed, details)
}

func sbomCheckDetail(id, name, desc string, passed bool, details string) CheckResult {
	return CheckResult{
		ID:          id,
		Name:        name,
		Description: desc,
		Passed:      passed,
		Details:     details,
	}
}

// timestampCheck: present and a valid RFC 3339 / RFC 9557 date-time
func timestampCheck(id, name, desc, value string) CheckResult {
	switch {
	case strings.TrimSpace(value) == "":
		return sbomCheckDetail(id, name, desc, false, "missing")
	case !validTimestamp(value):
		return sbomCheckDetail(id, name, desc, false, "invalid: "+value)
	default:
		return sbomCheckDetail(id, name, desc, true, value)
	}
}

func buildFrameworkResult(standard Standard, checks []CheckResult) *FrameworkResult {
	passed := 0
	for _, c := range checks {
		if c.Passed {
			passed++
		}
	}
	total := len(checks)
	score := 0
	if total > 0 {
		score = passed * 100 / total
	}
	return &FrameworkResult{
		Standard: standard,
		Score:    score,
		MaxScore: 100,
		Passed:   passed,
		Total:    total,
		Checks:   checks,
	}
}

// PrintReport prints a text compliance report.
func PrintReport(report Report) {
	printFrameworkReport(report.NTIA)
	printFrameworkReport(report.CISA)
	printFrameworkReport(report.BSI)

	textsafe.Printf("\n📊 Overall Compliance Score: %d/100\n", report.Overall)
}

func printFrameworkReport(fr *FrameworkResult) {
	if fr == nil {
		return
	}

	textsafe.Printf("\n%c %s Compliance\n", frameworkIcon(fr.Score), fr.Standard)
	textsafe.Printf("%s\n", strings.Repeat("=", 40))
	textsafe.Printf("Score: %d/%d (%d/%d checks passed)\n\n", fr.Score, fr.MaxScore, fr.Passed, fr.Total)

	for _, c := range fr.Checks {
		icon := "✅"
		if !c.Passed {
			icon = "❌"
		}
		textsafe.Printf("  %s %-30s %s\n", icon, c.Name, c.Details)
		if !c.Passed {
			textsafe.Printf("     %s\n", c.Description)
		}
	}
}

func frameworkIcon(score int) rune {
	switch {
	case score >= 90:
		return '🟢'
	case score >= 70:
		return '🟡'
	case score >= 50:
		return '🟠'
	default:
		return '🔴'
	}
}
