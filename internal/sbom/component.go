package sbom

import (
	"encoding/json"

	"github.com/rezmoss/sbomlyze/internal/identity"
)

// SBOMInfo holds SBOM source metadata.
type SBOMInfo struct {
	OSName             string         `json:"os_name,omitempty"`
	OSVersion          string         `json:"os_version,omitempty"`
	OSPrettyName       string         `json:"os_pretty_name,omitempty"`
	OSVersionID        string         `json:"os_version_id,omitempty"` // os-release VERSION_ID, e.g. 12.10
	OSIDLike           []string       `json:"os_id_like,omitempty"`
	SourceType         string         `json:"source_type,omitempty"`
	SourceName         string         `json:"source_name,omitempty"`
	SourceID           string         `json:"source_id,omitempty"`
	SourceVersion      string         `json:"source_version,omitempty"` // e.g. image digest
	RelationshipCounts map[string]int `json:"relationship_counts,omitempty"`
	ToolName           string         `json:"tool_name,omitempty"`
	ToolVersion        string         `json:"tool_version,omitempty"`
	SchemaVersion      string         `json:"schema_version,omitempty"`
	SBOMTimestamp      string         `json:"sbom_timestamp,omitempty"`
	Format             string         `json:"format,omitempty"`       // CycloneDX, SPDX, Syft JSON
	SpecVersion        string         `json:"spec_version,omitempty"` // e.g. 1.6, SPDX-2.3
	SBOMAuthor         string         `json:"sbom_author,omitempty"`
	SearchScope        string         `json:"search_scope,omitempty"`
	FilesCount         int            `json:"files_count,omitempty"`
	// file inventory (Syft JSON, SPDX); not output
	Files []FileEntry `json:"-"`
	// Root: described comp w/ declared deps
	Root *DescribedRoot `json:"-"`

	// Compliance-only document metadata; not output.
	// SBOMAuthorContact: author email/URL when the format stores it apart from the name.
	SBOMAuthorContact string `json:"-"`
	// DocVersion: the SBOM document's own version (CycloneDX "version"); "" if the format has none.
	DocVersion string `json:"-"`
	// Lifecycles: generation context phases (CycloneDX metadata.lifecycles).
	Lifecycles []string `json:"-"`
	// Signed: the document carries an embedded signature (CycloneDX JSF).
	Signed bool `json:"-"`
}

// DescribedRoot: the SBOM's subject as a dependency-graph node
type DescribedRoot struct {
	ID   string   // component ID, as for any component
	Deps []string // IDs of its direct dependencies
}

// Component is a normalized SBOM component.
type Component struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	PURL         string            `json:"purl,omitempty"`
	Licenses     []string          `json:"licenses,omitempty"`
	CPEs         []string          `json:"cpes,omitempty"`
	Hashes       map[string]string `json:"hashes,omitempty"`
	Digests      map[string]string `json:"digests,omitempty"` // extra pkg digests by kind (go-h1, cargo-checksum)
	Dependencies []string          `json:"dependencies,omitempty"`
	DepsDeclared bool              `json:"-"` // deps declared by format, even if empty
	BOMRef       string            `json:"bom-ref,omitempty"`
	SPDXID       string            `json:"spdxid,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Supplier     string            `json:"supplier,omitempty"`
	Language     string            `json:"language,omitempty"`  // lang
	FoundBy      string            `json:"foundBy,omitempty"`   // scanner
	Type         string            `json:"type,omitempty"`      // pkg type
	Locations    []string          `json:"locations,omitempty"` // file paths
	RawJSON      json.RawMessage   `json:"-"`                   // original JSON, excluded from output
	// license.name entries; never SPDX-valid
	NonSPDXLicenses []string `json:"-"`
	// Syft primary-evidence locations
	PrimaryLocations []string `json:"-"`
	// owned file paths (contains/CONTAINS); may be shared
	OwnedFiles []string `json:"-"`
	// dpkg conffiles; ConfigKnown false if no flag
	ConfigFiles []string `json:"-"`
	ConfigKnown bool     `json:"-"`
	// Syft package type (rust-crate, go-module); ecosystem w/o PURL
	PkgType string `json:"-"`
	// SPDX 2.3 primaryPackagePurpose (CONTAINER, OPERATING-SYSTEM, ...)
	Purpose string `json:"-"`
	// Compliance-only; not output. Kept apart from Supplier, which feeds diff matching.
	// CreatorContact: email/URL of the component's creator (BSI TR-03183-2
	// §3.2.9 "Creator"/"Author", not the vendor/supplier): CycloneDX
	// manufacturer, authors, author, publisher; SPDX originator; Syft maintainer.
	CreatorContact string `json:"-"`
	// LicensesAsWritten: SPDX ids as written; compliance-only
	LicensesAsWritten []string `json:"-"`
	// DistributionHashes: deployable artifact hashes; compliance-only
	DistributionHashes map[string]string `json:"-"`
	// SupplierUnknown: producer explicitly declared unknown (SPDX NOASSERTION).
	SupplierUnknown bool `json:"-"`
	// LicenseUnknown: licence explicitly declared unknown/none (NOASSERTION, NONE, "unknown").
	LicenseUnknown bool `json:"-"`
}

// Digest kinds stored in Component.Digests.
const (
	DigestGoH1          = "go-h1"          // Go module h1 checksum (go.sum)
	DigestCargoChecksum = "cargo-checksum" // Cargo.lock crate checksum
)

// IsEvidence: file and identity-less OS entries, not packages
func (c Component) IsEvidence() bool {
	return c.Type == "file" || c.Type == "operating-system" && c.PURL == "" && len(c.CPEs) == 0
}

func (c *Component) setDigest(kind, value string) {
	if c.Digests == nil {
		c.Digests = map[string]string{}
	}
	c.Digests[kind] = value
}

// DigestSet: Hashes + Digests, keyed by kind
func (c Component) DigestSet() map[string]string {
	if len(c.Digests) == 0 {
		return c.Hashes
	}
	out := make(map[string]string, len(c.Hashes)+len(c.Digests))
	for k, v := range c.Hashes {
		out[k] = v
	}
	for k, v := range c.Digests {
		out[k] = v
	}
	return out
}

// PackageComponents drops file/os entries — they're evidence, not packages.
func PackageComponents(comps []Component) []Component {
	out := make([]Component, 0, len(comps))
	for _, c := range comps {
		if c.IsEvidence() {
			continue
		}
		out = append(out, c)
	}
	return out
}

// ToIdentity converts to ComponentIdentity.
func (c Component) ToIdentity() identity.ComponentIdentity {
	// OS bom-ref embeds the version (os:debian@12.10)
	if c.Type == "operating-system" && c.PURL == "" && len(c.CPEs) == 0 {
		return identity.ComponentIdentity{Name: "os:" + c.Name}
	}
	return identity.ComponentIdentity{
		PURL:      c.PURL,
		CPEs:      c.CPEs,
		BOMRef:    c.BOMRef,
		SPDXID:    c.SPDXID,
		Namespace: c.Namespace,
		Name:      c.Name,
	}
}

// ComputeID returns the canonical ID.
func (c *Component) ComputeID() string {
	return identity.ComputeID(c.ToIdentity())
}
