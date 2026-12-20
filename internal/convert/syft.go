package convert

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/version"
)

type syftDocument struct {
	Artifacts             []syftArtifact     `json:"artifacts"`
	ArtifactRelationships []syftRelationship `json:"artifactRelationships"`
	Files                 []syftFile         `json:"files"`
	Source                syftSource         `json:"source"`
	Distro                syftDistro         `json:"distro"`
	Descriptor            syftDescriptor     `json:"descriptor"`
	Schema                syftSchema         `json:"schema"`
}

// syft schema File: id and location required
type syftFile struct {
	ID       string          `json:"id"`
	Location syftCoordinates `json:"location"`
	Digests  []syftDigest    `json:"digests,omitempty"`
}

type syftCoordinates struct {
	Path string `json:"path"`
}

type syftDigest struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type syftArtifact struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Version      string         `json:"version"`
	Type         string         `json:"type"`
	FoundBy      string         `json:"foundBy"`
	Locations    []syftLocation `json:"locations"`
	Licenses     []syftLicense  `json:"licenses"`
	Language     string         `json:"language"`
	CPEs         []syftCPE      `json:"cpes"`
	PURL         string         `json:"purl"`
	MetadataType string         `json:"metadataType,omitempty"`
	Metadata     any            `json:"metadata,omitempty"`
}

// syft schema Location: path and accessPath required
type syftLocation struct {
	Path        string            `json:"path"`
	AccessPath  string            `json:"accessPath"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// syft schema License: all five fields required
type syftLicense struct {
	Value          string         `json:"value"`
	SPDXExpression string         `json:"spdxExpression"`
	Type           string         `json:"type"`
	URLs           []string       `json:"urls"`
	Locations      []syftLocation `json:"locations"`
}

type syftCPE struct {
	CPE string `json:"cpe"`
}

type syftRelationship struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
	Type   string `json:"type"`
}

// syft Source: all fields required
type syftSource struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Version  string         `json:"version"`
	Type     string         `json:"type"`
	Metadata map[string]any `json:"metadata"`
}

type syftDistro struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	PrettyName string   `json:"prettyName"`
	VersionID  string   `json:"versionID,omitempty"`
	IDLike     []string `json:"idLike"`
}

type syftDescriptor struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type syftSchema struct {
	Version string `json:"version"`
	URL     string `json:"url"`
}

// Syft JSON output
func WriteSyft(w io.Writer, comps []sbom.Component, info sbom.SBOMInfo) error {
	doc := syftDocument{
		Artifacts:             make([]syftArtifact, 0, len(comps)),
		ArtifactRelationships: make([]syftRelationship, 0),
		Files:                 make([]syftFile, 0),
		Source: syftSource{
			ID:       info.SourceID,
			Name:     info.SourceName,
			Type:     info.SourceType,
			Version:  info.SourceVersion,
			Metadata: map[string]any{},
		},
		Distro: syftDistro{
			Name:       info.OSName,
			Version:    info.OSVersion,
			PrettyName: info.OSPrettyName,
			VersionID:  info.OSVersionID,
			IDLike:     nonNil(info.OSIDLike),
		},
		Descriptor: syftDescriptor{
			Name:    "sbomlyze",
			Version: version.Short(),
		},
		Schema: syftSchema{
			Version: "16.0.16",
			URL:     "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.16.json",
		},
	}

	comps, inventory := splitInventory(comps, info.Files)
	// identity-less OS is distro, not pkg
	comps = slices.DeleteFunc(comps, func(c sbom.Component) bool { return c.IsEvidence() })
	alloc := newIDAllocator() // artifacts and files share one namespace
	ids := uniqueRefs(comps, func(c sbom.Component) string { return syftArtifactID(c, 0) }, alloc)
	idToArtifactID := make(map[string]string, len(comps))
	for i, c := range comps {
		a := componentToSyftArtifact(c, i)
		a.ID = ids[i]
		doc.Artifacts = append(doc.Artifacts, a)
		if _, ok := idToArtifactID[c.ID]; !ok {
			idToArtifactID[c.ID] = a.ID
		}
	}

	for i, c := range comps {
		parentID := ids[i]
		seen := map[string]bool{}
		for _, depID := range c.Dependencies {
			childID, ok := idToArtifactID[depID]
			if !ok || seen[childID] {
				continue
			}
			seen[childID] = true
			// syft: dependency is the parent
			doc.ArtifactRelationships = append(doc.ArtifactRelationships, syftRelationship{
				Parent: childID,
				Child:  parentID,
				Type:   "dependency-of",
			})
		}
	}

	fids, fileByPath := fileIDs(inventory, "file-", alloc)
	for i, f := range inventory {
		sf := syftFile{ID: fids[i], Location: syftCoordinates{Path: f.Path}}
		for _, algo := range sortedHashes(f.Hashes) {
			sf.Digests = append(sf.Digests, syftDigest{Algorithm: strings.ToLower(strings.ReplaceAll(algo, "-", "")), Value: f.Hashes[algo]})
		}
		doc.Files = append(doc.Files, sf)
	}
	for i, c := range comps {
		for _, path := range c.OwnedFiles {
			if fid, ok := fileByPath[sbom.NormalizeFilePath(path)]; ok {
				doc.ArtifactRelationships = append(doc.ArtifactRelationships, syftRelationship{Parent: ids[i], Child: fid, Type: "contains"})
			}
		}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func componentToSyftArtifact(c sbom.Component, index int) syftArtifact {
	a := syftArtifact{
		ID:       syftArtifactID(c, index),
		Name:     c.Name,
		Version:  c.Version,
		Type:     syftTypeFor(c),
		FoundBy:  c.FoundBy,
		PURL:     c.PURL,
		Language: c.Language,
	}

	_, primary := orderedLocations(c) // marked, order kept
	locs := make([]syftLocation, 0, len(c.Locations))
	for _, loc := range c.Locations {
		l := syftLocation{Path: loc, AccessPath: loc}
		if loc == primary {
			l.Annotations = map[string]string{"evidence": "primary"}
		}
		locs = append(locs, l)
	}
	a.Locations = locs

	// spdxExpression only when value is one
	lics := make([]syftLicense, 0, len(c.Licenses))
	for _, t := range classifyLicenses(c.Licenses) {
		expr := t.id
		if t.expr {
			expr = t.text
		}
		lics = append(lics, syftLicense{
			Value:          t.text,
			SPDXExpression: expr,
			Type:           "declared",
			URLs:           []string{},
			Locations:      []syftLocation{},
		})
	}
	a.Licenses = lics

	// typed metadata Syft defines for package digests
	switch {
	case c.Digests[sbom.DigestGoH1] != "":
		a.MetadataType = "go-module-entry"
		a.Metadata = map[string]string{"h1Digest": c.Digests[sbom.DigestGoH1]}
	case c.Digests[sbom.DigestCargoChecksum] != "":
		a.MetadataType = "rust-cargo-lock-entry"
		a.Metadata = map[string]any{"name": c.Name, "version": c.Version, "source": "",
			"checksum": c.Digests[sbom.DigestCargoChecksum], "dependencies": []string{}}
	}

	cpes := make([]syftCPE, 0, len(c.CPEs))
	for _, cpe := range c.CPEs {
		cpes = append(cpes, syftCPE{CPE: cpe})
	}
	a.CPEs = cpes

	return a
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func syftArtifactID(c sbom.Component, index int) string {
	if c.BOMRef != "" {
		return c.BOMRef
	}
	if c.PURL != "" {
		return c.PURL
	}
	if c.Name != "" {
		if c.Version != "" {
			return c.Name + "-" + c.Version
		}
		return c.Name
	}
	return fmt.Sprintf("artifact-%d", index)
}

// infer pkg type from PURL scheme
// cdxComponentTypes: CycloneDX component types, not Syft package types
var cdxComponentTypes = map[string]bool{
	"application": true, "framework": true, "library": true, "container": true, "platform": true,
	"operating-system": true, "device": true, "device-driver": true, "firmware": true, "file": true,
	"machine-learning-model": true, "data": true, "cryptographic-asset": true,
}

func syftTypeFor(c sbom.Component) string {
	if c.PkgType != "" {
		return c.PkgType // Syft's own package type
	}
	if c.Type != "" && !cdxComponentTypes[c.Type] {
		return c.Type
	}
	if c.PURL != "" {
		purl := strings.TrimPrefix(c.PURL, "pkg:")
		if scheme, _, ok := strings.Cut(purl, "/"); ok && scheme != "" {
			switch scheme {
			case "npm":
				return "npm"
			case "pypi":
				return "python"
			case "gem":
				return "gem"
			case "maven":
				return "java-archive"
			case "golang":
				return "go-module"
			case "cargo":
				return "rust-crate"
			case "rpm":
				return "rpm"
			case "deb":
				return "deb"
			case "apk":
				return "apk"
			case "nuget":
				return "dotnet"
			case "cocoapods":
				return "pod"
			case "hex":
				return "hex"
			case "composer":
				return "php-composer"
			}
		}
	}
	return "unknown"
}
