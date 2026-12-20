package convert

import (
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/version"
)

// WriteCycloneDX writes CycloneDX 1.6 JSON.
func WriteCycloneDX(w io.Writer, comps []sbom.Component, info sbom.SBOMInfo) error {
	bom := cdx.NewBOM()
	bom.SerialNumber = generateURNUUID()
	bom.Metadata = buildCDXMetadata(info)

	// inventory as file comps; CDX has no ownership
	pkgs, inventory := splitInventory(comps, info.Files)
	comps = append(pkgs, fileComponents(inventory)...)
	alloc := newIDAllocator()
	var rootRef string
	if bom.Metadata.Component != nil {
		rootRef = alloc.take(bom.Metadata.Component.BOMRef)
		bom.Metadata.Component.BOMRef = rootRef
	}
	refs := uniqueRefs(comps, bomRefOrGenerate, alloc)
	cdxComps := make([]cdx.Component, 0, len(comps))
	for i, c := range comps {
		cc := componentToCDX(c)
		cc.BOMRef = refs[i]
		cdxComps = append(cdxComps, cc)
	}
	bom.Components = &cdxComps
	bom.Dependencies = buildCDXDependencies(comps, refs)
	// the described component's direct dependencies (dependency depth root)
	if rootRef != "" && info.Root != nil {
		idToRef := map[string]string{}
		for i, c := range comps {
			if _, ok := idToRef[c.ID]; !ok {
				idToRef[c.ID] = refs[i]
			}
		}
		var dependsOn []string
		for _, id := range info.Root.Deps {
			if r, ok := idToRef[id]; ok && !slices.Contains(dependsOn, r) {
				dependsOn = append(dependsOn, r)
			}
		}
		dep := cdx.Dependency{Ref: rootRef} // empty: declared leaf root
		if len(dependsOn) > 0 {
			dep.Dependencies = &dependsOn
		}
		var deps []cdx.Dependency
		if bom.Dependencies != nil {
			deps = *bom.Dependencies
		}
		deps = append(deps, dep)
		bom.Dependencies = &deps
	}

	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	// Pin the spec version so library upgrades don't silently change output.
	return enc.EncodeVersion(bom, cdx.SpecVersion1_6)
}

// uniqueRefs: doc-unique ids, dups get -2, -3
func uniqueRefs(comps []sbom.Component, base func(sbom.Component) string, ids *idAllocator) []string {
	out := make([]string, len(comps))
	for i, c := range comps {
		out[i] = ids.take(base(c))
	}
	return out
}

// cdxLicenses: license objs, or one expression
func cdxLicenses(lics []string) *cdx.Licenses {
	terms := classifyLicenses(lics)
	if len(terms) == 0 {
		return nil
	}
	compound := slices.ContainsFunc(terms, func(t licenseTerm) bool { return t.expr })
	var out cdx.Licenses
	if compound {
		out = cdx.Licenses{{Expression: licenseExpression(terms, &licenseRefTable{plain: true})}}
		return &out
	}
	for _, t := range terms {
		if t.id != "" {
			out = append(out, cdx.LicenseChoice{License: &cdx.License{ID: t.id}})
		} else {
			out = append(out, cdx.LicenseChoice{License: &cdx.License{Name: t.text}})
		}
	}
	return &out
}

var cdxHashContent = regexp.MustCompile(`^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$`)

// cdxHashes: CDX algs w/ hex content, sorted
func cdxHashes(hashes map[string]string) *[]cdx.Hash {
	var out []cdx.Hash
	for _, algo := range slices.Sorted(maps.Keys(hashes)) {
		alg, ok := cdxHashAlgorithm(algo)
		if !ok || !cdxHashContent.MatchString(hashes[algo]) {
			continue // not representable in CycloneDX
		}
		out = append(out, cdx.Hash{Algorithm: alg, Value: hashes[algo]})
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}

func componentToCDX(c sbom.Component) cdx.Component {
	comp := cdx.Component{
		Type:       mapComponentType(c.Type),
		Name:       c.Name,
		Version:    c.Version,
		PackageURL: c.PURL,
		Group:      c.Namespace,
		Licenses:   cdxLicenses(c.Licenses),
		Hashes:     cdxHashes(c.Hashes),
	}

	if c.Supplier != "" {
		comp.Supplier = &cdx.OrganizationalEntity{Name: c.Supplier}
	}

	if len(c.CPEs) > 0 {
		comp.CPE = c.CPEs[0]
	}

	var props []cdx.Property
	for i := 1; i < len(c.CPEs); i++ {
		props = append(props, cdx.Property{Name: "sbomlyze:cpe", Value: c.CPEs[i]})
	}
	if c.SPDXID != "" {
		props = append(props, cdx.Property{Name: "sbomlyze:spdxid", Value: c.SPDXID})
	}
	if c.Language != "" {
		props = append(props, cdx.Property{Name: "sbomlyze:language", Value: c.Language})
	}
	if c.FoundBy != "" {
		props = append(props, cdx.Property{Name: "sbomlyze:foundBy", Value: c.FoundBy})
	}
	_, primary := orderedLocations(c)
	for _, loc := range c.Locations {
		props = append(props, cdx.Property{Name: "sbomlyze:location", Value: loc})
	}
	if primary != "" {
		props = append(props, cdx.Property{Name: "sbomlyze:primaryLocation", Value: primary})
	}
	// digests outside CDX hashes (h1 is base64)
	if h1 := c.Digests[sbom.DigestGoH1]; h1 != "" {
		props = append(props, cdx.Property{Name: "syft:metadata:h1Digest", Value: h1})
	}
	if sum := c.Digests[sbom.DigestCargoChecksum]; sum != "" {
		props = append(props, cdx.Property{Name: "sbomlyze:digest:cargo-checksum", Value: sum})
	}
	if c.PkgType != "" {
		props = append(props, cdx.Property{Name: "syft:package:type", Value: c.PkgType})
	}
	if len(props) > 0 {
		comp.Properties = &props
	}
	return comp
}

func buildCDXMetadata(info sbom.SBOMInfo) *cdx.Metadata {
	meta := &cdx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{
			{Type: cdx.ComponentTypeApplication, Name: "sbomlyze", Version: version.Short()},
		}},
	}
	// keep the generator of the source SBOM
	if info.ToolName != "" {
		tools := append(*meta.Tools.Components, cdx.Component{Type: cdx.ComponentTypeApplication, Name: info.ToolName, Version: info.ToolVersion})
		meta.Tools.Components = &tools
	}

	// scanned source = described component
	if info.SourceName != "" {
		typ := cdx.ComponentTypeApplication
		switch strings.ToLower(info.SourceType) {
		case "image", "container":
			typ = cdx.ComponentTypeContainer
		case "directory", "dir", "file":
			typ = cdx.ComponentTypeFile
		}
		meta.Component = &cdx.Component{Type: typ, Name: info.SourceName, Version: info.SourceVersion, BOMRef: "sbomlyze:source"}
	}
	// read back by sbomlyze: source type, distro
	var props []cdx.Property
	for _, p := range [][2]string{
		{"sbomlyze:source:type", info.SourceType}, {"sbomlyze:source:id", info.SourceID},
		{"sbomlyze:os:name", info.OSName}, {"sbomlyze:os:version", info.OSVersion},
		{"sbomlyze:os:prettyName", info.OSPrettyName}, {"sbomlyze:os:versionID", info.OSVersionID},
	} {
		if p[1] != "" {
			props = append(props, cdx.Property{Name: p[0], Value: p[1]})
		}
	}
	if len(props) > 0 {
		meta.Properties = &props
	}

	return meta
}

// buildCDXDependencies: entry per comp, first id wins
func buildCDXDependencies(comps []sbom.Component, refs []string) *[]cdx.Dependency {
	idToRef := make(map[string]string, len(comps))
	for i, c := range comps {
		if _, ok := idToRef[c.ID]; !ok {
			idToRef[c.ID] = refs[i]
		}
	}
	deps := make([]cdx.Dependency, 0, len(comps))
	for i, c := range comps {
		dep := cdx.Dependency{Ref: refs[i]}
		var dependsOn []string
		for _, depID := range c.Dependencies {
			if depRef, ok := idToRef[depID]; ok && !slices.Contains(dependsOn, depRef) {
				dependsOn = append(dependsOn, depRef)
			}
		}
		if len(dependsOn) > 0 {
			dep.Dependencies = &dependsOn
		}
		deps = append(deps, dep)
	}
	if len(deps) == 0 {
		return nil
	}
	return &deps
}

// cdxHashAlgorithm: CDX 1.6 hash-alg for name
func cdxHashAlgorithm(algo string) (cdx.HashAlgorithm, bool) {
	switch strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(algo, "_", "-"), " ", "")) {
	case "MD5":
		return cdx.HashAlgoMD5, true
	case "SHA1", "SHA-1":
		return cdx.HashAlgoSHA1, true
	case "SHA256", "SHA-256":
		return cdx.HashAlgoSHA256, true
	case "SHA384", "SHA-384":
		return cdx.HashAlgoSHA384, true
	case "SHA512", "SHA-512":
		return cdx.HashAlgoSHA512, true
	case "SHA3-256":
		return cdx.HashAlgoSHA3_256, true
	case "SHA3-384":
		return cdx.HashAlgoSHA3_384, true
	case "SHA3-512":
		return cdx.HashAlgoSHA3_512, true
	case "BLAKE2B-256":
		return cdx.HashAlgoBlake2b_256, true
	case "BLAKE2B-384":
		return cdx.HashAlgoBlake2b_384, true
	case "BLAKE2B-512":
		return cdx.HashAlgoBlake2b_512, true
	case "BLAKE3":
		return cdx.HashAlgoBlake3, true
	}
	return "", false
}

func mapComponentType(t string) cdx.ComponentType {
	switch strings.ToLower(t) {
	case "application":
		return cdx.ComponentTypeApplication
	case "framework":
		return cdx.ComponentTypeFramework
	case "library", "":
		return cdx.ComponentTypeLibrary
	case "container":
		return cdx.ComponentTypeContainer
	case "operating-system":
		return cdx.ComponentTypeOS
	case "device":
		return cdx.ComponentTypeDevice
	case "firmware":
		return cdx.ComponentTypeFirmware
	case "file":
		return cdx.ComponentTypeFile
	default:
		return cdx.ComponentTypeLibrary
	}
}

// BOMRef fallback: PURL > name@ver > name > ID
func bomRefOrGenerate(c sbom.Component) string {
	if c.BOMRef != "" {
		return c.BOMRef
	}
	if c.PURL != "" {
		return c.PURL
	}
	if c.Name != "" {
		if c.Version != "" {
			return c.Name + "@" + c.Version
		}
		return c.Name
	}
	return c.ID
}

func generateURNUUID() string {
	return "urn:uuid:" + generateUUID()
}

func generateUUID() string {
	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	uuid[6] = (uuid[6] & 0x0f) | 0x40 // version 4
	uuid[8] = (uuid[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}
