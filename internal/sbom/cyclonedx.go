package sbom

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/rezmoss/sbomlyze/internal/identity"
)

// ParseCycloneDX parses CycloneDX JSON.
func ParseCycloneDX(data []byte) ([]Component, error) {
	comps, _, err := ParseCycloneDXWithInfo(data)
	return comps, err
}

// ParseCycloneDXWithInfo parses CycloneDX JSON with metadata.
func ParseCycloneDXWithInfo(data []byte) ([]Component, SBOMInfo, error) {
	var bom cdx.BOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, SBOMInfo{}, err
	}
	raws, _ := cdxRawComponents(data) // best effort; raw JSON is display-only
	return extractCycloneDX(&bom, raws)
}

// ParseCycloneDXXML parses CycloneDX XML.
func ParseCycloneDXXML(data []byte) ([]Component, error) {
	comps, _, err := ParseCycloneDXXMLWithInfo(data)
	return comps, err
}

// ParseCycloneDXXMLWithInfo parses CycloneDX XML with metadata.
// XML components don't have RawJSON (they aren't JSON), so that field stays nil.
func ParseCycloneDXXMLWithInfo(data []byte) ([]Component, SBOMInfo, error) {
	var bom cdx.BOM
	if err := xml.Unmarshal(data, &bom); err != nil {
		return nil, SBOMInfo{}, err
	}
	comps, info, err := extractCycloneDX(&bom, nil)
	// XML spec version only in namespace
	if info.SpecVersion == "" {
		if v, ok := strings.CutPrefix(bom.XMLName.Space, "http://cyclonedx.org/schema/bom/"); ok && v != "" {
			info.SpecVersion = v
		}
	}
	return comps, info, err
}

// extractCycloneDX contains the shared component+metadata extraction logic
// used by both the JSON and XML parsers. rawComponents provides per-component
// raw JSON blobs (nil for XML input).
func extractCycloneDX(bom *cdx.BOM, rawComponents []cdxRaw) ([]Component, SBOMInfo, error) {
	info := extractCycloneDXInfo(bom)
	comps := extractCycloneDXComponents(bom, rawComponents)
	cycloneDXOSInfo(&info, bom)
	resolveCycloneDXDependencies(bom, comps)
	info.Root = cycloneDXRoot(bom, comps)
	return comps, info, nil
}

func extractCycloneDXInfo(bom *cdx.BOM) SBOMInfo {
	info := SBOMInfo{Format: "CycloneDX"}
	if v := bom.SpecVersion.String(); !strings.HasPrefix(v, "SpecVersion(") {
		info.SpecVersion = v
	}
	if bom.Version > 0 {
		info.DocVersion = strconv.Itoa(bom.Version)
	}
	info.Signed = bom.Signature != nil
	if bom.Metadata == nil {
		return info
	}
	if bom.Metadata.Lifecycles != nil {
		for _, l := range *bom.Metadata.Lifecycles {
			switch {
			case l.Phase != "":
				info.Lifecycles = append(info.Lifecycles, string(l.Phase))
			case l.Name != "":
				info.Lifecycles = append(info.Lifecycles, l.Name)
			}
		}
	}
	if bom.Metadata.Component != nil {
		mc := bom.Metadata.Component
		switch mc.Type {
		case cdx.ComponentTypeOS:
			info.OSName = mc.Name
			info.OSVersion = mc.Version
			info.SourceType = string(mc.Type)
		case cdx.ComponentTypeContainer, cdx.ComponentTypeApplication, cdx.ComponentTypeFile:
			info.SourceName = mc.Name
			info.SourceType = string(mc.Type)
			info.SourceVersion = mc.Version
		}
	}
	// author: authors, else manufacturer; never supplier
	var authorName, authorEmail string
	if bom.Metadata.Authors != nil {
		for _, a := range *bom.Metadata.Authors {
			authorName = cmp.Or(authorName, strings.TrimSpace(a.Name))
			authorEmail = cmp.Or(authorEmail, strings.TrimSpace(a.Email))
		}
	}
	var makerName, makerContact string
	if m := bom.Metadata.Manufacturer; m != nil {
		makerName, makerContact = strings.TrimSpace(m.Name), cdxEntityContact(m)
	}
	info.SBOMAuthorContact = cmp.Or(authorEmail, makerContact)
	info.SBOMAuthor = cmp.Or(authorName, makerName, info.SBOMAuthorContact)
	// written by sbomlyze convert
	if bom.Metadata.Properties != nil {
		for _, p := range *bom.Metadata.Properties {
			switch p.Name {
			case "sbomlyze:source:type":
				info.SourceType = p.Value
			case "sbomlyze:source:id":
				info.SourceID = p.Value
			case "sbomlyze:os:name":
				info.OSName = p.Value
			case "sbomlyze:os:version":
				info.OSVersion = p.Value
			case "sbomlyze:os:prettyName":
				info.OSPrettyName = p.Value
			case "sbomlyze:os:versionID":
				info.OSVersionID = p.Value
			}
		}
	}
	// ISO-8601 timestamp captured at SBOM compilation time.
	if bom.Metadata.Timestamp != "" {
		info.SBOMTimestamp = bom.Metadata.Timestamp
	}
	// metadata.tools: components list (1.5+) or legacy array
	if bom.Metadata.Tools != nil {
		tools := bom.Metadata.Tools
		switch {
		case tools.Components != nil && len(*tools.Components) > 0:
			info.ToolName = (*tools.Components)[0].Name
			info.ToolVersion = (*tools.Components)[0].Version
		case tools.Tools != nil && len(*tools.Tools) > 0:
			info.ToolName = (*tools.Tools)[0].Name
			info.ToolVersion = (*tools.Tools)[0].Version
		}
	}
	if bom.Metadata.Properties != nil {
		for _, prop := range *bom.Metadata.Properties {
			switch strings.ToLower(prop.Name) {
			case "syft:distro:name", "distro:name", "os:name":
				if info.OSName == "" {
					info.OSName = prop.Value
				}
			case "syft:distro:version", "distro:version", "os:version":
				if info.OSVersion == "" {
					info.OSVersion = prop.Value
				}
			case "syft:image:tag", "image:tag":
				if info.SourceName == "" {
					info.SourceName = prop.Value
				}
			}
		}
	}
	return info
}

// cycloneDXOSInfo: OS from operating-system component (Syft)
func cycloneDXOSInfo(info *SBOMInfo, bom *cdx.BOM) {
	if info.OSPrettyName != "" || bom.Components == nil {
		return
	}
	for _, c := range *bom.Components {
		if c.Type != cdx.ComponentTypeOS {
			continue
		}
		if info.OSName == "" {
			info.OSName, info.OSVersion = c.Name, c.Version
		}
		info.OSPrettyName, info.OSVersionID = c.Description, c.Version
		if c.Properties != nil {
			for _, p := range *c.Properties {
				if p.Name == "syft:distro:prettyName" && p.Value != "" {
					info.OSPrettyName = p.Value
				}
			}
		}
		return
	}
}

// component + raw JSON (nil for XML)
type cdxEntry struct {
	c   cdx.Component
	raw json.RawMessage
}

// raw JSON of one component, minus its nested list
type cdxRaw struct {
	raw    json.RawMessage
	nested []cdxRaw
}

// depth-first incl nested components, parents first
func flattenCycloneDX(list *[]cdx.Component, raws []cdxRaw, out []cdxEntry) []cdxEntry {
	if list == nil {
		return out
	}
	for i, c := range *list {
		var r cdxRaw
		if i < len(raws) {
			r = raws[i]
		}
		out = append(out, cdxEntry{c: c, raw: r.raw})
		out = flattenCycloneDX(c.Components, r.nested, out)
	}
	return out
}

// cdxRawComponents walks the doc once, no per-level reparse
func cdxRawComponents(data []byte) ([]cdxRaw, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, err
	}
	var comps []cdxRaw
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		// encoding/json matches keys case-insensitively, last wins
		if k, _ := key.(string); strings.EqualFold(k, "components") {
			if comps, err = cdxRawArray(dec, data); err != nil {
				return nil, err
			}
			continue
		}
		if err := skipJSONValue(dec); err != nil {
			return nil, err
		}
	}
	return comps, nil
}

func cdxRawArray(dec *json.Decoder, data []byte) ([]cdxRaw, error) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return nil, err // null or not an array
	}
	var out []cdxRaw
	for dec.More() {
		r, err := cdxRawObject(dec, data)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	_, err = dec.Token() // ]
	return out, err
}

func cdxRawObject(dec *json.Decoder, data []byte) (cdxRaw, error) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return cdxRaw{}, err // null element
	}
	start := dec.InputOffset() - 1
	prevEnd := dec.InputOffset()
	var r cdxRaw
	var cuts [][2]int64
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return cdxRaw{}, err
		}
		if k, _ := key.(string); strings.EqualFold(k, "components") {
			if r.nested, err = cdxRawArray(dec, data); err != nil {
				return cdxRaw{}, err
			}
			// from prev value end: drops leading comma too
			cuts = append(cuts, [2]int64{prevEnd, dec.InputOffset()})
		} else if err := skipJSONValue(dec); err != nil {
			return cdxRaw{}, err
		}
		prevEnd = dec.InputOffset()
	}
	if _, err := dec.Token(); err != nil { // }
		return cdxRaw{}, err
	}
	end := dec.InputOffset()
	if len(cuts) == 0 {
		r.raw = data[start:end:end] // shares input; cap blocks append overwrite
		return r, nil
	}
	r.raw = withoutRanges(data[start:end], start, cuts)
	if !json.Valid(r.raw) {
		r.raw = nil
	}
	return r, nil
}

// withoutRanges: obj minus cuts, drops stray comma
func withoutRanges(obj []byte, base int64, cuts [][2]int64) []byte {
	size := int64(len(obj))
	for _, c := range cuts {
		size -= c[1] - c[0]
	}
	out := make([]byte, 0, size) // exact; never retains the subtree
	pos := int64(0)
	for _, c := range cuts {
		out = append(out, obj[pos:c[0]-base]...)
		pos = c[1] - base
	}
	out = append(out, obj[pos:]...)
	i := 1
	for i < len(out) && (out[i] == ' ' || out[i] == '\t' || out[i] == '\n' || out[i] == '\r') {
		i++
	}
	if i < len(out) && out[i] == ',' {
		out = append(out[:i], out[i+1:]...)
	}
	return out
}

func skipJSONValue(dec *json.Decoder) error {
	var discard json.RawMessage
	return dec.Decode(&discard)
}

func extractCycloneDXComponents(bom *cdx.BOM, rawComponents []cdxRaw) []Component {
	var comps []Component
	for _, e := range flattenCycloneDX(bom.Components, rawComponents, nil) {
		c := e.c
		comp := Component{
			Name:      c.Name,
			Version:   c.Version,
			Hashes:    make(map[string]string),
			BOMRef:    c.BOMRef,
			Namespace: c.Group,
			Type:      string(c.Type),
		}
		if c.PackageURL != "" {
			comp.PURL = c.PackageURL
		}
		if c.CPE != "" {
			comp.CPEs = append(comp.CPEs, c.CPE)
		}
		if c.Licenses != nil {
			for _, lic := range *c.Licenses {
				switch {
				case lic.License != nil && lic.License.ID != "":
					comp.Licenses = append(comp.Licenses, lic.License.ID)
				case lic.License != nil && lic.License.Name != "":
					// declared name, not an SPDX ID
					comp.Licenses = append(comp.Licenses, lic.License.Name)
					comp.NonSPDXLicenses = append(comp.NonSPDXLicenses, lic.License.Name)
				}
				// SPDX expr, e.g. "MIT AND BSD-2-Clause"
				if lic.Expression != "" {
					comp.Licenses = append(comp.Licenses, lic.Expression)
				}
			}
		}
		if c.Hashes != nil {
			for _, h := range *c.Hashes {
				comp.Hashes[string(h.Algorithm)] = h.Value
			}
		}
		comp.DistributionHashes = cdxDistributionHashes(c.ExternalReferences)
		// supplier, else provenance fallback (syft uses publisher for maintainer)
		switch {
		case c.Supplier != nil && c.Supplier.Name != "":
			comp.Supplier = c.Supplier.Name
		case c.Publisher != "":
			comp.Supplier = c.Publisher
		case c.Manufacturer != nil && c.Manufacturer.Name != "":
			comp.Supplier = c.Manufacturer.Name
		case c.Authors != nil && len(*c.Authors) > 0 && (*c.Authors)[0].Name != "":
			comp.Supplier = (*c.Authors)[0].Name
		case c.Author != "":
			comp.Supplier = c.Author
		}
		// compliance-only; never changes Supplier (used for matching)
		comp.CreatorContact = cdxCreatorContact(c)
		comp.Locations = cycloneDXLocations(c)
		// syft lists the primary evidence location first
		if hasSyftLocation(c) && len(comp.Locations) > 0 {
			comp.PrimaryLocations = []string{comp.Locations[0]}
		}
		if c.Properties != nil {
			for _, p := range *c.Properties {
				switch {
				case p.Name == "syft:metadata:h1Digest" && p.Value != "":
					comp.setDigest(DigestGoH1, p.Value)
				case p.Name == "syft:package:type":
					comp.PkgType = p.Value
				// written by sbomlyze convert
				case p.Name == "sbomlyze:digest:cargo-checksum" && p.Value != "":
					comp.setDigest(DigestCargoChecksum, p.Value)
				case p.Name == "sbomlyze:cpe" && p.Value != "":
					comp.CPEs = append(comp.CPEs, p.Value)
				case p.Name == "sbomlyze:language":
					comp.Language = p.Value
				case p.Name == "sbomlyze:foundBy":
					comp.FoundBy = p.Value
				case p.Name == "sbomlyze:spdxid":
					comp.SPDXID = p.Value
				case p.Name == "sbomlyze:location" && p.Value != "" && !hasSyftLocation(c):
					comp.Locations = append(comp.Locations, p.Value)
				case p.Name == "sbomlyze:primaryLocation" && p.Value != "" && !hasSyftLocation(c):
					comp.PrimaryLocations = append(comp.PrimaryLocations, p.Value)
				}
			}
		}
		comp.RawJSON = e.raw
		comp.ID = identity.ComputeID(comp.ToIdentity())
		comps = append(comps, comp)
	}
	return comps
}

// cdxCreatorContact: manufacturer, authors, author, publisher
func cdxCreatorContact(c cdx.Component) string {
	if c.Manufacturer != nil {
		if contact := cdxEntityContact(c.Manufacturer); contact != "" {
			return contact
		}
	}
	if c.Authors != nil {
		for _, a := range *c.Authors {
			if email := strings.TrimSpace(a.Email); email != "" {
				return email
			}
		}
	}
	for _, s := range []string{c.Author, c.Publisher} {
		if s = strings.TrimSpace(s); IsContact(s) {
			return s
		}
	}
	return ""
}

// IsContact: has email or http(s) URL
func IsContact(s string) bool {
	return strings.Contains(s, "@") || strings.Contains(s, "http://") || strings.Contains(s, "https://")
}

// cdxDistributionHashes: distribution ref hashes (BSI T9)
func cdxDistributionHashes(refs *[]cdx.ExternalReference) map[string]string {
	if refs == nil {
		return nil
	}
	var out map[string]string
	for _, r := range *refs {
		if r.Type != cdx.ERTypeDistribution || r.Hashes == nil {
			continue
		}
		for _, h := range *r.Hashes {
			if strings.TrimSpace(h.Value) == "" {
				continue
			}
			if out == nil {
				out = map[string]string{}
			}
			if _, dup := out[string(h.Algorithm)]; !dup {
				out[string(h.Algorithm)] = h.Value
			}
		}
	}
	return out
}

// cdxEntityContact: first contact email, else first URL
func cdxEntityContact(e *cdx.OrganizationalEntity) string {
	if e.Contact != nil {
		for _, c := range *e.Contact {
			if email := strings.TrimSpace(c.Email); email != "" {
				return email
			}
		}
	}
	if e.URL != nil {
		for _, u := range *e.URL {
			if u = strings.TrimSpace(u); u != "" {
				return u
			}
		}
	}
	return ""
}

// syftLocationRe: syft:location:N:path
var syftLocationRe = regexp.MustCompile(`^syft:location:(\d+):path$`)

// cycloneDXLocations: Syft, sbomlyze, evidence locations
func cycloneDXLocations(c cdx.Component) []string {
	type indexed struct {
		n    int
		path string
	}
	var syftLocs []indexed
	var locs []string
	if c.Properties != nil {
		for _, p := range *c.Properties {
			if p.Value == "" {
				continue
			}
			if m := syftLocationRe.FindStringSubmatch(p.Name); m != nil {
				n, _ := strconv.Atoi(m[1])
				syftLocs = append(syftLocs, indexed{n, p.Value})
			} else if p.Name == "sbomlyze:location" {
				locs = append(locs, p.Value)
			}
		}
	}
	sort.SliceStable(syftLocs, func(i, j int) bool { return syftLocs[i].n < syftLocs[j].n })
	seen := make(map[string]bool)
	var out []string
	add := func(path string) {
		if path != "" && !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	for _, l := range syftLocs {
		add(l.path)
	}
	for _, l := range locs {
		add(l)
	}
	if c.Evidence != nil && c.Evidence.Occurrences != nil {
		for _, o := range *c.Evidence.Occurrences {
			add(o.Location)
		}
	}
	return out
}

func resolveCycloneDXDependencies(bom *cdx.BOM, comps []Component) {
	if bom.Dependencies == nil || len(comps) == 0 {
		return
	}
	refToIdx := make(map[string]int, len(comps))
	for i, c := range comps {
		if c.BOMRef != "" {
			refToIdx[c.BOMRef] = i
		}
	}
	for _, d := range *bom.Dependencies {
		parentIdx, ok := refToIdx[d.Ref]
		if !ok {
			continue
		}
		// entry presence = declaration, even w/ empty dependsOn (leaf)
		comps[parentIdx].DepsDeclared = true
		if d.Dependencies == nil {
			continue
		}
		for _, childRef := range *d.Dependencies {
			if childIdx, ok := refToIdx[childRef]; ok {
				comps[parentIdx].Dependencies = append(comps[parentIdx].Dependencies, comps[childIdx].ID)
			}
		}
	}
}

// cycloneDXRoot: metadata.component and its declared direct dependencies
func cycloneDXRoot(bom *cdx.BOM, comps []Component) *DescribedRoot {
	if bom.Metadata == nil || bom.Metadata.Component == nil || bom.Dependencies == nil {
		return nil
	}
	mc := bom.Metadata.Component
	if mc.BOMRef == "" {
		return nil
	}
	refToID := make(map[string]string, len(comps))
	for _, c := range comps {
		if c.BOMRef != "" {
			refToID[c.BOMRef] = c.ID
		}
	}
	for _, d := range *bom.Dependencies {
		if d.Ref != mc.BOMRef || d.Dependencies == nil {
			continue
		}
		root := &DescribedRoot{ID: identity.ComputeID(Component{Name: mc.Name, PURL: mc.PackageURL, BOMRef: mc.BOMRef, Namespace: mc.Group}.ToIdentity())}
		for _, ref := range *d.Dependencies {
			if id, ok := refToID[ref]; ok {
				root.Deps = append(root.Deps, id)
			}
		}
		if len(root.Deps) > 0 {
			return root
		}
	}
	return nil
}

func hasSyftLocation(c cdx.Component) bool {
	if c.Properties == nil {
		return false
	}
	for _, p := range *c.Properties {
		if syftLocationRe.MatchString(p.Name) {
			return true
		}
	}
	return false
}
