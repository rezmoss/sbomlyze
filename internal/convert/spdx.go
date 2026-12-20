package convert

import (
	"cmp"
	"crypto/sha1" //nolint:gosec // SPDX 2.3 §7.9 defines the verification code as SHA1
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spdx/tools-golang/spdx/v2/common"
	spdxv23 "github.com/spdx/tools-golang/spdx/v2/v2_3"

	spdxjson "github.com/spdx/tools-golang/json"

	"github.com/rezmoss/sbomlyze/internal/sbom"
	"github.com/rezmoss/sbomlyze/internal/version"
)

var spdxIDRegexp = regexp.MustCompile(`[^a-zA-Z0-9.-]`)

// WriteSPDX writes SPDX 2.3 JSON.
func WriteSPDX(w io.Writer, comps []sbom.Component, info sbom.SBOMInfo) error {
	creators := []common.Creator{{CreatorType: "Tool", Creator: "sbomlyze-" + version.Short()}}
	if info.ToolName != "" {
		tool := info.ToolName
		if info.ToolVersion != "" {
			tool += "-" + info.ToolVersion
		}
		creators = append(creators, common.Creator{CreatorType: "Tool", Creator: tool})
	}
	doc := &spdxv23.Document{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXIdentifier:    "DOCUMENT",
		DocumentName:      spdxDocumentName(info),
		DocumentNamespace: "https://sbomlyze.dev/spdx/" + generateUUID(),
		CreationInfo: &spdxv23.CreationInfo{
			Created:  time.Now().UTC().Format(time.RFC3339),
			Creators: creators,
		},
	}

	comps, inventory := splitInventory(comps, info.Files)
	// one id namespace for whole doc
	alloc := newIDAllocator("DOCUMENT")
	root := spdxRootPackage(info)
	root.PackageSPDXIdentifier = common.ElementID(alloc.take(string(root.PackageSPDXIdentifier)))
	ids := uniqueRefs(comps, func(c sbom.Component) string {
		if id := string(spdxIDFor(c, 0)); id != "" {
			return id
		}
		return "Package"
	}, alloc)
	refs := newLicenseRefTable(comps)
	var rels []*spdxv23.Relationship
	idToSPDXID := make(map[string]string, len(comps))
	// doc describes source root; root contains pkgs
	rels = append(rels, &spdxv23.Relationship{
		RefA:         common.MakeDocElementID("", "DOCUMENT"),
		RefB:         common.MakeDocElementID("", string(root.PackageSPDXIdentifier)),
		Relationship: common.TypeRelationshipDescribe,
	})
	for i, c := range comps {
		pkg := componentToSPDXPackage(c, common.ElementID(ids[i]), refs, doc.CreationInfo.Created)
		if pkg.PrimaryPackagePurpose == "OPERATING-SYSTEM" && pkg.PackageDescription == "" {
			pkg.PackageDescription = info.OSPrettyName // the distro's display name
		}
		doc.Packages = append(doc.Packages, pkg)
		if _, ok := idToSPDXID[c.ID]; !ok {
			idToSPDXID[c.ID] = ids[i]
		}
		rels = append(rels, &spdxv23.Relationship{
			RefA:         common.MakeDocElementID("", string(root.PackageSPDXIdentifier)),
			RefB:         common.MakeDocElementID("", ids[i]),
			Relationship: common.TypeRelationshipContains,
		})
	}
	// the described component's direct dependencies (dependency depth root)
	if info.Root != nil {
		if len(info.Root.Deps) == 0 { // declared leaf root
			rels = append(rels, &spdxv23.Relationship{
				RefA:         common.MakeDocElementID("", string(root.PackageSPDXIdentifier)),
				RefB:         common.DocElementID{SpecialID: "NONE"},
				Relationship: common.TypeRelationshipDependsOn,
			})
		}
		seen := map[string]bool{}
		for _, depID := range info.Root.Deps {
			if depSPDXID, ok := idToSPDXID[depID]; ok && !seen[depSPDXID] {
				seen[depSPDXID] = true
				rels = append(rels, &spdxv23.Relationship{
					RefA:         common.MakeDocElementID("", string(root.PackageSPDXIdentifier)),
					RefB:         common.MakeDocElementID("", depSPDXID),
					Relationship: common.TypeRelationshipDependsOn,
				})
			}
		}
	}
	for i, c := range comps {
		seen := map[string]bool{}
		for _, depID := range c.Dependencies {
			if depSPDXID, ok := idToSPDXID[depID]; ok && !seen[depSPDXID] {
				seen[depSPDXID] = true
				rels = append(rels, &spdxv23.Relationship{
					RefA:         common.MakeDocElementID("", ids[i]),
					RefB:         common.MakeDocElementID("", depSPDXID),
					Relationship: common.TypeRelationshipDependsOn,
				})
			}
		}
	}
	// SPDX needs SHA1; skip files without
	var kept []sbom.FileEntry
	for _, f := range inventory {
		if slices.ContainsFunc(sortedHashes(f.Hashes), func(a string) bool { return isSHA1(a) && sha1Hex.MatchString(f.Hashes[a]) }) {
			kept = append(kept, f)
		}
	}
	fileIDsList, fileByPath := fileIDs(kept, "File-", alloc)
	for i, f := range kept {
		// SPDX 8.1: relative, "./" prefix
		file := &spdxv23.File{FileName: "./" + strings.TrimPrefix(f.Path, "/"), FileSPDXIdentifier: common.ElementID(fileIDsList[i]),
			LicenseConcluded: "NOASSERTION", FileCopyrightText: "NOASSERTION"}
		for _, algo := range sortedHashes(f.Hashes) {
			if alg, ok := spdxChecksumAlgorithm(algo); ok && validChecksum(alg, f.Hashes[algo]) {
				file.Checksums = append(file.Checksums, common.Checksum{Algorithm: alg, Value: strings.ToLower(f.Hashes[algo])})
			}
		}
		doc.Files = append(doc.Files, file)
	}
	// ownership: CONTAINS, filesAnalyzed, 7.9 verif code
	sha1ByID := make(map[string]string, len(kept))
	for i, f := range kept {
		for _, algo := range sortedHashes(f.Hashes) {
			if isSHA1(algo) && sha1Hex.MatchString(f.Hashes[algo]) {
				sha1ByID[fileIDsList[i]] = strings.ToLower(f.Hashes[algo])
			}
		}
	}
	for i, c := range comps {
		var sums []string
		seen := map[string]bool{}
		for _, path := range c.OwnedFiles {
			fid, ok := fileByPath[sbom.NormalizeFilePath(path)]
			if !ok || seen[fid] {
				continue
			}
			seen[fid] = true
			rels = append(rels, &spdxv23.Relationship{
				RefA:         common.MakeDocElementID("", ids[i]),
				RefB:         common.MakeDocElementID("", fid),
				Relationship: common.TypeRelationshipContains,
			})
			sums = append(sums, sha1ByID[fid])
		}
		if len(sums) > 0 {
			slices.Sort(sums)
			sum := sha1.Sum([]byte(strings.Join(sums, "")))
			doc.Packages[i].FilesAnalyzed = true
			doc.Packages[i].IsFilesAnalyzedTagPresent = true
			doc.Packages[i].PackageVerificationCode = &common.PackageVerificationCode{Value: hex.EncodeToString(sum[:])}
		}
	}
	doc.Relationships = rels

	// distro pkg when no OS comp
	if info.OSName != "" && !slices.ContainsFunc(comps, func(c sbom.Component) bool { return c.Type == "operating-system" }) {
		osPkg := &spdxv23.Package{
			PackageName:             info.OSName,
			PackageSPDXIdentifier:   common.ElementID(alloc.take("OperatingSystem-" + sanitizeSPDXID(info.OSName))),
			PackageVersion:          cmp.Or(info.OSVersion, info.OSVersionID),
			PackageDownloadLocation: "NOASSERTION",
			PackageLicenseConcluded: "NOASSERTION",
			PackageLicenseDeclared:  "NOASSERTION",
			PackageCopyrightText:    "NOASSERTION",
			PrimaryPackagePurpose:   "OPERATING-SYSTEM",
			PackageDescription:      info.OSPrettyName,
		}
		doc.Packages = append(doc.Packages, osPkg)
		doc.Relationships = append(doc.Relationships, &spdxv23.Relationship{
			RefA:         common.MakeDocElementID("", string(root.PackageSPDXIdentifier)),
			RefB:         common.MakeDocElementID("", string(osPkg.PackageSPDXIdentifier)),
			Relationship: common.TypeRelationshipContains,
		})
	}
	doc.Packages = append(doc.Packages, root)

	// every used LicenseRef must be defined
	used := map[string]bool{}
	for _, p := range doc.Packages {
		for _, ref := range licenseRefsIn(p.PackageLicenseDeclared) {
			used[ref] = true
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(used)) {
		name := refs.names[ref]
		doc.OtherLicenses = append(doc.OtherLicenses, &spdxv23.OtherLicense{
			LicenseIdentifier: ref,
			LicenseName:       name,
			ExtractedText:     "The source SBOM names this license: " + name,
			LicenseComment:    "Not an SPDX License List identifier; defined by sbomlyze convert",
		})
	}

	return spdxjson.Write(doc, w, spdxjson.Indent("  "))
}

func componentToSPDXPackage(c sbom.Component, id common.ElementID, refs *licenseRefTable, created string) *spdxv23.Package {
	pkg := &spdxv23.Package{
		PackageName:             c.Name,
		PackageSPDXIdentifier:   id,
		PackageVersion:          c.Version,
		PackageDownloadLocation: "NOASSERTION",
		FilesAnalyzed:           false,
		PackageCopyrightText:    "NOASSERTION",
		// licenses are declared, nothing concluded
		PackageLicenseConcluded: "NOASSERTION",
		PackageLicenseDeclared:  "NOASSERTION",
	}

	if c.Supplier != "" {
		pkg.PackageSupplier = &common.Supplier{
			Supplier:     c.Supplier,
			SupplierType: "Organization",
		}
	}

	if terms := classifyLicenses(c.Licenses); len(terms) > 0 {
		pkg.PackageLicenseDeclared = licenseExpression(terms, refs)
	}

	for _, algo := range slices.Sorted(maps.Keys(c.Hashes)) {
		if alg, ok := spdxChecksumAlgorithm(algo); ok && validChecksum(alg, c.Hashes[algo]) {
			pkg.PackageChecksums = append(pkg.PackageChecksums, common.Checksum{Algorithm: alg, Value: strings.ToLower(c.Hashes[algo])})
		}
	}

	var extRefs []*spdxv23.PackageExternalReference
	if c.PURL != "" {
		extRefs = append(extRefs, &spdxv23.PackageExternalReference{
			Category: common.CategoryPackageManager,
			RefType:  common.TypePackageManagerPURL,
			Locator:  c.PURL,
		})
	}
	for _, cpe := range c.CPEs {
		refType := common.TypeSecurityCPE23Type
		if strings.HasPrefix(cpe, "cpe:/") {
			refType = common.TypeSecurityCPE22Type
		}
		extRefs = append(extRefs, &spdxv23.PackageExternalReference{
			Category: common.CategorySecurity,
			RefType:  refType,
			Locator:  cpe,
		})
	}
	if len(extRefs) > 0 {
		pkg.PackageExternalReferences = extRefs
	}
	if c.Type == "operating-system" {
		pkg.PrimaryPackagePurpose = "OPERATING-SYSTEM"
	}
	// locs: sourceInfo + exact annotations
	if locs, primary := orderedLocations(c); len(locs) > 0 {
		from := c.FoundBy
		if from == "" {
			from = "sbomlyze convert"
		}
		pkg.PackageSourceInfo = "acquired package info from " + from + ": " + strings.Join(locs, ", ")
		annotate := func(comment string) {
			pkg.Annotations = append(pkg.Annotations, spdxv23.Annotation{
				Annotator:         common.Annotator{AnnotatorType: "Tool", Annotator: "sbomlyze-" + version.Short()},
				AnnotationDate:    created,
				AnnotationType:    "OTHER",
				AnnotationComment: comment,
			})
		}
		for _, l := range locs {
			annotate(sbom.SPDXLocationAnnotation + l)
		}
		if primary != "" {
			annotate(sbom.SPDXPrimaryLocationAnnotation + primary)
		}
	}
	return pkg
}

// checksumHexLen: hex length per SPDX algorithm (0: variable)
var checksumHexLen = map[common.ChecksumAlgorithm]int{
	common.SHA1: 40, common.SHA224: 56, common.SHA256: 64, common.SHA384: 96, common.SHA512: 128,
	common.SHA3_256: 64, common.SHA3_384: 96, common.SHA3_512: 128,
	common.BLAKE2b_256: 64, common.BLAKE2b_384: 96, common.BLAKE2b_512: 128,
	"MD2": 32, "MD4": 32, "MD5": 32, "ADLER32": 8,
}

// validChecksum: hex of the algorithm's length
func validChecksum(alg common.ChecksumAlgorithm, v string) bool {
	n, fixed := checksumHexLen[alg]
	return hexValue.MatchString(v) && (!fixed || n == 0 || len(v) == n)
}

var (
	hexValue = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	sha1Hex  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

func spdxIDFor(c sbom.Component, index int) common.ElementID {
	if c.SPDXID != "" {
		id := strings.TrimPrefix(c.SPDXID, "SPDXRef-")
		return common.ElementID(sanitizeSPDXID(id))
	}
	if c.Name != "" {
		id := sanitizeSPDXID(c.Name)
		if c.Version != "" {
			id += "-" + sanitizeSPDXID(c.Version)
		}
		return common.ElementID(id)
	}
	return common.ElementID(sanitizeSPDXID(fmt.Sprintf("Package-%d", index)))
}

func sanitizeSPDXID(s string) string {
	return spdxIDRegexp.ReplaceAllString(s, "-")
}

// spdxChecksumAlgorithm: SPDX 2.3 alg for name
func spdxChecksumAlgorithm(algo string) (common.ChecksumAlgorithm, bool) {
	key := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(algo, "_", "-"), " ", ""))
	switch key {
	case "SHA1", "SHA-1":
		return common.SHA1, true
	case "SHA224", "SHA-224":
		return common.SHA224, true
	case "SHA256", "SHA-256":
		return common.SHA256, true
	case "SHA384", "SHA-384":
		return common.SHA384, true
	case "SHA512", "SHA-512":
		return common.SHA512, true
	case "SHA3-256":
		return common.SHA3_256, true
	case "SHA3-384":
		return common.SHA3_384, true
	case "SHA3-512":
		return common.SHA3_512, true
	case "BLAKE2B-256":
		return common.BLAKE2b_256, true
	case "BLAKE2B-384":
		return common.BLAKE2b_384, true
	case "BLAKE2B-512":
		return common.BLAKE2b_512, true
	case "BLAKE3":
		return common.BLAKE3, true
	case "MD2", "MD4", "MD5", "MD6", "ADLER32":
		return common.ChecksumAlgorithm(key), true
	}
	return "", false
}

// spdxRootPackage: source as DocumentRoot-<type>-<name>
func spdxRootPackage(info sbom.SBOMInfo) *spdxv23.Package {
	typ := info.SourceType
	if typ == "" {
		typ = "unknown"
	}
	name := info.SourceName
	if name == "" {
		name = "sbomlyze-converted"
	}
	pkg := &spdxv23.Package{
		PackageName:             name,
		PackageSPDXIdentifier:   common.ElementID("DocumentRoot-" + sanitizeSPDXID(typ) + "-" + sanitizeSPDXID(name)),
		PackageVersion:          info.SourceVersion,
		PackageDownloadLocation: "NOASSERTION",
		FilesAnalyzed:           false,
		PackageLicenseConcluded: "NOASSERTION",
		PackageLicenseDeclared:  "NOASSERTION",
		PackageCopyrightText:    "NOASSERTION",
	}
	switch strings.ToLower(typ) {
	case "image", "container":
		pkg.PrimaryPackagePurpose = "CONTAINER" // SPDX 2.3 §7.24
	case "directory", "dir":
		pkg.PrimaryPackagePurpose = "SOURCE"
	case "file":
		pkg.PrimaryPackagePurpose = "FILE"
	}
	return pkg
}

func spdxDocumentName(info sbom.SBOMInfo) string {
	if info.SourceName != "" {
		return info.SourceName
	}
	return "sbomlyze-converted"
}
