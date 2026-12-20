package sbom

import (
	"fmt"
	"maps"
	"slices"
)

// CompareComponents: field changes; shared digest kinds only
func CompareComponents(before, after Component) []string {
	var changes []string
	if before.Version != after.Version {
		changes = append(changes, fmt.Sprintf("version: %s -> %s", before.Version, after.Version))
	}
	if !SameLicenses(before.Licenses, after.Licenses) {
		changes = append(changes, fmt.Sprintf("licenses: %v -> %v", before.Licenses, after.Licenses))
	}
	if !SameSupplier(before.Supplier, after.Supplier) {
		changes = append(changes, fmt.Sprintf("supplier: %q -> %q", before.Supplier, after.Supplier))
	}
	// folded kinds; all values compared
	beforeDigests, afterDigests := before.DigestSet(), after.DigestSet()
	beforeKinds, afterKinds := DigestKinds(beforeDigests), DigestKinds(afterDigests)
	for _, kind := range slices.Sorted(maps.Keys(beforeKinds)) {
		bk, ak := beforeKinds[kind], afterKinds[kind]
		if ak != nil && !bk.SameValues(ak) {
			changes = append(changes, fmt.Sprintf("hash[%s]: %s -> %s", bk.Keys[0], bk.Raw(beforeDigests), ak.Raw(afterDigests)))
		}
	}
	return changes
}
