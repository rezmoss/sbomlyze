package sbom

import (
	"regexp"
	"strings"
)

// " (a@b)" or " ()" wrapper; needs leading space (URLs)
var parenEmail = regexp.MustCompile(` \(([^\s()<>]*@[^\s()<>]*)?\)`)

// SupplierKey: spaces folded, every " (email)" read as " <email>"
func SupplierKey(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return parenEmail.ReplaceAllString(s, " <$1>")
}

// SameSupplier: missing on one side isn't a change
func SameSupplier(a, b string) bool {
	return a == "" || b == "" || SupplierKey(a) == SupplierKey(b)
}
