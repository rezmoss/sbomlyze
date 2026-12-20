package convert

import (
	"fmt"
	"slices"
	"strings"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/github/go-spdx/v2/spdxexp/spdxlicenses"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// spdxListID: SPDX list spelling, or ""
func spdxListID(s string) string {
	if ok, id := spdxlicenses.IsActiveLicense(s); ok {
		return id
	}
	if ok, id := spdxlicenses.IsDeprecatedLicense(s); ok {
		return id
	}
	return ""
}

// licenseRefFor: LicenseRef id folded like sbomlyze keys
func licenseRefFor(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > len("sha256:") && strings.EqualFold(name[:len("sha256:")], "sha256:") {
		name = name[len("sha256:"):]
	}
	id := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, name)
	if id == "" {
		id = "unknown"
	}
	return "LicenseRef-" + id
}

// licenseTerm: one classified license string
type licenseTerm struct {
	text string // as parsed
	id   string // SPDX License List id, when it is one
	expr bool   // a compound SPDX expression or a LicenseRef
}

func classifyLicenses(lics []string) []licenseTerm {
	out := make([]licenseTerm, 0, len(lics))
	for _, l := range lics {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		t := licenseTerm{text: l, id: spdxListID(l)}
		if t.id == "" && isSPDXExpression(l) {
			t.expr = true
		}
		out = append(out, t)
	}
	return out
}

// isSPDXExpression: valid expr, not lone operator
func isSPDXExpression(s string) bool {
	switch s {
	case "AND", "OR", "WITH":
		return false
	}
	ok, _ := spdxexp.ValidateLicenses([]string{s})
	return ok
}

// licenseRefTable: unique LicenseRef per name per doc
type licenseRefTable struct {
	names  map[string]string // id -> license name it defines
	byName map[string]string // license name -> id
	// plain: CDX, folded ids, no suffix
	plain bool
}

func newLicenseRefTable(comps []sbom.Component) *licenseRefTable {
	t := &licenseRefTable{names: map[string]string{}, byName: map[string]string{}}
	for _, c := range comps {
		for _, term := range classifyLicenses(c.Licenses) {
			if term.expr {
				for _, ref := range licenseRefsIn(term.text) {
					if _, ok := t.names[ref]; !ok {
						t.names[ref] = strings.TrimPrefix(ref, "LicenseRef-")
					}
				}
			}
		}
	}
	return t
}

func (t *licenseRefTable) refFor(name string) string {
	if t.plain {
		return licenseRefFor(name)
	}
	if ref, ok := t.byName[name]; ok {
		return ref
	}
	base := licenseRefFor(name)
	ref := base
	for n := 2; t.names[ref] != "" && t.names[ref] != name; n++ {
		ref = fmt.Sprintf("%s-%d", base, n)
	}
	t.names[ref], t.byName[name] = name, ref
	return ref
}

// licenseExpression: join terms into one expression
func licenseExpression(terms []licenseTerm, refs *licenseRefTable) string {
	parts := make([]string, 0, len(terms))
	for _, t := range terms {
		switch {
		case t.id != "":
			parts = append(parts, t.id)
		case t.expr:
			// group compound operands
			if len(terms) > 1 && strings.ContainsAny(t.text, " \t()") {
				parts = append(parts, "("+t.text+")")
			} else {
				parts = append(parts, t.text)
			}
		default:
			parts = append(parts, refs.refFor(t.text))
		}
	}
	return strings.Join(slices.Compact(parts), " AND ") // A AND A is A
}

// licenseRefsIn: LicenseRef ids in expr
func licenseRefsIn(expr string) []string {
	var out []string
	for _, w := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(expr)) {
		if strings.HasPrefix(w, "LicenseRef-") && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}
