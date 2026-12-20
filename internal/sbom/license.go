package sbom

import (
	"math"
	"slices"
	"strings"
	"unicode"
)

// LicenseTerms: canonical license keys for comparison
// "A AND B" == [A, B]; LicenseRef-x == sha256:x == x; OR/WITH kept whole
func LicenseTerms(lics []string) []string {
	m := LicenseTermNames(lics)
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// LicenseTermNames: canonical key -> display name
func LicenseTermNames(lics []string) map[string]string {
	out := map[string]string{}
	for _, l := range lics {
		l = stripOuterParens(strings.TrimSpace(l))
		if l == "" {
			continue
		}
		for _, p := range topLevelAnd(l) {
			name, key := termKey(p)
			if _, ok := out[key]; name != "" && !ok {
				out[key] = name
			}
		}
	}
	return out
}

// deprecatedSPDX: id -> replacement (license-list-XML obsoletedBy)
var deprecatedSPDX = map[string]string{
	"gpl-1.0": "GPL-1.0-only", "gpl-1.0+": "GPL-1.0-or-later",
	"gpl-2.0": "GPL-2.0-only", "gpl-2.0+": "GPL-2.0-or-later",
	"gpl-3.0": "GPL-3.0-only", "gpl-3.0+": "GPL-3.0-or-later",
	"lgpl-2.0": "LGPL-2.0-only", "lgpl-2.0+": "LGPL-2.0-or-later",
	"lgpl-2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later",
	"lgpl-3.0": "LGPL-3.0-only", "lgpl-3.0+": "LGPL-3.0-or-later",
	"agpl-1.0": "AGPL-1.0-only", "agpl-1.0+": "AGPL-1.0-or-later",
	"agpl-3.0": "AGPL-3.0-only", "agpl-3.0+": "AGPL-3.0-or-later",
	"gfdl-1.1": "GFDL-1.1-only", "gfdl-1.1+": "GFDL-1.1-or-later",
	"gfdl-1.2": "GFDL-1.2-only", "gfdl-1.2+": "GFDL-1.2-or-later",
	"gfdl-1.3": "GFDL-1.3-only", "gfdl-1.3+": "GFDL-1.3-or-later",
	"gpl-2.0-with-autoconf-exception+":  "GPL-2.0-or-later WITH Autoconf-exception-2.0",
	"gpl-2.0-with-bison-exception+":     "GPL-2.0-or-later WITH Bison-exception-2.2",
	"gpl-2.0-with-classpath-exception+": "GPL-2.0-or-later WITH Classpath-exception-2.0",
	"gpl-2.0-with-font-exception+":      "GPL-2.0-or-later WITH Font-exception-2.0",
	"gpl-2.0-with-gcc-exception+":       "GPL-2.0-or-later WITH GCC-exception-2.0",
	"gpl-3.0-with-autoconf-exception+":  "GPL-3.0-or-later WITH Autoconf-exception-3.0",
	"gpl-3.0-with-gcc-exception+":       "GPL-3.0-or-later WITH GCC-exception-3.1",
	"gpl-2.0-with-autoconf-exception":   "GPL-2.0-only WITH Autoconf-exception-2.0",
	"gpl-2.0-with-bison-exception":      "GPL-2.0-only WITH Bison-exception-2.2",
	"gpl-2.0-with-classpath-exception":  "GPL-2.0-only WITH Classpath-exception-2.0",
	"gpl-2.0-with-font-exception":       "GPL-2.0-only WITH Font-exception-2.0",
	"gpl-2.0-with-gcc-exception":        "GPL-2.0-only WITH GCC-exception-2.0",
	"gpl-3.0-with-autoconf-exception":   "GPL-3.0-only WITH Autoconf-exception-3.0",
	"gpl-3.0-with-gcc-exception":        "GPL-3.0-only WITH GCC-exception-3.1",
}

// currentSPDX: replacement if deprecated
func currentSPDX(id string) string {
	if r, ok := deprecatedSPDX[strings.ToLower(id)]; ok {
		return r
	}
	return id
}

// termKey: per-id keys; SPDX expression structure kept, so
// LicenseRef-MIT-OR-Apache-2.0 != MIT OR Apache-2.0. Deprecated SPDX ids
// key as their replacement (GPL-2.0 == GPL-2.0-only).
func termKey(term string) (name, key string) {
	term = strings.TrimSpace(term)
	words := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(term))
	if !isExpression(words) {
		// single id or free text ("Apache 2.0"): SPDX LicenseRef folding
		name = trimLicenseRef(term)
		if cur := currentSPDX(name); cur != name {
			_, key = termKey(cur) // may be "X WITH Y"
			return name, key
		}
		return name, licenseKey(name)
	}
	out := make([]string, 0, len(words))
	for _, w := range words {
		switch w {
		case "AND", "OR", "WITH", "(", ")":
			out = append(out, w)
		default:
			// "-with-X-exception" -> "id WITH X", no parens
			for _, part := range strings.Fields(currentSPDX(trimLicenseRef(w))) {
				if part != "WITH" {
					part = licenseKey(part)
				}
				out = append(out, part)
			}
		}
	}
	return term, strings.Join(out, " ")
}

// isExpression: ids joined by ops, lone op excluded
func isExpression(words []string) bool {
	ops, ids, prevID := 0, 0, false
	for _, w := range words {
		switch w {
		case "AND", "OR", "WITH":
			ops++
			prevID = false
		case "(", ")":
		default:
			if prevID {
				return false
			}
			prevID = true
			ids++
		}
	}
	return ops > 0 && ids > 0
}

// licenseKey: case-folded, SPDX idstring chars (MIT/X11 == MIT-X11)
func licenseKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, s)
}

func trimLicenseRef(s string) string {
	s = strings.TrimSpace(s)
	for _, pre := range []string{"LicenseRef-", "sha256:"} {
		if len(s) > len(pre) && strings.EqualFold(s[:len(pre)], pre) {
			s = s[len(pre):]
		}
	}
	return osgiLicense(s)
}

// osgiLicense: OSGi Bundle-License "<url>;description=BUSL-1.1" -> BUSL-1.1
// also SPDX-folded "https---...-description-BUSL-1.1"
func osgiLicense(s string) string {
	low := strings.ToLower(s)
	for _, sep := range []string{";description=", "-description-"} {
		i := strings.Index(low, sep)
		url := strings.HasPrefix(low, "http:") || strings.HasPrefix(low, "https:") || strings.HasPrefix(low, "http---") || strings.HasPrefix(low, "https---")
		if i <= 0 || !url {
			continue
		}
		desc, _, _ := strings.Cut(s[i+len(sep):], ";")
		if desc = strings.TrimSpace(desc); desc != "" && !strings.ContainsAny(desc, " \t") {
			return desc
		}
	}
	return s
}

// topLevelAnd: split top-level AND, flatten parens
func topLevelAnd(l string) []string {
	if !isExpression(strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(l))) {
		return []string{l}
	}
	root, ok := ParseLicenseExpr(l)
	if !ok {
		return []string{l}
	}
	if root.Op != "AND" {
		return []string{l} // top-level OR/WITH stays whole
	}
	var out []string
	stack := []*LicenseNode{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Op == "AND" {
			stack = append(stack, n.Kids[1], n.Kids[0])
			continue
		}
		out = append(out, n.Text())
	}
	return out
}

// joinExpr: "( A )" -> "(A)"
func joinExpr(words []string) string {
	return strings.NewReplacer("( ", "(", " )", ")").Replace(strings.Join(words, " "))
}

// SameLicenses: equal after LicenseTerms
func SameLicenses(a, b []string) bool {
	return slices.Equal(LicenseTerms(a), LicenseTerms(b))
}

// stripOuterParens: "(A AND B)" -> "A AND B"
func stripOuterParens(s string) string {
	if !wrapped(s) {
		return s
	}
	// windows[k]: s after k strips
	type window struct{ lo, hi int } // inclusive byte offsets
	windows := []window{{0, len(s) - 1}}
	for w := windows[0]; wrapped(s[w.lo : w.hi+1]); w = windows[len(windows)-1] {
		inner := s[w.lo+1 : w.hi]
		left := strings.TrimLeftFunc(inner, unicode.IsSpace)
		lo := w.lo + 1 + len(inner) - len(left)
		windows = append(windows, window{lo, lo + len(strings.TrimRightFunc(left, unicode.IsSpace)) - 1})
	}
	// depth[i]: paren depth before byte i
	last := len(windows) - 2
	depth := make([]int32, windows[0].hi+2)
	for i := 0; i <= windows[0].hi; i++ {
		depth[i+1] = depth[i]
		switch s[i] {
		case '(':
			depth[i+1]++
		case ')':
			depth[i+1]--
		}
	}
	// first refused strip; nested ranges, one pass
	firstRefused := last + 1
	a, b := windows[last].lo+1, windows[last].lo
	minDepth := int32(math.MaxInt32)
	for k := last; k >= 0; k-- {
		for a > windows[k].lo+1 {
			a--
			minDepth = min(minDepth, depth[a])
		}
		for b < windows[k].hi {
			b++
			minDepth = min(minDepth, depth[b])
		}
		if minDepth <= depth[windows[k].lo] {
			firstRefused = k
		}
	}
	w := windows[firstRefused]
	return s[w.lo : w.hi+1]
}

func wrapped(s string) bool {
	return len(s) > 1 && s[0] == '(' && s[len(s)-1] == ')'
}

// LicenseIDs: every license id in the expressions (AND/OR/WITH split)
func LicenseIDs(lics []string) map[string]string {
	out := map[string]string{}
	for _, l := range lics {
		// whole value too: free text like "SEE LICENSE IN LICENSE.txt"
		if name, key := termKey(stripOuterParens(l)); name != "" {
			out[key] = name
		}
		words := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(l))
		if !isExpression(words) {
			// free text whole, unless deprecated expr id
			if len(words) != 1 || !strings.Contains(currentSPDX(trimLicenseRef(words[0])), " ") {
				continue
			}
		}
		for _, w := range words {
			switch w {
			case "AND", "OR", "WITH":
				continue
			}
			name := trimLicenseRef(w)
			for _, id := range strings.Fields(currentSPDX(name)) {
				if id == "WITH" || name == "" {
					continue
				}
				if _, ok := out[licenseKey(id)]; !ok {
					out[licenseKey(id)] = name
				}
			}
		}
	}
	return out
}

// LicenseKey: comparison key for one license id or name
func LicenseKey(id string) string {
	_, key := termKey(id)
	return key
}
