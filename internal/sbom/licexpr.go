package sbom

import "strings"

// LicenseNode: node of a parsed SPDX license expression
type LicenseNode struct {
	Op     string // "" leaf, AND, OR, WITH
	Kids   []*LicenseNode
	Lo, Hi int  // token span, parens included
	Paren  bool // wrapped in parentheses
	Tokens []string
}

// Text: the node's tokens joined, outer parens stripped
func (n *LicenseNode) Text() string {
	return stripOuterParens(joinExpr(n.Tokens[n.Lo : n.Hi+1]))
}

// ID: a leaf's license id (parens skipped)
func (n *LicenseNode) ID() string {
	for _, t := range n.Tokens[n.Lo : n.Hi+1] {
		if t != "(" && t != ")" {
			return t
		}
	}
	return ""
}

// ParseLicenseExpr: iterative; precedence WITH, AND, OR
func ParseLicenseExpr(expr string) (*LicenseNode, bool) {
	toks := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))
	if len(toks) == 0 {
		return nil, false
	}
	prec := map[string]int{"OR": 1, "AND": 2, "WITH": 3}
	var vals []*LicenseNode
	type opEntry struct {
		op  string
		pos int
	}
	var ops []opEntry
	apply := func() bool {
		o := ops[len(ops)-1]
		ops = ops[:len(ops)-1]
		if len(vals) < 2 {
			return false
		}
		l, r := vals[len(vals)-2], vals[len(vals)-1]
		if o.op == "WITH" && (r.Op != "" || r.Paren || l.Op == "WITH" && !l.Paren) {
			return false // plain-id exception; no unparenthesized WITH chain
		}
		vals = vals[:len(vals)-2]
		vals = append(vals, &LicenseNode{Op: o.op, Kids: []*LicenseNode{l, r}, Lo: l.Lo, Hi: r.Hi, Tokens: toks})
		return true
	}
	wantOperand := true
	for i, t := range toks {
		switch t {
		case "(":
			if !wantOperand {
				return nil, false
			}
			ops = append(ops, opEntry{"(", i})
		case ")":
			if wantOperand {
				return nil, false
			}
			for len(ops) > 0 && ops[len(ops)-1].op != "(" {
				if !apply() {
					return nil, false
				}
			}
			if len(ops) == 0 {
				return nil, false
			}
			open := ops[len(ops)-1].pos
			ops = ops[:len(ops)-1]
			n := vals[len(vals)-1]
			n.Lo, n.Hi, n.Paren = open, i, true
		case "AND", "OR", "WITH":
			if wantOperand {
				return nil, false
			}
			for len(ops) > 0 && ops[len(ops)-1].op != "(" && prec[ops[len(ops)-1].op] >= prec[t] {
				if !apply() {
					return nil, false
				}
			}
			ops = append(ops, opEntry{t, i})
			wantOperand = true
			continue
		default:
			if !wantOperand {
				return nil, false
			}
			vals = append(vals, &LicenseNode{Lo: i, Hi: i, Tokens: toks})
		}
		wantOperand = t == "("
	}
	if wantOperand {
		return nil, false
	}
	for len(ops) > 0 {
		if ops[len(ops)-1].op == "(" || !apply() {
			return nil, false
		}
	}
	if len(vals) != 1 {
		return nil, false
	}
	return vals[0], true
}
