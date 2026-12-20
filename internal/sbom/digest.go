package sbom

import (
	"maps"
	"slices"
	"strings"
)

// HashKind folds SHA-256/SHA256/sha256 (and SHA512/256) to one key
func HashKind(alg string) string {
	return strings.NewReplacer("-", "", "_", "", "/", "").Replace(strings.ToLower(alg))
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// DigestKind: one folded kind's original keys and value set
type DigestKind struct {
	Kind   string          // folded kind, e.g. sha256
	Keys   []string        // original keys, sorted
	Values map[string]bool // normalized (hex lowercased)
}

// DigestKinds groups digests by folded kind
func DigestKinds(d map[string]string) map[string]*DigestKind {
	out := make(map[string]*DigestKind, len(d))
	for _, k := range slices.Sorted(maps.Keys(d)) {
		kind := HashKind(k)
		dk := out[kind]
		if dk == nil {
			dk = &DigestKind{Kind: kind, Values: map[string]bool{}}
			out[kind] = dk
		}
		dk.Keys = append(dk.Keys, k)
		dk.Values[normDigest(kind, d[k])] = true
	}
	return out
}

// SameValues: same digest value set
func (k *DigestKind) SameValues(o *DigestKind) bool {
	return maps.Equal(k.Values, o.Values)
}

// Has: v is one of the kind's values
func (k *DigestKind) Has(v string) bool {
	return k.Values[normDigest(k.Kind, v)]
}

// Raw joins the kind's original values, key order
func (k *DigestKind) Raw(d map[string]string) string {
	vals := make([]string, len(k.Keys))
	for i, key := range k.Keys {
		vals[i] = d[key]
	}
	return strings.Join(vals, ",")
}

// digest sizes in bytes; hex form is 2x
var digestBytes = map[string]int{
	"md5": 16, "sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64,
	"sha512224": 28, "sha512256": 32, "sha3224": 28, "sha3256": 32, "sha3384": 48, "sha3512": 64,
	"blake2b256": 32, "blake2b384": 48, "blake2b512": 64, "blake3": 32,
}

// lowercase hex only; length tells hex from base64
func normDigest(kind, v string) string {
	if n, known := digestBytes[kind]; known && len(v) == 2*n && isHex(v) {
		return strings.ToLower(v)
	}
	return v
}
