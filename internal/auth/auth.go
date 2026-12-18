// Package auth handles gateway keys and the admin token. Only SHA-256 hashes
// are stored. A fast hash is enough because the keys are random 256-bit
// values: there is nothing to guess with a dictionary (see ADR 0004).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
)

const (
	hashPrefix = "sha256:"
	alphabet   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	randomLen  = 43 // 43 base62 characters are just over 256 bits
)

// TenantNameRe is the allowed tenant name format. Underscores are excluded so
// that lseal_<tenant>_<random> is unambiguous.
var TenantNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9\-]{0,30}[a-z0-9])?$`)

// Hash is a SHA-256 digest of a key.
type Hash [sha256.Size]byte

// HashKey hashes a key.
func HashKey(key string) Hash { return sha256.Sum256([]byte(key)) }

// String returns the config representation, "sha256:<hex>".
func (h Hash) String() string { return hashPrefix + hex.EncodeToString(h[:]) }

// ParseHash parses the config representation.
func ParseHash(s string) (Hash, error) {
	var h Hash
	digest, ok := strings.CutPrefix(s, hashPrefix)
	b, err := hex.DecodeString(digest)
	if !ok || err != nil || len(b) != len(h) {
		return h, errors.New(`want "sha256:" followed by 64 hex digits`)
	}
	copy(h[:], b)
	return h, nil
}

// NewGatewayKey creates a random key for a tenant.
func NewGatewayKey(tenant string) (string, error) {
	if !TenantNameRe.MatchString(tenant) {
		return "", fmt.Errorf("invalid tenant name %q", tenant)
	}
	r, err := randomString()
	return "lseal_" + tenant + "_" + r, err
}

// NewAdminToken creates a random admin token.
func NewAdminToken() (string, error) {
	r, err := randomString()
	return "lsealadmin_" + r, err
}

func randomString() (string, error) {
	b := make([]byte, randomLen)
	n := big.NewInt(int64(len(alphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", fmt.Errorf("reading random bytes: %w", err)
		}
		b[i] = alphabet[v.Int64()]
	}
	return string(b), nil
}

// Keyring maps key hashes to tenants.
type Keyring struct {
	entries []entry
}

type entry struct {
	hash   Hash
	tenant string
}

// Add registers a hash. The same hash cannot belong to two tenants.
func (k *Keyring) Add(tenant string, h Hash) error {
	for _, e := range k.entries {
		if e.hash == h {
			return fmt.Errorf("key hash is used by both %q and %q", e.tenant, tenant)
		}
	}
	k.entries = append(k.entries, entry{h, tenant})
	return nil
}

// Lookup returns the tenant that owns key. It always compares against every
// entry in constant time, so the duration says nothing about the stored hashes.
func (k *Keyring) Lookup(key string) (string, bool) {
	h := HashKey(key)
	match := -1
	for i := range k.entries {
		if subtle.ConstantTimeCompare(h[:], k.entries[i].hash[:]) == 1 {
			match = i
		}
	}
	if match < 0 || key == "" {
		return "", false
	}
	return k.entries[match].tenant, true
}

// Matches compares key with one hash in constant time.
func (h Hash) Matches(key string) bool {
	got := HashKey(key)
	return key != "" && subtle.ConstantTimeCompare(got[:], h[:]) == 1
}

// BearerToken extracts the token from the Authorization header.
func BearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}
