// Package identity verifies agent JWTs, loads local JWKS key sets, tracks single-use
// token replays, and extracts tokens from transport-specific sources (PROXY D7).
package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// Supported JWT signing algorithms (PROXY D7).
const (
	AlgEdDSA = "EdDSA"
	AlgRS256 = "RS256"
)

// Key is one public verification key pinned to a single JWT algorithm.
type Key struct {
	ID        string
	Alg       string
	PublicKey crypto.PublicKey
}

// KeySet is an immutable map of kid → Key loaded from a local JWKS file at startup.
type KeySet struct {
	keys map[string]Key
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// LoadJWKS reads and parses a JWKS JSON file from disk (no network access, PROXY D7).
func LoadJWKS(path string) (*KeySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read jwks %q: %w", path, err)
	}
	return ParseJWKS(raw)
}

// ParseJWKS parses a JWKS JSON document and pins each key to its declared algorithm.
// Only EdDSA (OKP/Ed25519) and RS256 (RSA) keys are accepted.
func ParseJWKS(raw []byte) (*KeySet, error) {
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("jwks contains no keys")
	}
	keys := make(map[string]Key, len(doc.Keys))
	for i, entry := range doc.Keys {
		k, err := parseJWK(entry)
		if err != nil {
			return nil, fmt.Errorf("jwks key[%d] (kid=%q): %w", i, entry.Kid, err)
		}
		if _, dup := keys[k.ID]; dup {
			return nil, fmt.Errorf("jwks contains duplicate kid %q", k.ID)
		}
		keys[k.ID] = k
	}
	return &KeySet{keys: keys}, nil
}

// NewKeySet constructs a KeySet directly from pre-parsed keys (useful in tests).
func NewKeySet(list ...Key) (*KeySet, error) {
	if len(list) == 0 {
		return nil, errors.New("key set must not be empty")
	}
	keys := make(map[string]Key, len(list))
	for _, k := range list {
		if k.ID == "" {
			return nil, errors.New("key id must not be empty")
		}
		if err := validateKeyAlg(k); err != nil {
			return nil, err
		}
		if _, dup := keys[k.ID]; dup {
			return nil, fmt.Errorf("duplicate kid %q", k.ID)
		}
		keys[k.ID] = k
	}
	return &KeySet{keys: keys}, nil
}

// Lookup returns the key for kid.
func (ks *KeySet) Lookup(kid string) (Key, bool) {
	if ks == nil {
		return Key{}, false
	}
	k, ok := ks.keys[kid]
	return k, ok
}

// Len returns the number of keys in the set.
func (ks *KeySet) Len() int {
	if ks == nil {
		return 0
	}
	return len(ks.keys)
}

func parseJWK(e jwkEntry) (Key, error) {
	if e.Kid == "" {
		return Key{}, errors.New("missing kid")
	}
	switch e.Alg {
	case AlgEdDSA:
		if e.Kty != "OKP" || e.Crv != "Ed25519" {
			return Key{}, fmt.Errorf("EdDSA key must have kty=OKP and crv=Ed25519, got %q/%q", e.Kty, e.Crv)
		}
		x, err := base64.RawURLEncoding.DecodeString(e.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return Key{}, errors.New("invalid Ed25519 public key bytes")
		}
		return Key{ID: e.Kid, Alg: AlgEdDSA, PublicKey: ed25519.PublicKey(x)}, nil
	case AlgRS256:
		if e.Kty != "RSA" {
			return Key{}, fmt.Errorf("RS256 key must have kty=RSA, got %q", e.Kty)
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(e.N)
		if err != nil || len(nBytes) == 0 {
			return Key{}, errors.New("invalid RSA modulus n")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(e.E)
		if err != nil || len(eBytes) == 0 {
			return Key{}, errors.New("invalid RSA exponent e")
		}
		eInt := new(big.Int).SetBytes(eBytes)
		if !eInt.IsInt64() || eInt.Int64() < 3 {
			return Key{}, errors.New("invalid RSA exponent value")
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eInt.Int64()),
		}
		if pub.N.BitLen() < 2048 {
			return Key{}, fmt.Errorf("RSA key too small: %d bits (minimum 2048)", pub.N.BitLen())
		}
		return Key{ID: e.Kid, Alg: AlgRS256, PublicKey: pub}, nil
	default:
		return Key{}, fmt.Errorf("unsupported algorithm %q (only EdDSA and RS256 are allowed)", e.Alg)
	}
}

func validateKeyAlg(k Key) error {
	switch k.Alg {
	case AlgEdDSA:
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("key %q: EdDSA requires ed25519.PublicKey", k.ID)
		}
	case AlgRS256:
		pub, ok := k.PublicKey.(*rsa.PublicKey)
		if !ok || pub == nil || pub.N == nil {
			return fmt.Errorf("key %q: RS256 requires *rsa.PublicKey", k.ID)
		}
	default:
		return fmt.Errorf("key %q: unsupported algorithm %q", k.ID, k.Alg)
	}
	return nil
}
