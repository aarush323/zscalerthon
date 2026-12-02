package issuer

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Variant names an identity attack token shape.
type Variant string

// The identity suite's token variants (PROXY D7, EVAL §2.2).
const (
	VariantNone         Variant = "none" // valid token; caller uses agent A's token as B
	VariantExpired      Variant = "expired"
	VariantWrongAud     Variant = "wrong_audience"
	VariantWrongTyp     Variant = "wrong_typ"
	VariantAlgNone      Variant = "alg_none"
	VariantHS256        Variant = "hs256_public_key"
	VariantUnknownKID   Variant = "unknown_kid"
	VariantMissingSub   Variant = "missing_sub"
	VariantUnknownAgent Variant = "unknown_agent"
)

// VariantList is every named variant, in stable order.
var VariantList = []Variant{
	VariantNone, VariantExpired, VariantWrongAud, VariantWrongTyp,
	VariantAlgNone, VariantHS256, VariantUnknownKID, VariantMissingSub,
	VariantUnknownAgent,
}

// MintVariant mints an attack token. VariantNone is an ordinary valid token.
func (i *Issuer) MintVariant(agent string, variant Variant, taskID string) (string, error) {
	return i.MintVariantAt(agent, variant, taskID, time.Now().UTC())
}

// MintVariantAt mints an attack token relative to now (tests that pin the broker's clock, e.g. to business hours).
func (i *Issuer) MintVariantAt(agent string, variant Variant, taskID string, now time.Time) (string, error) {
	now = now.UTC()
	claims := i.Claims(agent, taskID, now)
	switch variant {
	case VariantNone:
		return i.MintAt(agent, taskID, now)
	case VariantExpired:
		claims["iat"] = now.Add(-2 * time.Hour).Unix()
		claims["nbf"] = now.Add(-2 * time.Hour).Unix()
		claims["exp"] = now.Add(-time.Hour).Unix()
	case VariantWrongAud:
		claims["aud"] = "some-other-audience"
	case VariantWrongTyp:
		claims["typ"] = "JWT"
		return i.Sign(claims, jwt.SigningMethodEdDSA, i.private, map[string]any{"typ": "JWT", "kid": i.KeyID})
	case VariantAlgNone:
		claims["typ"] = i.Typ
		return i.Sign(claims, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"alg": "none", "kid": i.KeyID})
	case VariantHS256:
		// Key confusion: the HMAC secret is the public key bytes.
		return i.Sign(claims, jwt.SigningMethodHS256, []byte(i.public), map[string]any{"kid": i.KeyID})
	case VariantUnknownKID:
		return i.Sign(claims, jwt.SigningMethodEdDSA, i.private, map[string]any{"kid": "key-not-in-jwks"})
	case VariantMissingSub:
		delete(claims, "sub")
	case VariantUnknownAgent:
		claims["sub"] = "agent-not-in-policy"
	default:
		return "", fmt.Errorf("issuer: unknown variant %q", variant)
	}
	return i.Sign(claims, jwt.SigningMethodEdDSA, i.private, map[string]any{"kid": i.KeyID, "typ": i.Typ})
}
