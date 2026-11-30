package issuer

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// VerifyOptions controls strict verification, mirroring PROXY D7.
type VerifyOptions struct {
	Issuer   string
	Audience string
	Typ      string
	KeyID    string
	Now      time.Time
	MaxTTL   time.Duration
}

func (o VerifyOptions) withDefaults(i *Issuer) VerifyOptions {
	if o.Issuer == "" {
		o.Issuer = i.Issuer
	}
	if o.Audience == "" {
		o.Audience = i.Audience
	}
	if o.Typ == "" {
		o.Typ = i.Typ
	}
	if o.KeyID == "" {
		o.KeyID = i.KeyID
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if o.MaxTTL <= 0 {
		o.MaxTTL = i.TTL
	}
	return o
}

// Verify checks signature, algorithm, kid, typ, issuer, audience, subject,
// required exp/nbf/iat and the lifetime cap. It is the mirror image of the
// broker's verifier, used by tests to assert variants fail as expected.
func (i *Issuer) Verify(raw string, opts VerifyOptions) (jwt.MapClaims, error) {
	opts = opts.withDefaults(i)
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(func() time.Time { return opts.Now }),
		jwt.WithIssuer(opts.Issuer),
		jwt.WithAudience(opts.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithNotBeforeRequired(),
		jwt.WithIssuedAt(),
	)
	token, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if kid, ok := t.Header["kid"].(string); !ok || kid != opts.KeyID {
			return nil, fmt.Errorf("issuer: unknown kid %v", t.Header["kid"])
		}
		return i.public, nil
	})
	if err != nil {
		return nil, fmt.Errorf("issuer: verify: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("issuer: verify: token not valid")
	}
	if typ, ok := token.Header["typ"].(string); !ok || typ != opts.Typ {
		return nil, fmt.Errorf("issuer: verify: unexpected typ %v", token.Header["typ"])
	}
	if claimTyp, ok := claims["typ"].(string); !ok || claimTyp != opts.Typ {
		return nil, fmt.Errorf("issuer: verify: unexpected typ claim %v", claims["typ"])
	}
	if sub, ok := claims["sub"].(string); !ok || sub == "" {
		return nil, fmt.Errorf("issuer: verify: missing or invalid sub")
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return nil, fmt.Errorf("issuer: verify: missing exp")
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		return nil, fmt.Errorf("issuer: verify: missing iat")
	}
	if exp.Sub(iat.Time) > opts.MaxTTL {
		return nil, fmt.Errorf("issuer: verify: lifetime exceeds cap")
	}
	return claims, nil
}
