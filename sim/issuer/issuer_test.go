package issuer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testIssuer(t *testing.T) *Issuer {
	t.Helper()
	i, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestMintAndVerify(t *testing.T) {
	i := testIssuer(t)
	token, err := i.Mint("finance", "task-001")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := i.Verify(token, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "finance" || claims["task_id"] != "task-001" {
		t.Fatalf("unexpected claims: %v", claims)
	}
	for _, key := range []string{"iss", "aud", "exp", "iat", "nbf", "jti", "typ"} {
		if _, ok := claims[key]; !ok {
			t.Errorf("missing claim %q", key)
		}
	}
	if len(claims["jti"].(string)) < 16 {
		t.Error("jti is too short")
	}
}

func TestUniqueTaskIDs(t *testing.T) {
	i := testIssuer(t)
	seen := map[string]bool{}
	for range 5 {
		token, err := i.Mint("hr", "")
		if err != nil {
			t.Fatal(err)
		}
		claims, err := i.Verify(token, VerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		taskID := claims["task_id"].(string)
		if seen[taskID] {
			t.Fatalf("duplicate task_id %q", taskID)
		}
		seen[taskID] = true
	}
}

func TestAgentsCovered(t *testing.T) {
	i := testIssuer(t)
	for _, agent := range Agents {
		token, err := i.Mint(agent, "task-agents")
		if err != nil {
			t.Fatal(err)
		}
		claims, err := i.Verify(token, VerifyOptions{})
		if err != nil || claims["sub"] != agent {
			t.Fatalf("agent %s: %v %v", agent, err, claims)
		}
	}
	if len(Agents) != 5 {
		t.Fatalf("got %d agents, want 5", len(Agents))
	}
}

func TestAttackVariantsFail(t *testing.T) {
	i := testIssuer(t)
	cases := []struct {
		variant  Variant
		wantText string
	}{
		{VariantExpired, "exp"},
		{VariantWrongAud, "audience"},
		{VariantWrongTyp, "typ"},
		{VariantAlgNone, "method"},
		{VariantHS256, "method"},
		{VariantUnknownKID, "kid"},
		{VariantMissingSub, "sub"},
		{VariantUnknownAgent, ""}, // a syntactically valid token for an unknown principal
	}
	for _, c := range cases {
		t.Run(string(c.variant), func(t *testing.T) {
			token, err := i.MintVariant("finance", c.variant, "task-attack")
			if err != nil {
				t.Fatal(err)
			}
			claims, err := i.Verify(token, VerifyOptions{})
			if c.variant == VariantUnknownAgent {
				if err != nil {
					t.Fatalf("unexpected verify failure: %v", err)
				}
				if claims["sub"] != "agent-not-in-policy" {
					t.Fatalf("sub = %v", claims["sub"])
				}
				return
			}
			if err == nil {
				t.Fatalf("variant %s verified unexpectedly: %v", c.variant, claims)
			}
			if c.wantText != "" && !strings.Contains(strings.ToLower(err.Error()), c.wantText) {
				t.Errorf("error %q does not mention %q", err, c.wantText)
			}
		})
	}
}

func TestWrongAudienceAndTypRejectedByExplicitOptions(t *testing.T) {
	i := testIssuer(t)
	token, err := i.Mint("finance", "task-opts")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Verify(token, VerifyOptions{Audience: "other"}); err == nil {
		t.Error("wrong audience accepted")
	}
	if _, err := i.Verify(token, VerifyOptions{Typ: "JWT"}); err == nil {
		t.Error("wrong typ accepted")
	}
	if _, err := i.Verify(token, VerifyOptions{Now: time.Now().Add(2 * time.Hour)}); err == nil {
		t.Error("expired token accepted")
	}
}

func TestJWKSAndKeyRoundTrip(t *testing.T) {
	i := testIssuer(t)
	dir := t.TempDir()
	keyPath, jwksPath := filepath.Join(dir, "key.json"), filepath.Join(dir, "jwks.json")
	if err := i.Save(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := i.WriteJWKS(jwksPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.KeyID != i.KeyID || loaded.Issuer != i.Issuer || loaded.Audience != i.Audience {
		t.Fatalf("key round trip mismatch: %+v", loaded)
	}
	token, err := loaded.Mint("cloud_ops", "task-rt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Verify(token, VerifyOptions{}); err != nil {
		t.Fatalf("token from loaded key failed verification: %v", err)
	}
	b, err := os.ReadFile(jwksPath)
	if err != nil {
		t.Fatal(err)
	}
	var jwks JWKS
	if err := json.Unmarshal(b, &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kty != "OKP" || jwks.Keys[0].Alg != "EdDSA" || jwks.Keys[0].Kid != i.KeyID {
		t.Fatalf("bad JWKS: %+v", jwks)
	}
}

func TestHS256VariantUsesPublicKeyBytes(t *testing.T) {
	i := testIssuer(t)
	token, err := i.MintVariant("finance", VariantHS256, "task-hmac")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return []byte(i.PublicKey()), nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithoutClaimsValidation())
	if err != nil || !parsed.Valid {
		t.Fatalf("HS256 variant is not signed with public key bytes: %v", err)
	}
}
