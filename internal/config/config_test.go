package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Lookup {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func minimal() map[string]string {
	return map[string]string{
		"ZT_UPSTREAM_URL":       "http://acmesim:9000/mcp",
		"ZT_TOKEN_ISSUER":       "https://issuer.acme.test",
		"ZT_TOKEN_AUDIENCE":     "zt-broker",
		"ZT_JWKS_PATH":          "/keys/jwks.json",
		"ZT_POLICY_PATH":        "/policy/acme.bundle.dsse.json",
		"ZT_POLICY_PUBKEY_PATH": "/policy/keys.json",
		"ZT_AUDIT_PATH":         "/var/lib/zt/audit/audit.jsonl",
		"ZT_AUDIT_KEY_PATH":     "/keys/audit.key",
	}
}

func TestDefaultsFromMinimalEnv(t *testing.T) {
	c, err := Load(env(minimal()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy.CallTimeout != 28*time.Second || c.Proxy.Approver != "deny" || c.Identity.ReplayMode != "allow_reuse" ||
		c.Identity.AgentClaim != "sub" || c.Audit.CheckpointDir != "/var/lib/zt/audit/checkpoints" ||
		c.Audit.PubkeyPath != "/keys/audit.key.pub" || c.Detect.Detectors[0] != "all" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestApproverDefaultsToSandboxWithURL(t *testing.T) {
	m := minimal()
	m["ZT_APPROVER_URL"] = "http://approver:8000/approve"
	c, err := Load(env(m))
	if err != nil || c.Proxy.Approver != "sandbox" {
		t.Fatalf("approver %q err %v", c.Proxy.Approver, err)
	}
}

func TestEveryMissingRequiredIsNamed(t *testing.T) {
	_, err := Load(env(map[string]string{}))
	if err == nil {
		t.Fatal("empty environment accepted")
	}
	for _, k := range []string{"ZT_TOKEN_ISSUER", "ZT_TOKEN_AUDIENCE", "ZT_JWKS_PATH", "ZT_POLICY_PATH", "ZT_AUDIT_PATH", "ZT_AUDIT_KEY_PATH", "ZT_UPSTREAM_URL"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error does not name %s: %v", k, err)
		}
	}
}

func TestRejectsBadValues(t *testing.T) {
	cases := map[string]map[string]string{
		"both upstreams":        {"ZT_UPSTREAM_CMD": `["acmesim"]`},
		"cmd not json":          {"ZT_UPSTREAM_URL": "", "ZT_UPSTREAM_CMD": "acmesim --stdio"},
		"bad url scheme":        {"ZT_UPSTREAM_URL": "file:///etc/passwd"},
		"bad duration":          {"ZT_CALL_TIMEOUT": "soon"},
		"timeout over budget":   {"ZT_CALL_TIMEOUT": "45s"},
		"unknown replay mode":   {"ZT_TOKEN_REPLAY_MODE": "sometimes"},
		"sandbox without url":   {"ZT_APPROVER": "sandbox"},
		"unsigned without flag": {"ZT_POLICY_PUBKEY_PATH": ""},
	}
	for name, over := range cases {
		m := minimal()
		for k, v := range over {
			m[k] = v
		}
		if _, err := Load(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
