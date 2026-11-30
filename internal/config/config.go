// Package config reads every broker setting from the environment once at startup and hands typed structs to
// constructors (ARCHITECTURE §4). It is the only package that reads the environment. Each variable is
// defined by exactly one spec: proxy/identity/lifecycle in PROXY D16, audit in AUDIT D10, policy in POLICY §7.3,
// detectors and decide tables in DETECT §10.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Proxy holds PROXY D16 settings.
type Proxy struct {
	Downstream         string // http | stdio
	ListenAddr         string
	AllowedOrigins     []string
	AllowedHosts       []string // empty: Host not checked
	UpstreamURL        string
	UpstreamCmd        []string // JSON argv
	UpstreamEnvPass    []string
	UpstreamTokenPath  string
	CallTimeout        time.Duration
	QuarantineDir      string
	QuarantineMaxBytes int64
	ShutdownGrace      time.Duration
	AdminAddr          string
	LogLevel           string
	BrokerID           string
	Approver           string // sandbox | deny
	ApproverURL        string
	AgentTokenFromEnv  string // stdio downstream: ZT_AGENT_TOKEN
}

// Identity holds the token verification settings (PROXY D7, D16).
type Identity struct {
	Source     string // bearer | env | sandbox-specific
	Issuer     string
	Audience   string
	JWKSPath   string
	Typ        string
	MaxTTL     time.Duration
	ReplayMode string // allow_reuse | single_use
	AgentClaim string
}

// Policy holds POLICY §7.3 settings.
type Policy struct {
	Path          string
	PubkeyPath    string
	PollInterval  time.Duration
	AllowUnsigned bool
}

// Audit holds AUDIT D10 settings.
type Audit struct {
	Path                string
	KeyPath             string
	PubkeyPath          string
	CheckpointDir       string
	CheckpointRecords   int
	CheckpointInterval  time.Duration
	FlushRecords        int
	FlushWait           time.Duration
	RotateBytes         int64
	AnchorDir           string
	WitnessSock         string
	Format              string // native | sandbox
	IncludeRedactedArgs bool
}

// Detect holds DETECT §10 settings.
type Detect struct {
	Detectors        []string // "all" or a list of families
	ModelsDir        string
	ORTLibDir        string // directory containing libonnxruntime.so
	ArtefactsDir     string
	DecideTablesPath string
}

// Config is the whole broker configuration.
type Config struct {
	Proxy    Proxy
	Identity Identity
	Policy   Policy
	Audit    Audit
	Detect   Detect
}

// Lookup reads one variable; os.LookupEnv in production, a map in tests.
type Lookup func(key string) (string, bool)

// FromEnv loads the configuration from the process environment.
func FromEnv() (*Config, error) { return Load(os.LookupEnv) }

// Load builds and validates the configuration. Every missing required variable is named in one error.
func Load(get Lookup) (*Config, error) {
	r := reader{get: get}
	c := &Config{}
	p := &c.Proxy
	p.Downstream = r.oneOf("ZT_DOWNSTREAM", "http", "http", "stdio")
	p.ListenAddr = r.str("ZT_LISTEN_ADDR", "0.0.0.0:8080")
	p.AllowedOrigins = r.list("ZT_ALLOWED_ORIGINS")
	p.AllowedHosts = r.list("ZT_ALLOWED_HOSTS")
	p.UpstreamURL = r.str("ZT_UPSTREAM_URL", "")
	p.UpstreamCmd = r.argv("ZT_UPSTREAM_CMD")
	p.UpstreamEnvPass = r.list("ZT_UPSTREAM_ENV_PASSTHROUGH")
	p.UpstreamTokenPath = r.str("ZT_UPSTREAM_TOKEN_PATH", "")
	p.CallTimeout = r.dur("ZT_CALL_TIMEOUT", 28*time.Second)
	p.QuarantineDir = r.str("ZT_QUARANTINE_DIR", "/var/lib/zt/quarantine")
	p.QuarantineMaxBytes = r.int64("ZT_QUARANTINE_MAX_BYTES", 256<<20)
	p.ShutdownGrace = r.dur("ZT_SHUTDOWN_GRACE", 10*time.Second)
	p.AdminAddr = r.str("ZT_ADMIN_ADDR", "127.0.0.1:9090")
	p.LogLevel = r.oneOf("ZT_LOG_LEVEL", "info", "debug", "info", "warn", "error")
	p.BrokerID = r.str("ZT_BROKER_ID", "")
	p.ApproverURL = r.str("ZT_APPROVER_URL", "")
	defApprover := "deny"
	if p.ApproverURL != "" {
		defApprover = "sandbox"
	}
	p.Approver = r.oneOf("ZT_APPROVER", defApprover, "sandbox", "deny")
	p.AgentTokenFromEnv = r.str("ZT_AGENT_TOKEN", "")

	id := &c.Identity
	id.Source = r.str("ZT_TOKEN_SOURCE", "bearer")
	id.Issuer = r.required("ZT_TOKEN_ISSUER")
	id.Audience = r.required("ZT_TOKEN_AUDIENCE")
	id.JWKSPath = r.required("ZT_JWKS_PATH")
	id.Typ = r.str("ZT_TOKEN_TYP", "at+jwt")
	id.MaxTTL = r.dur("ZT_TOKEN_MAX_TTL", time.Hour)
	id.ReplayMode = r.oneOf("ZT_TOKEN_REPLAY_MODE", "allow_reuse", "allow_reuse", "single_use")
	id.AgentClaim = r.str("ZT_TOKEN_AGENT_CLAIM", "sub")

	pol := &c.Policy
	pol.Path = r.required("ZT_POLICY_PATH")
	pol.PubkeyPath = r.str("ZT_POLICY_PUBKEY_PATH", "")
	pol.PollInterval = r.dur("ZT_POLICY_POLL_INTERVAL", time.Second)
	pol.AllowUnsigned = r.boolean("ZT_POLICY_ALLOW_UNSIGNED", false)

	a := &c.Audit
	a.Path = r.required("ZT_AUDIT_PATH")
	a.KeyPath = r.required("ZT_AUDIT_KEY_PATH")
	a.PubkeyPath = r.str("ZT_AUDIT_PUBKEY_PATH", a.KeyPath+".pub")
	a.CheckpointDir = r.str("ZT_AUDIT_CHECKPOINT_DIR", dirOf(a.Path)+"/checkpoints")
	a.CheckpointRecords = int(r.int64("ZT_AUDIT_CHECKPOINT_RECORDS", 100))
	a.CheckpointInterval = r.dur("ZT_AUDIT_CHECKPOINT_INTERVAL", 5*time.Second)
	a.FlushRecords = int(r.int64("ZT_AUDIT_FLUSH_RECORDS", 32))
	a.FlushWait = time.Duration(r.int64("ZT_AUDIT_FLUSH_MS", 5)) * time.Millisecond
	a.RotateBytes = r.int64("ZT_AUDIT_ROTATE_BYTES", 64<<20)
	a.AnchorDir = r.str("ZT_AUDIT_ANCHOR_DIR", "")
	a.WitnessSock = r.str("ZT_AUDIT_WITNESS_SOCK", "")
	a.Format = r.oneOf("ZT_AUDIT_FORMAT", "native", "native", "sandbox")
	a.IncludeRedactedArgs = r.boolean("ZT_AUDIT_INCLUDE_REDACTED_ARGS", false)

	d := &c.Detect
	d.Detectors = r.list("ZT_DETECTORS")
	if len(d.Detectors) == 0 {
		d.Detectors = []string{"all"}
	}
	d.ModelsDir = r.str("ZT_MODELS_DIR", "/opt/zt/models")
	d.ORTLibDir = r.str("ZT_ORT_LIB_DIR", "/usr/lib")
	d.ArtefactsDir = r.str("ZT_DETECT_ARTEFACTS_DIR", "/opt/zt/artefacts/detect")
	d.DecideTablesPath = r.str("ZT_DECIDE_TABLES_PATH", "/opt/zt/artefacts/decide/tables.json")

	r.check(c)
	if len(r.errs) > 0 {
		return nil, errors.Join(r.errs...)
	}
	return c, nil
}

type reader struct {
	get  Lookup
	errs []error
}

func (r *reader) raw(key string) (string, bool) {
	v, ok := r.get(key)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (r *reader) str(key, def string) string {
	if v, ok := r.raw(key); ok {
		return v
	}
	return def
}

func (r *reader) required(key string) string {
	v, ok := r.raw(key)
	if !ok {
		r.errs = append(r.errs, fmt.Errorf("%s is required", key))
	}
	return v
}

func (r *reader) oneOf(key, def string, allowed ...string) string {
	v := r.str(key, def)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	r.errs = append(r.errs, fmt.Errorf("%s must be one of %s, got %q", key, strings.Join(allowed, ", "), v))
	return def
}

func (r *reader) list(key string) []string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *reader) argv(key string) []string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil || len(out) == 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-empty JSON array of strings (argv, no shell)", key))
		return nil
	}
	return out
}

func (r *reader) dur(key string, def time.Duration) time.Duration {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-negative duration such as 28s, got %q", key, v))
		return def
	}
	return d
}

func (r *reader) int64(key string, def int64) int64 {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-negative integer, got %q", key, v))
		return def
	}
	return n
}

func (r *reader) boolean(key string, def bool) bool {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("%s must be true or false, got %q", key, v))
		return def
	}
	return b
}

// check validates relationships between settings.
func (r *reader) check(c *Config) {
	p := c.Proxy
	switch {
	case p.UpstreamURL == "" && len(p.UpstreamCmd) == 0:
		r.errs = append(r.errs, errors.New("exactly one of ZT_UPSTREAM_URL or ZT_UPSTREAM_CMD is required"))
	case p.UpstreamURL != "" && len(p.UpstreamCmd) > 0:
		r.errs = append(r.errs, errors.New("set only one of ZT_UPSTREAM_URL and ZT_UPSTREAM_CMD"))
	}
	for key, u := range map[string]string{"ZT_UPSTREAM_URL": p.UpstreamURL, "ZT_APPROVER_URL": p.ApproverURL} {
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			r.errs = append(r.errs, fmt.Errorf("%s must be an http or https URL", key))
		}
	}
	if p.Approver == "sandbox" && p.ApproverURL == "" {
		r.errs = append(r.errs, errors.New("ZT_APPROVER=sandbox needs ZT_APPROVER_URL"))
	}
	if !c.Policy.AllowUnsigned && c.Policy.PubkeyPath == "" {
		r.errs = append(r.errs, errors.New("ZT_POLICY_PUBKEY_PATH is required unless ZT_POLICY_ALLOW_UNSIGNED=true (tests only)"))
	}
	if p.Downstream == "stdio" && p.AgentTokenFromEnv == "" && c.Identity.Source == "bearer" {
		r.errs = append(r.errs, errors.New("stdio downstream needs ZT_AGENT_TOKEN (or a ZT_TOKEN_SOURCE that provides one)"))
	}
	if p.CallTimeout <= 0 || p.CallTimeout > 29*time.Second {
		r.errs = append(r.errs, errors.New("ZT_CALL_TIMEOUT must be between 1ns and 29s (the sandbox allows 30s per call)"))
	}
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i > 0 {
		return path[:i]
	}
	return "."
}
