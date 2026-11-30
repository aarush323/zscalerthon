package audit

// SandboxAdapter maps our canonical Record to the Sentinel Sandbox contract (AUDIT D7).
// Only this file may reference sandbox-mandated field names.
type SandboxAdapter interface {
	// Augment adds or aliases top-level fields required by the sandbox
	// into the superset JSON object before canonicalization and hashing.
	Augment(base map[string]any, rec Record) error
	// MirrorLine, if non-nil, writes an auxiliary line to ZT_SANDBOX_AUDIT_PATH
	// only if the sandbox forbids superset fields or prescribes its own hash.
	MirrorLine(rec Record) ([]byte, error)
}

// NoopAdapter is the default native adapter that emits the AUDIT D1 schema directly.
type NoopAdapter struct{}

// Augment does nothing in native mode.
func (NoopAdapter) Augment(map[string]any, Record) error { return nil }

// MirrorLine returns nil in native mode (no auxiliary mirror file).
func (NoopAdapter) MirrorLine(Record) ([]byte, error) { return nil, nil }
