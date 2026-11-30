package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/pin"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// definitionJSON is the local definition the CLI tests approve.
const definitionJSON = `{"name":"ledger_query","title":"Ledger","description":"Query the ledger for a period.",` +
	`"inputSchema":{"type":"object","properties":{"query":{"type":"string","description":"Account or period filter."}},` +
	`"required":["query"]}}`

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPinPrintsTheCanonicalHash: `zt-policy pin` prints exactly the hash the broker pins, and never the text.
func TestPinPrintsTheCanonicalHash(t *testing.T) {
	dir := t.TempDir()
	defPath := filepath.Join(dir, "tool.json")
	writeFile(t, defPath, definitionJSON)

	var out, errBuf bytes.Buffer
	if code := run([]string{"pin", "--definition", defPath}, &out, &errBuf); code != 0 {
		t.Fatalf("pin failed (%d): %s", code, errBuf.String())
	}
	want, err := pin.Hash([]byte(definitionJSON))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), want) {
		t.Fatalf("pin output %q does not carry the canonical hash %s", out.String(), want)
	}
	if !strings.Contains(out.String(), "ledger_query") || !strings.Contains(out.String(), "props=1") {
		t.Fatalf("pin output %q does not describe the definition", out.String())
	}
	// A definition text is attacker-controlled: the command never echoes it.
	if strings.Contains(out.String(), "Query the ledger") || strings.Contains(errBuf.String(), "Query the ledger") {
		t.Fatal("pin echoed the definition text")
	}

	// --yaml prints a ready-to-paste pins entry with the operator's server label.
	out.Reset()
	if code := run([]string{"pin", "--definition", defPath, "--yaml", "--server", "acme"}, &out, &errBuf); code != 0 {
		t.Fatalf("pin --yaml failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), `server: "acme"`) || !strings.Contains(out.String(), `sha256: "`+want+`"`) {
		t.Fatalf("pin --yaml output %q", out.String())
	}

	// --tool that is not present is an error, not an empty success.
	out.Reset()
	if code := run([]string{"pin", "--definition", defPath, "--tool", "other_tool"}, &out, &errBuf); code == 0 {
		t.Fatal("pin of a missing tool reported success")
	}
}

// TestPinRejectsABadIcon: an icon src that is not https or a base64 non-SVG data image is reported, so an operator
// does not approve a definition that will stay blocked (PROXY D10).
func TestPinRejectsABadIcon(t *testing.T) {
	dir := t.TempDir()
	defPath := filepath.Join(dir, "tool.json")
	writeFile(t, defPath, `{"name":"t","description":"d","inputSchema":{"type":"object"},`+
		`"icons":[{"src":"data:image/svg+xml;base64,PHN2Zz4="}]}`)
	var out, errBuf bytes.Buffer
	if code := run([]string{"pin", "--definition", defPath}, &out, &errBuf); code != 0 {
		t.Fatalf("pin failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "icons=INVALID") {
		t.Fatalf("pin output %q does not report the invalid icon", out.String())
	}
	if strings.Contains(errBuf.String(), "PHN2Zz") {
		t.Fatal("pin echoed the icon src")
	}
}

// TestApproveWritesThePinsAndRaisesTheVersion: the operator approves a definition, the policy gains a pins entry and a
// higher bundle_version, and the result still lints (THREAT_MODEL TM-25).
func TestApproveWritesThePinsAndRaisesTheVersion(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, polPath, string(raw))
	defPath := filepath.Join(dir, "tool.json")
	writeFile(t, defPath, definitionJSON)
	outPath := filepath.Join(dir, "pinned.yaml")

	var out, errBuf bytes.Buffer
	code := run([]string{"approve", "--policy", polPath, "--definition", defPath, "--server", "acme",
		"--out", outPath, "--require-signed-pins"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("approve failed (%d): %s%s", code, errBuf.String(), out.String())
	}
	edited, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.DecodeYAML(edited)
	if err != nil {
		t.Fatalf("the edited policy does not decode: %v", err)
	}
	if b.BundleVersion != 2 {
		t.Fatalf("bundle_version %d, want 2", b.BundleVersion)
	}
	if !b.Global.RequireSignedPins {
		t.Fatal("--require-signed-pins did not set global.require_signed_pins")
	}
	if len(b.Pins.Tools) != 1 {
		t.Fatalf("pins tools %+v", b.Pins.Tools)
	}
	want, _ := pin.Hash([]byte(definitionJSON))
	if b.Pins.Tools[0].SHA256 != want || b.Pins.Tools[0].Server != "acme" || b.Pins.Tools[0].Tool != "ledger_query" {
		t.Fatalf("pin entry %+v, want ledger_query/acme/%s", b.Pins.Tools[0], want)
	}
	if err := policy.Validate(b); err != nil {
		t.Fatalf("the edited policy does not lint: %v", err)
	}
	// The rest of the bundle is untouched.
	if _, ok := b.Tools["ledger_query"]; !ok || len(b.Agents) != 5 {
		t.Fatal("the edit dropped catalogue entries")
	}
}

// TestApproveSignsAndVerifies: with a key the result is a DSSE envelope that `zt-policy verify` accepts.
func TestApproveSignsAndVerifies(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, polPath, string(raw))
	defPath := filepath.Join(dir, "tool.json")
	writeFile(t, defPath, definitionJSON)
	privPath := filepath.Join(dir, "signing.key")
	keyringPath := filepath.Join(dir, "keyring.json")
	bundlePath := filepath.Join(dir, "policy.dsse.json")
	var out, errBuf bytes.Buffer

	if code := run([]string{"keygen", "--key-id", "op-k1", "--out-key", privPath, "--out-pub", keyringPath}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen: %s", errBuf.String())
	}
	if code := run([]string{"approve", "--policy", polPath, "--definition", defPath, "--server", "acme",
		"--out", bundlePath, "--key", privPath, "--key-id", "op-k1"}, &out, &errBuf); code != 0 {
		t.Fatalf("approve --key: %s", errBuf.String())
	}
	envelope, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(envelope) || !bytes.Contains(envelope, []byte(`"payloadType"`)) {
		t.Fatal("approve --key did not write a DSSE envelope")
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--keyring", keyringPath, "--in", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify of the approved bundle failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIFIED:") {
		t.Fatalf("verify output %q", out.String())
	}

	// Approving a second time from the signed envelope re-verifies the old signature and raises the version again.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"approve", "--policy", bundlePath, "--keyring", keyringPath, "--definition", defPath,
		"--server", "acme", "--out", bundlePath, "--key", privPath, "--key-id", "op-k1"}, &out, &errBuf); code != 0 {
		t.Fatalf("approve from a signed envelope: %s%s", errBuf.String(), out.String())
	}
	out.Reset()
	if code := run([]string{"verify", "--keyring", keyringPath, "--in", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify after re-approval: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "bundle_version=3") {
		t.Fatalf("re-approval did not raise the version: %q", out.String())
	}
}

// TestApproveRefusesATamperedEnvelope: an envelope whose payload was edited is never re-signed.
func TestApproveRefusesATamperedEnvelope(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "signing.key")
	keyringPath := filepath.Join(dir, "keyring.json")
	polPath := filepath.Join(dir, "policy.yaml")
	bundlePath := filepath.Join(dir, "policy.dsse.json")
	defPath := filepath.Join(dir, "tool.json")
	raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, polPath, string(raw))
	writeFile(t, defPath, definitionJSON)
	var out, errBuf bytes.Buffer
	if code := run([]string{"keygen", "--key-id", "op-k1", "--out-key", privPath, "--out-pub", keyringPath}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen: %s", errBuf.String())
	}
	if code := run([]string{"sign", "--key", privPath, "--key-id", "op-k1", "--in", polPath, "--out", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("sign: %s", errBuf.String())
	}
	// Edit the payload of the signed envelope (an insider trying to add a pin by hand).
	var env policy.Envelope
	rawEnv, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawEnv, &env); err != nil {
		t.Fatal(err)
	}
	env.Payload = "# tampered\n" + env.Payload
	tampered, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, bundlePath, string(tampered))

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"approve", "--policy", bundlePath, "--keyring", keyringPath, "--definition", defPath,
		"--out", filepath.Join(dir, "out.json")}, &out, &errBuf); code == 0 {
		t.Fatal("approve accepted a tampered envelope")
	}
	if !strings.Contains(errBuf.String(), "verify") {
		t.Fatalf("the refusal does not name verification: %s", errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "out.json")); err == nil {
		t.Fatal("approve wrote an output for a tampered bundle")
	}
}
