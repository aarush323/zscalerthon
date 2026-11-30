package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aarush323/zscalerthon/internal/pin"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// approveResult is one `pins:` entry the approve command added or replaced.
type approveResult struct {
	tool, server, alias, hash string
	added                     bool
}

// cmdApprove re-approves upstream tool definitions in a policy bundle: it fetches the current definitions, writes
// (or replaces) the `pins:` entries, raises `bundle_version` and, with a key, signs the result. That is the operator
// half of the signed-pin re-approval flow of THREAT_MODEL TM-25: the broker reloads the signed bundle and a changed
// tool becomes callable again without a restart.
//
// The document is edited as a YAML node tree, so comments and the operator's style choices survive: only `pins:`,
// `bundle_version` and (with --require-signed-pins) one global flag change. The encoder re-indents the file, so review
// the diff once rather than after every approval.
func cmdApprove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "existing policy YAML or DSSE envelope JSON (required)")
	upstream := fs.String("upstream", "", "upstream MCP URL whose definitions are approved (required unless --definition)")
	definition := fs.String("definition", "", "approve the definition in this local JSON file instead of an upstream")
	server := fs.String("server", "upstream", "the upstream label the pins name (ZT_UPSTREAM_LABEL)")
	tool := fs.String("tool", "", "only this tool name (default: every tool the upstream lists)")
	keyring := fs.String("keyring", "", "trusted keyring JSON, required when --policy is a signed envelope")
	keyPath := fs.String("key", "", "private key to sign the result (with --key-id)")
	keyID := fs.String("key-id", "", "signing key identifier")
	outPath := fs.String("out", "", "write the new policy here (default: standard output)")
	require := fs.Bool("require-signed-pins", false, "also set global.require_signed_pins: true")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *policyPath == "" || (*upstream != "") == (*definition != "") {
		fmt.Fprintln(stderr, "usage: zt-policy approve --policy <yaml|envelope.json> (--upstream <url> | --definition <tool.json>) [--tool <name>] [--server <label>] [--out <path>] [--key <priv> --key-id <id>]")
		return 2
	}
	if (*keyPath == "") != (*keyID == "") {
		fmt.Fprintln(stderr, "approve: --key and --key-id go together")
		return 2
	}

	// Fetch (or read) the definitions to approve.
	var defs [][]byte
	if *definition != "" {
		raw, err := os.ReadFile(*definition) // #nosec G304 G703 -- the operator names the definition file
		if err != nil {
			fmt.Fprintf(stderr, "read definition: %v\n", err)
			return 1
		}
		defs = [][]byte{raw}
	} else {
		var errs []error
		defs, errs = listUpstream(*upstream, 20*time.Second, stderr)
		if len(defs) == 0 {
			fmt.Fprintf(stderr, "approve: no definition arrived from %s (%d error(s))\n", *upstream, len(errs))
			return 1
		}
	}

	entries, err := approveEntries(defs, *tool, *server)
	if err != nil {
		fmt.Fprintf(stderr, "approve: %v\n", err)
		return 1
	}
	if len(entries) == 0 {
		fmt.Fprintf(stderr, "approve: tool %q is not in the upstream tool list\n", *tool)
		return 1
	}

	doc, bundle, err := loadPolicyDocument(*policyPath, *keyring, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "approve: %v\n", err)
		return 1
	}
	results, err := applyApprovals(doc, bundle, entries, *require)
	if err != nil {
		fmt.Fprintf(stderr, "approve: %v\n", err)
		return 1
	}
	for _, r := range results {
		verb := "kept"
		if r.added {
			verb = "approved"
		}
		fmt.Fprintf(stdout, "%s %s (server %q) %s\n", verb, r.tool, r.server, r.hash)
	}
	fmt.Fprintf(stdout, "bundle_version %d -> %d (the broker needs a strictly higher version than it is running)\n", bundle.BundleVersion, bundle.BundleVersion+1)

	// Encode the edited document, then validate what will be published. A signed bundle that does not lint is never
	// written, so the broker can only ever load a bundle this command has already proven.
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		fmt.Fprintf(stderr, "encode policy: %v\n", err)
		return 1
	}
	if err := enc.Close(); err != nil {
		fmt.Fprintf(stderr, "encode policy: %v\n", err)
		return 1
	}
	edited := buf.Bytes()
	if err := validateEdited(edited); err != nil {
		fmt.Fprintf(stderr, "the edited policy does not validate, nothing written: %v\n", err)
		return 1
	}

	out, err := emitApproved(edited, *keyPath, *keyID)
	if err != nil {
		fmt.Fprintf(stderr, "approve: %v\n", err)
		return 1
	}
	if *outPath == "" {
		_, _ = stdout.Write(out)
		return 0
	}
	if err := os.WriteFile(*outPath, out, 0o644); err != nil { // #nosec G306 G703 -- operator-named output, read by the broker under another uid
		fmt.Fprintf(stderr, "write %s: %v\n", *outPath, err)
		return 1
	}
	sum := sha256.Sum256(edited)
	signed := "unsigned (the broker refuses it unless ZT_POLICY_ALLOW_UNSIGNED=true)"
	if *keyPath != "" {
		signed = "signed with key " + *keyID
	}
	fmt.Fprintf(stderr, "wrote %s (%s, policy sha256=%s); the broker reloads it on its next poll\n", *outPath, signed, hex.EncodeToString(sum[:]))
	return 0
}

// approveEntries hashes each definition into a pins entry, keeping the operator's tool filter.
func approveEntries(defs [][]byte, only, server string) ([]policy.PinYAML, error) {
	var out []policy.PinYAML
	seen := map[string]bool{}
	for _, def := range defs {
		var meta struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(def, &meta) != nil || meta.Name == "" {
			return nil, errors.New("a definition has no name or does not parse")
		}
		if only != "" && meta.Name != only {
			continue
		}
		if seen[meta.Name] {
			continue
		}
		seen[meta.Name] = true
		h, err := pin.Hash(def)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", meta.Name, err)
		}
		out = append(out, policy.PinYAML{Tool: meta.Name, Server: server, Alias: meta.Name, SHA256: h})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tool < out[j].Tool })
	return out, nil
}

// loadPolicyDocument reads a policy YAML file or a signed envelope and returns its YAML node tree and decoded bundle.
func loadPolicyDocument(path, keyringPath string, stderr io.Writer) (*yaml.Node, *policy.Bundle, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the policy file
	if err != nil {
		return nil, nil, err
	}
	yamlBytes := raw
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '{' {
		// A signed DSSE envelope: verify it before its payload is edited, so a tampered bundle is never re-signed.
		if keyringPath == "" {
			return nil, nil, errors.New("--keyring is required when --policy is a signed envelope")
		}
		kraw, err := os.ReadFile(keyringPath) // #nosec G304 G703 -- the operator names the keyring
		if err != nil {
			return nil, nil, fmt.Errorf("read keyring: %w", err)
		}
		keyring, err := policy.ParseKeyring(kraw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse keyring: %w", err)
		}
		var env policy.Envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, nil, fmt.Errorf("decode envelope: %w", err)
		}
		payload, keyID, err := policy.Verify(env, keyring)
		if err != nil {
			return nil, nil, fmt.Errorf("verify current envelope (key %s): %w", keyID, err)
		}
		yamlBytes = payload
		fmt.Fprintf(stderr, "verified the current bundle with key %s\n", keyID)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(yamlBytes, &doc); err != nil {
		return nil, nil, fmt.Errorf("decode policy YAML: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("policy YAML root is not a mapping")
	}
	bundle, err := policy.DecodeYAML(yamlBytes)
	if err != nil {
		return nil, nil, err
	}
	return &doc, bundle, nil
}

// applyApprovals merges the new entries into the document's `pins:` block, raises `bundle_version` and optionally sets
// `global.require_signed_pins: true`.
func applyApprovals(doc *yaml.Node, bundle *policy.Bundle, entries []policy.PinYAML, require bool) ([]approveResult, error) {
	merged := map[string]policy.PinYAML{}
	for _, e := range bundle.Pins.Tools {
		merged[e.Tool+"\x00"+e.Server] = e
	}
	var results []approveResult
	for _, e := range entries {
		k := e.Tool + "\x00" + e.Server
		old, existed := merged[k]
		merged[k] = e
		results = append(results, approveResult{tool: e.Tool, server: e.Server, alias: e.Alias, hash: e.SHA256, added: !existed || old.SHA256 != e.SHA256})
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pins := bundle.Pins
	pins.Tools = pins.Tools[:0]
	for _, k := range keys {
		pins.Tools = append(pins.Tools, merged[k])
	}

	pinsNode, err := nodeOf(pins)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if err := setMappingValue(root, "pins", pinsNode); err != nil {
		return nil, err
	}
	if err := bumpVersion(root); err != nil {
		return nil, err
	}
	if require {
		global := mappingValue(root, "global")
		if global == nil || global.Kind != yaml.MappingNode {
			return nil, errors.New("policy has no global: mapping to set require_signed_pins in")
		}
		if err := setMappingValue(global, "require_signed_pins", booleanNode(true)); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// emitApproved returns the edited YAML, or a signed DSSE envelope when a key was given.
func emitApproved(edited []byte, keyPath, keyID string) ([]byte, error) {
	if keyPath == "" {
		return edited, nil
	}
	rawKey, err := os.ReadFile(keyPath) // #nosec G304 G703 -- the operator names the private key
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	priv, err := policy.ParsePrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	env, err := policy.Sign(edited, keyID, priv)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// validateEdited proves the edited bundle decodes, lints and compiles before it is published.
func validateEdited(edited []byte) error {
	b, err := policy.DecodeYAML(edited)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(edited)
	_, err = policy.Compile(b, hex.EncodeToString(sum[:]), "", time.Time{})
	return err
}

// nodeOf encodes a pins block into a YAML mapping node, so the document keeps its own comments and formatting.
func nodeOf(pins policy.PinsYAML) (*yaml.Node, error) {
	raw, err := yaml.Marshal(pins)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("empty pins document")
	}
	return doc.Content[0], nil
}

// mappingValue returns the value node of key in a mapping node, or nil.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setMappingValue replaces key's value under a mapping node, or appends key with a head comment when it is new.
func setMappingValue(m *yaml.Node, key string, val *yaml.Node) error {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			val.HeadComment = m.Content[i+1].HeadComment
			m.Content[i+1] = val
			return nil
		}
	}
	k := scalar(key)
	k.HeadComment = "# Signed tool-definition pins (PROXY D10, THREAT_MODEL TM-09, TM-25); written by zt-policy approve."
	m.Content = append(m.Content, k, val)
	return nil
}

// bumpVersion raises the top-level bundle_version by one.
func bumpVersion(root *yaml.Node) error {
	v := mappingValue(root, "bundle_version")
	if v == nil {
		return errors.New("policy has no bundle_version")
	}
	var n int64
	if _, err := fmt.Sscanf(strings.TrimSpace(v.Value), "%d", &n); err != nil {
		return fmt.Errorf("bundle_version %q is not an integer", v.Value)
	}
	v.Value = fmt.Sprintf("%d", n+1)
	v.Tag = "!!int"
	return nil
}

// scalar builds a YAML string scalar node.
func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

// booleanNode builds a YAML bool scalar node, so the strict decoder can read a flag this command wrote.
func booleanNode(v bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: fmt.Sprintf("%t", v)}
}
