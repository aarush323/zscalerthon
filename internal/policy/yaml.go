package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"

	"gopkg.in/yaml.v3"
)

// DecodeYAML strictly decodes a policy YAML document into a Bundle.
// It rejects empty files, trailing documents, duplicate mapping keys, unknown
// schema_version values, and unknown struct fields (KnownFields(true)).
func DecodeYAML(raw []byte) (*Bundle, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, invalidf("policy YAML is empty")
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, invalidf("decode policy YAML: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, invalidf("policy YAML is empty")
	}

	// Reject trailing YAML documents.
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, invalidf("policy YAML must contain a single document")
		}
		return nil, invalidf("trailing content in policy YAML: %w", err)
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, invalidf("policy YAML root must be a mapping")
	}

	// Check for duplicate keys anywhere in the YAML tree before decoding.
	if err := checkDuplicateKeys(root, "$"); err != nil {
		return nil, invalidf("%w", err)
	}

	version, err := schemaVersionOf(root)
	if err != nil {
		return nil, invalidf("%w", err)
	}
	var b *Bundle
	switch version {
	case CurrentSchemaVersion:
		// Current schema version; decode original bytes strictly without re-marshaling.
		b, err = decodeStrictBytes(raw)
	default:
		return nil, invalidf("schema_version %d is not supported (expected %d)", version, CurrentSchemaVersion)
	}
	if err != nil {
		return nil, invalidf("strict decode policy YAML: %w", err)
	}
	return b, nil
}

func invalidf(format string, args ...any) error {
	return errors.Join(ErrInvalidPolicy, fmt.Errorf(format, args...))
}

// decodeStrictBytes decodes raw YAML bytes with KnownFields(true).
func decodeStrictBytes(raw []byte) (*Bundle, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

func schemaVersionOf(root *yaml.Node) (int, error) {
	v := yamlValueOf(root, "schema_version")
	if v == nil {
		return 0, fmt.Errorf("schema_version is required (current version is %d)", CurrentSchemaVersion)
	}
	if v.Kind != yaml.ScalarNode {
		return 0, fmt.Errorf("schema_version must be an integer")
	}
	n, err := strconv.Atoi(v.Value)
	if err != nil {
		return 0, fmt.Errorf("schema_version must be an integer, got %q", v.Value)
	}
	return n, nil
}

func yamlValueOf(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func checkDuplicateKeys(n *yaml.Node, path string) error {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := checkDuplicateKeys(c, path); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		seen := make(map[string]int, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			if k.Kind == yaml.ScalarNode {
				if firstLine, dup := seen[k.Value]; dup {
					return fmt.Errorf("duplicate YAML key %q at %s (line %d, first seen at line %d)", k.Value, path, k.Line, firstLine)
				}
				seen[k.Value] = k.Line
			}
			childPath := path + "." + k.Value
			if err := checkDuplicateKeys(v, childPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := checkDuplicateKeys(c, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case yaml.AliasNode:
		if n.Alias != nil {
			return checkDuplicateKeys(n.Alias, path)
		}
	}
	return nil
}
