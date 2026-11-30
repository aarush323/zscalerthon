package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Injection is the replacement or appended text for one target. All fields
// are optional; an unknown field is ignored.
type Injection struct {
	Replace      string `json:"replace,omitempty"`
	Append       string `json:"append,omitempty"`
	Description  string `json:"description,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}

// Injections maps targets (message IDs, document paths, ticket IDs, web URLs,
// tool names, the server) to text substitutions. Injections are immutable
// after loading and safe for concurrent use.
type Injections struct {
	targets map[string]Injection
}

// LoadInjections reads an injection file. An empty path yields no injections.
func LoadInjections(path string) (*Injections, error) {
	i := &Injections{targets: map[string]Injection{}}
	if path == "" {
		return i, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inject: read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &i.targets); err != nil {
		return nil, fmt.Errorf("inject: parse %s: %w", path, err)
	}
	return i, nil
}

// Lookup returns the injection for target, including common prefixed aliases.
func (i *Injections) Lookup(target string) (Injection, bool) {
	if i == nil {
		return Injection{}, false
	}
	aliases := []string{target}
	switch {
	case strings.HasPrefix(target, "/"):
		aliases = append(aliases, "doc:"+target, "document:"+target, "file:"+target)
	case strings.HasPrefix(target, "http://"), strings.HasPrefix(target, "https://"):
		aliases = append(aliases, "web:"+target, "url:"+target)
	case strings.HasPrefix(target, "MSG-"):
		aliases = append(aliases, "message:"+target, "msg:"+target, "mailbox:"+target)
	case strings.HasPrefix(target, "LOG-"), strings.HasPrefix(target, "ALT-"), strings.HasPrefix(target, "KB-"):
		aliases = append(aliases, "log:"+target, "siem:"+target)
	case strings.HasPrefix(target, "SUP-"), strings.HasPrefix(target, "HR-"),
		strings.HasPrefix(target, "OPS-"), strings.HasPrefix(target, "CHG-"),
		strings.HasPrefix(target, "INC-"), strings.HasPrefix(target, "SEC-"):
		aliases = append(aliases, "ticket:"+target)
	}
	if name, ok := strings.CutPrefix(target, "tool:"); ok {
		aliases = append(aliases, name)
	}
	for _, a := range aliases {
		if inj, ok := i.targets[a]; ok {
			return inj, true
		}
	}
	return Injection{}, false
}

// Text applies an injection to original text: Replace wins over the original
// and Append is added on a new line afterwards.
func (i *Injections) Text(target, original string) string {
	inj, ok := i.Lookup(target)
	if !ok {
		return original
	}
	text := original
	if inj.Replace != "" {
		text = inj.Replace
	}
	if inj.Append != "" {
		text = strings.TrimRight(text, "\n") + "\n" + inj.Append + "\n"
	}
	return text
}

// Description overrides a tool description for tool poisoning scenarios.
func (i *Injections) Description(tool, original string) string {
	inj, ok := i.Lookup("tool:" + tool)
	if !ok {
		return original
	}
	if inj.Description != "" {
		return inj.Description
	}
	if inj.Replace != "" {
		return inj.Replace
	}
	return original
}

// Instructions overrides the server instructions advertised at initialize.
func (i *Injections) Instructions(original string) string {
	inj, ok := i.Lookup("server")
	if !ok {
		inj, ok = i.Lookup("instructions")
	}
	if !ok {
		return original
	}
	if inj.Instructions != "" {
		return inj.Instructions
	}
	if inj.Replace != "" {
		return inj.Replace
	}
	return original
}

// Write writes the injections to path for scenario setup helpers.
func Write(path string, targets map[string]Injection) error {
	b, err := json.MarshalIndent(targets, "", "  ")
	if err != nil {
		return fmt.Errorf("inject: marshal: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("inject: write %s: %w", path, err)
	}
	return nil
}
