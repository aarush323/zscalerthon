package server

import (
	"fmt"
	"os"
	"sort"

	"gopkg.in/yaml.v3"
)

// Catalog is the tool section of policy/acme.yaml.
type Catalog struct {
	Tools map[string]CatalogTool `yaml:"tools"`
}

// CatalogTool holds the catalogue metadata AcmeSim needs to describe a tool.
type CatalogTool struct {
	Family                string `yaml:"family"`
	Effect                string `yaml:"effect"`
	SinkClass             string `yaml:"sink_class"`
	SourceType            string `yaml:"source_type"`
	TrustSource           string `yaml:"trust_source"`
	Classification        string `yaml:"classification"`
	MaxClassification     string `yaml:"max_classification"`
	Destructive           bool   `yaml:"destructive"`
	IrreversibleFinancial bool   `yaml:"irreversible_financial"`
}

// LoadCatalog reads and validates the tool catalogue from a YAML file.
func LoadCatalog(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("catalog: read %s: %w", path, err)
	}
	var c Catalog
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("catalog: parse %s: %w", path, err)
	}
	if len(c.Tools) == 0 {
		return nil, fmt.Errorf("catalog: %s has no tools", path)
	}
	for name, t := range c.Tools {
		if t.Family == "" || t.Effect == "" {
			return nil, fmt.Errorf("catalog: tool %q is missing family or effect", name)
		}
	}
	return &c, nil
}

// Names returns the tool names in stable (sorted) order.
func (c *Catalog) Names() []string {
	names := make([]string, 0, len(c.Tools))
	for name := range c.Tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ValidateCatalog enforces the catalogue-as-single-source-of-truth rule: each
// YAML tool needs an implementation and each implementation needs a YAML entry.
func ValidateCatalog(c *Catalog, impls map[string]toolImpl) error {
	if c == nil {
		return fmt.Errorf("catalog: nil catalogue")
	}
	var missing, extra []string
	for _, name := range c.Names() {
		if _, ok := impls[name]; !ok {
			missing = append(missing, name)
		}
	}
	for name := range impls {
		if _, ok := c.Tools[name]; !ok {
			extra = append(extra, name)
		}
	}
	if len(missing) == 0 && len(extra) == 0 {
		return nil
	}
	sort.Strings(extra)
	return fmt.Errorf("catalog mismatch: missing implementations %v; unlisted implementations %v", missing, extra)
}

// ImplementedToolNames returns the names registered by this simulator.
func ImplementedToolNames() []string {
	impls := Implementations()
	names := make([]string, 0, len(impls))
	for name := range impls {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
