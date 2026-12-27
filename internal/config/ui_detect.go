package config

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

var candidateTokenPaths = []string{
	"design-tokens.json",
	"design-system.md",
	"src/app.css",
	"frontend/src/app.css",
	"src/index.css",
	"src/styles/globals.css",
	"app/globals.css",
}

var candidatePrimitiveDirs = []string{
	"src/components/ui",
	"frontend/src/lib/components",
	"src/lib/components",
	"components/ui",
	"frontend/src/components/ui",
}

// DetectUIGovernance probes common design-token and shared-primitive locations in serviceDir.
// Returns Found=true only when at least one token file or primitive directory exists.
func DetectUIGovernance(serviceDir string) (UIConfig, bool) {
	var ui UIConfig
	for _, rel := range candidateTokenPaths {
		if info, err := os.Stat(filepath.Join(serviceDir, filepath.FromSlash(rel))); err == nil && !info.IsDir() {
			ui.DesignTokens = rel
			break
		}
	}
	for _, rel := range candidatePrimitiveDirs {
		if info, err := os.Stat(filepath.Join(serviceDir, filepath.FromSlash(rel))); err == nil && info.IsDir() {
			ui.PrimitivesDir = rel
			break
		}
	}
	if ui.DesignTokens == "" && ui.PrimitivesDir == "" {
		return UIConfig{}, false
	}
	ui.EnforceConsistency = true
	ui.Viewports = []string{"375x812", "768x1024", "1440x900"}
	return ui, true
}

// MergeUIGovernanceNode additively fills missing ui.* keys without modifying existing values or other sections.
func MergeUIGovernanceNode(root *yaml.Node, detected UIConfig) bool {
	if detected.DesignTokens == "" && detected.PrimitivesDir == "" {
		return false
	}
	uiNode := findOrCreateMappingChild(root, "ui")
	changed := false
	if detected.DesignTokens != "" && findMappingValue(uiNode, "design_tokens") == nil {
		changed = setScalarMappingValue(uiNode, "design_tokens", detected.DesignTokens) || changed
	}
	if detected.PrimitivesDir != "" && findMappingValue(uiNode, "primitives_dir") == nil {
		changed = setScalarMappingValue(uiNode, "primitives_dir", detected.PrimitivesDir) || changed
	}
	if findMappingValue(uiNode, "enforce_consistency") == nil {
		uiNode.Content = append(uiNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enforce_consistency"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"},
		)
		changed = true
	}
	if len(detected.Viewports) > 0 && findMappingValue(uiNode, "viewports") == nil {
		changed = setSequenceMappingValue(uiNode, "viewports", detected.Viewports) || changed
	}
	return changed
}

// MergeUIGovernanceYAML parses raw YAML, additively merges detected ui.* governance fields,
// and validates the result without touching any existing sections.
func MergeUIGovernanceYAML(raw []byte, detected UIConfig) ([]byte, bool, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return raw, false, nil
	}
	if !MergeUIGovernanceNode(doc.Content[0], detected) {
		return raw, false, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, false, err
	}
	if _, err := ParseAndValidate(out); err != nil {
		return nil, false, err
	}
	return out, true, nil
}
