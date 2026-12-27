package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var alwaysExcludedDirNames = map[string]bool{
	"node_modules":  true,
	".svelte-kit":   true,
	".next":         true,
	".nuxt":         true,
	".astro":        true,
	".vite":         true,
	".turbo":        true,
	".parcel-cache": true,
	".pnpm-store":   true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	".gocache":      true,
	".gradle":       true,
	"TestResults":   true,
	"obj":           true,
	"target":        true,
}

var skipWalkDirs = map[string]bool{
	".git":     true,
	"testdata": true,
	"evals":    true,
	"vendor":   true,
}

// DetectExcludedBuildDirs returns sorted default + discovered build/cache/frontend dependency
// directories relative to serviceDir (e.g. "frontend/node_modules", "frontend/.svelte-kit").
func DetectExcludedBuildDirs(serviceDir, stack string) []string {
	seen := map[string]bool{}
	add := func(rel string) {
		clean := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(rel), "./"), "/")
		if clean == "" || clean == "." {
			return
		}
		seen[clean] = true
	}
	for _, d := range DefaultExcludedBuildDirs[stack] {
		add(d)
	}
	_ = filepath.WalkDir(serviceDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if path == serviceDir {
			addSiblingProjectDirs(serviceDir, "", add)
			return nil
		}
		name := d.Name()
		if skipWalkDirs[name] {
			return filepath.SkipDir
		}
		rel, rerr := filepath.Rel(serviceDir, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if alwaysExcludedDirNames[name] {
			add(relSlash)
			return filepath.SkipDir
		}
		if isBuildOutputDirWithProjectMarker(path, name) {
			add(relSlash)
			return filepath.SkipDir
		}
		addSiblingProjectDirs(path, relSlash, add)
		return nil
	})
	return sortedKeys(seen)
}

func addSiblingProjectDirs(dir, relPrefix string, add func(string)) {
	join := func(name string) string {
		if relPrefix == "" {
			return name
		}
		return relPrefix + "/" + name
	}
	if hasPackageJSON(dir) {
		add(join("node_modules"))
	}
	if hasGlobInDir(dir, "svelte.config.*") {
		add(join(".svelte-kit"))
		add(join("build"))
	}
	if hasGlobInDir(dir, "vite.config.*") || hasGlobInDir(dir, "astro.config.*") {
		add(join("dist"))
	}
	if hasGlobInDir(dir, "next.config.*") {
		add(join(".next"))
	}
	if hasGlobInDir(dir, "nuxt.config.*") {
		add(join(".nuxt"))
	}
}

func isBuildOutputDirWithProjectMarker(dir, name string) bool {
	parent := filepath.Dir(dir)
	switch name {
	case "dist", "build":
		return hasPackageJSON(parent) || hasGlobInDir(parent, "build.gradle*")
	case "bin":
		return hasGlobInDir(parent, "*.csproj")
	default:
		return false
	}
}

func hasPackageJSON(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "package.json"))
	return err == nil
}

func hasGlobInDir(dir, pattern string) bool {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	return err == nil && len(matches) > 0
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MergeExistingConfigYAML performs an additive, non-destructive update of an existing rtam.yaml.
// It preserves user comments and custom settings, only appending missing manifest.excluded_build_dirs
// entries and cleaning up legacy REPLACE_WITH_PINNED_DIGEST placeholders.
func MergeExistingConfigYAML(existingRaw []byte, detectedExcluded []string) ([]byte, []string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(existingRaw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse existing config: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("existing config must be a YAML mapping")
	}
	root := doc.Content[0]
	var changes []string

	if added := mergeExcludedBuildDirsNode(root, detectedExcluded); len(added) > 0 {
		changes = append(changes, "added manifest.excluded_build_dirs: "+strings.Join(added, ", "))
	}
	if cleaned := cleanLegacyPlaceholderGateImage(root); cleaned {
		changes = append(changes, "removed deprecated single gate_image key (use gate_images.{core,dast,ui})")
	}
	if len(changes) == 0 {
		return existingRaw, nil, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal updated config: %w", err)
	}
	if _, err := ParseAndValidate(out); err != nil {
		return nil, nil, fmt.Errorf("updated config failed validation: %w", err)
	}
	return out, changes, nil
}

func mergeExcludedBuildDirsNode(root *yaml.Node, detected []string) []string {
	if len(detected) == 0 {
		return nil
	}
	manifestNode := findOrCreateMappingChild(root, "manifest")
	seqNode := findMappingValue(manifestNode, "excluded_build_dirs")
	if seqNode == nil {
		seqNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		manifestNode.Content = append(manifestNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "excluded_build_dirs"},
			seqNode,
		)
	}
	if seqNode.Kind != yaml.SequenceNode {
		return nil
	}
	existing := map[string]bool{}
	for _, item := range seqNode.Content {
		norm := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(item.Value)), "./"), "/")
		if norm != "" {
			existing[norm] = true
		}
	}
	var added []string
	for _, d := range detected {
		norm := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(d)), "./"), "/")
		if norm == "" || existing[norm] {
			continue
		}
		existing[norm] = true
		seqNode.Content = append(seqNode.Content, &yaml.Node{
			Kind: yaml.ScalarNode, Tag: "!!str", Value: norm, Style: yaml.DoubleQuotedStyle,
		})
		added = append(added, norm)
	}
	return added
}

func cleanLegacyPlaceholderGateImage(root *yaml.Node) bool {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "gate_image" {
			root.Content = append(root.Content[:i], root.Content[i+2:]...)
			return true
		}
	}
	return false
}

// UpdateServiceProfileInYAML updates only service.type and service.exposed_surfaces in place,
// preserving all user-configured sections (dast, contracts, commands, ui, perf, quality, owners) and comments.
func UpdateServiceProfileInYAML(existingRaw []byte, profile ServiceProfile) ([]byte, bool, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(existingRaw, &doc); err != nil {
		return nil, false, fmt.Errorf("parse existing config: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("existing config must be a YAML mapping")
	}
	svcNode := findOrCreateMappingChild(doc.Content[0], "service")
	changed := setScalarMappingValue(svcNode, "type", profile.Type)
	if setSequenceMappingValue(svcNode, "exposed_surfaces", profile.ExposedSurfaces) {
		changed = true
	}
	if !changed {
		return existingRaw, false, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, false, fmt.Errorf("marshal updated config: %w", err)
	}
	if _, err := ParseAndValidate(out); err != nil {
		return nil, false, fmt.Errorf("updated config failed validation: %w", err)
	}
	return out, true, nil
}

func setScalarMappingValue(mapping *yaml.Node, key, val string) bool {
	if existing := findMappingValue(mapping, key); existing != nil {
		if existing.Kind == yaml.ScalarNode && existing.Value == val {
			return false
		}
		existing.Kind = yaml.ScalarNode
		existing.Tag = "!!str"
		existing.Value = val
		return true
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val},
	)
	return true
}

func setSequenceMappingValue(mapping *yaml.Node, key string, vals []string) bool {
	seq := findMappingValue(mapping, key)
	if seq != nil && seq.Kind == yaml.SequenceNode && len(seq.Content) == len(vals) {
		same := true
		for i, v := range vals {
			if seq.Content[i].Value != v {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	newSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, v := range vals {
		newSeq.Content = append(newSeq.Content, &yaml.Node{
			Kind: yaml.ScalarNode, Tag: "!!str", Value: v, Style: yaml.DoubleQuotedStyle,
		})
	}
	if seq != nil {
		*seq = *newSeq
		return true
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		newSeq,
	)
	return true
}

func findMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func findOrCreateMappingChild(mapping *yaml.Node, key string) *yaml.Node {
	if existing := findMappingValue(mapping, key); existing != nil && existing.Kind == yaml.MappingNode {
		return existing
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		child,
	)
	return child
}
