package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// SmartExtras holds additive, zero-guesswork fields auto-detected from repository layout.
type SmartExtras struct {
	DASTComposeFile      string
	DASTDockerfile       string
	ContractsIndexPath   string
	SQLFixtureDB         string
	SQLExplainQueriesDir string
	UIJourneysDir        string
}

var candidateComposeFiles = []string{
	"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
}

var candidateContractIndexes = []string{
	"contracts-index.json", "api/contracts-index.json",
}

var candidateJourneyDirs = []string{
	"tests/journeys", "e2e/journeys", "frontend/tests/journeys", "playwright/journeys",
}

var candidateSQLQueryDirs = []string{
	"queries", "sql/queries", "db/queries",
}

// DetectSmartExtras inspects serviceDir deterministically for DAST, SQLite fixture/queries,
// contract index, and UI journey directories without guessing ports or credentials.
func DetectSmartExtras(serviceDir, stack string) SmartExtras {
	var out SmartExtras
	out.DASTComposeFile = firstExistingFile(serviceDir, candidateComposeFiles)
	if out.DASTComposeFile == "" {
		out.DASTDockerfile = firstExistingFile(serviceDir, []string{"Dockerfile"})
	}
	out.ContractsIndexPath = firstExistingFile(serviceDir, candidateContractIndexes)
	out.UIJourneysDir = firstExistingDir(serviceDir, candidateJourneyDirs)
	if hasSQLiteMarker(serviceDir, stack) {
		out.SQLFixtureDB = findSQLiteFixtureDB(serviceDir)
		out.SQLExplainQueriesDir = firstExistingDir(serviceDir, candidateSQLQueryDirs)
	}
	return out
}

// MergeSmartExtrasYAML additively fills missing config keys without overwriting existing user values.
func MergeSmartExtrasYAML(raw []byte, extras SmartExtras) ([]byte, []string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return raw, nil, nil
	}
	changes := mergeSmartExtrasNode(doc.Content[0], extras)
	if len(changes) == 0 {
		return raw, nil, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil, err
	}
	if _, err := ParseAndValidate(out); err != nil {
		return nil, nil, err
	}
	return out, changes, nil
}

func mergeSmartExtrasNode(root *yaml.Node, extras SmartExtras) []string {
	var changes []string
	dastNode := findMappingValue(root, "dast")
	hasDockerfile := dastNode != nil && dastNode.Kind == yaml.MappingNode && findMappingValue(dastNode, "dockerfile") != nil
	if !hasDockerfile && setMissingScalar(root, "dast", "compose_file", extras.DASTComposeFile) {
		changes = append(changes, "dast.compose_file="+extras.DASTComposeFile)
	} else if extras.DASTComposeFile == "" && setMissingScalar(root, "dast", "dockerfile", extras.DASTDockerfile) {
		changes = append(changes, "dast.dockerfile="+extras.DASTDockerfile)
	}
	if setMissingScalar(root, "contracts", "index_path", extras.ContractsIndexPath) {
		changes = append(changes, "contracts.index_path="+extras.ContractsIndexPath)
	}
	if setMissingScalar(root, "contracts", "sql_fixture_db", extras.SQLFixtureDB) {
		changes = append(changes, "contracts.sql_fixture_db="+extras.SQLFixtureDB)
	}
	if setMissingScalar(root, "contracts", "sql_explain_queries_dir", extras.SQLExplainQueriesDir) {
		changes = append(changes, "contracts.sql_explain_queries_dir="+extras.SQLExplainQueriesDir)
	}
	if setMissingScalar(root, "ui", "journeys_dir", extras.UIJourneysDir) {
		changes = append(changes, "ui.journeys_dir="+extras.UIJourneysDir)
	}
	return changes
}

func setMissingScalar(root *yaml.Node, section, key, val string) bool {
	if val == "" {
		return false
	}
	sec := findMappingValue(root, section)
	if sec == nil {
		sec = findOrCreateMappingChild(root, section)
	}
	if sec.Kind != yaml.MappingNode || findMappingValue(sec, key) != nil {
		return false
	}
	return setScalarMappingValue(sec, key, val)
}

func isContainedInside(base, target string) bool {
	baseReal, err := filepath.EvalSymlinks(base)
	if err != nil {
		return false
	}
	targetReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(baseReal, targetReal)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func firstExistingFile(base string, candidates []string) string {
	for _, rel := range candidates {
		full := filepath.Join(base, filepath.FromSlash(rel))
		if info, err := os.Lstat(full); err == nil && info.Mode().IsRegular() && isContainedInside(base, full) {
			return rel
		}
	}
	return ""
}

func firstExistingDir(base string, candidates []string) string {
	for _, rel := range candidates {
		full := filepath.Join(base, filepath.FromSlash(rel))
		if info, err := os.Lstat(full); err == nil && info.IsDir() && isContainedInside(base, full) {
			return rel
		}
	}
	return ""
}

func hasSQLiteMarker(serviceDir, stack string) bool {
	var files []string
	switch stack {
	case "go":
		files = []string{"go.mod"}
	case "typescript":
		files = []string{"package.json"}
	case "python":
		files = []string{"pyproject.toml", "requirements.txt"}
	default:
		files = []string{"go.mod", "package.json", "pyproject.toml"}
	}
	for _, name := range files {
		full := filepath.Join(serviceDir, name)
		info, err := os.Lstat(full)
		if err != nil || !info.Mode().IsRegular() || !isContainedInside(serviceDir, full) {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, 64*1024))
		_ = f.Close()
		if rerr != nil {
			continue
		}
		if strings.Contains(strings.ToLower(string(raw)), "sqlite") {
			return true
		}
	}
	return false
}

func findSQLiteFixtureDB(serviceDir string) string {
	for _, dir := range []string{"testdata", "fixtures", "db"} {
		matches, err := filepath.Glob(filepath.Join(serviceDir, dir, "*.db"))
		if err != nil || len(matches) == 0 {
			continue
		}
		for _, m := range matches {
			if info, lerr := os.Lstat(m); lerr != nil || !info.Mode().IsRegular() || !isContainedInside(serviceDir, m) {
				continue
			}
			if rel, rerr := filepath.Rel(serviceDir, m); rerr == nil {
				return filepath.ToSlash(rel)
			}
		}
	}
	return ""
}
