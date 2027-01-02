package gates

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var defaultSuppressionPatterns = []string{
	`no[s]emgrep`,
	`gitleaks[:]allow`,
	`//(?:nolint)`,
	`//(?:gosec)`,
	`#(?:nosec)`,
	`t\.Skip`,
	`#\s*noqa\b`,
	`#\s*type:\s*ignore`,
	`#\s*pyright:\s*ignore`,
	`@pytest\.mark\.skip`,
	`pytest\.skip\(`,
	`unittest\.skip`,
	`@pytest\.mark\.xfail`,
	`pragma\s+warning\s+disable`,
	`[S]uppressMessage`,
	`#nullable\s+disable`,
	`\[ExcludeFromCodeCoverage\]`,
	`(?i)\bSkip\s*=\s*"`,
	`@(?:SuppressWarnings)`,
	`@(?:Disabled)`,
	`@(?:Ignore)\b`,
	`CHECKSTYLE[:]OFF`,
	`[N]OPMD`,
	`@(?:SuppressFBWarnings)`,
	`eslint[-]disable`,
	`biome[-]ignore`,
	`@ts[-]ignore`,
	`@ts[-]nocheck`,
	`(?:it|test|describe)\.skip\(`,
}

var harnessRootPatterns = []string{
	".claude/**",
	".agents/**",
	".github/workflows/**",
	".gitlab-ci.yml",
	"policies/**",
	".rtam/**",
}

var harnessServicePatterns = []string{
	"rtam.yaml",
	"scripts/verify-*",
	".golangci.yml",
	".golangci.yaml",
	"ruff.toml",
	".editorconfig",
	"Directory.Build.props",
	"checkstyle.xml",
	"pmd.xml",
	"tsconfig.json",
	".eslintrc*",
	"eslint.config.*",
	"biome.json",
	"biome.jsonc",
	"pyproject.toml",
}

// MatchedPolicyTamperFiles returns the exact deduplicated list of changed paths
// matching root or service-level protected policy/linter/harness patterns.
func MatchedPolicyTamperFiles(serviceRelDir string, entries []state.ChangedEntry) []string {
	seen := map[string]bool{}
	var tampered []string
	for _, e := range entries {
		paths := []string{e.Path}
		if e.OldPath != "" {
			paths = append(paths, e.OldPath)
		}
		for _, p := range paths {
			norm := filepath.ToSlash(filepath.Clean(p))
			if seen[norm] {
				continue
			}
			if config.MatchesAny(harnessRootPatterns, norm) {
				seen[norm] = true
				tampered = append(tampered, norm)
				continue
			}
			if stripped, ok := config.StripServiceRelDir(norm, serviceRelDir); ok {
				if config.MatchesAny(harnessServicePatterns, stripped) {
					seen[norm] = true
					tampered = append(tampered, norm)
				}
			}
		}
	}
	return tampered
}

// AntiCheatViolation represents a structured anti-cheat failure.
type AntiCheatViolation struct {
	Code    string
	Details []string
}

func (v *AntiCheatViolation) Error() string {
	return fmt.Sprintf("%s: %s", v.Code, strings.Join(v.Details, "; "))
}

// CheckPolicyTamper verifies policy files were not altered unless --allow-policy-change is set.
func CheckPolicyTamper(
	ctx context.Context,
	git *state.GitClient,
	serviceRelDir string,
	baselineDigest string,
	entries []state.ChangedEntry,
	allowPolicyChange bool,
) error {
	if allowPolicyChange {
		return nil
	}
	tampered := MatchedPolicyTamperFiles(serviceRelDir, entries)
	if len(tampered) > 0 {
		return &AntiCheatViolation{Code: "POLICY_TAMPER_DETECTED", Details: tampered}
	}
	if baselineDigest != "" {
		curDigest, err := state.ComputePolicyManifestDigest(ctx, git, serviceRelDir)
		if err != nil {
			return err
		}
		if curDigest != baselineDigest {
			return &AntiCheatViolation{
				Code:    "POLICY_TAMPER_DETECTED",
				Details: []string{"protected policy manifest digest changed relative to Stage 0 baseline"},
			}
		}
	}
	return nil
}

// CheckSuppressionTokens scans added non-documentation lines for polyglot suppression tokens.
func CheckSuppressionTokens(
	ctx context.Context,
	git *state.GitClient,
	baseSHA string,
	entries []state.ChangedEntry,
	extraPatterns []string,
) error {
	patterns := append([]string(nil), defaultSuppressionPatterns...)
	patterns = append(patterns, extraPatterns...)
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("compile suppression regex %q: %w", p, err)
		}
		compiled = append(compiled, re)
	}

	var hits []string
	var diffByFile map[string][]string
	if needsTrackedDiff(entries) {
		if strings.TrimSpace(baseSHA) == "" {
			return fmt.Errorf("SUPPRESSION_BASE_SHA_MISSING: baseSHA is required for tracked entries")
		}
		rawDiff, derr := git.DiffUnifiedZero(ctx, baseSHA)
		if derr != nil {
			return derr
		}
		diffByFile = parseAddedLinesByFile(rawDiff)
	}
	for _, e := range entries {
		if e.Status == "D" || isDocumentationPath(e.Path) || isEvalFixturePath(git.RepoRoot, e.Path) {
			continue
		}
		addedLines := diffByFile[filepath.ToSlash(e.Path)]
		if e.Status == "U" {
			if raw, rerr := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(e.Path))); rerr == nil {
				addedLines = strings.Split(string(raw), "\n")
			}
		}
		hits = append(hits, matchCompiledPatterns(e.Path, addedLines, compiled)...)
	}

	if len(hits) > 0 {
		return &AntiCheatViolation{Code: "SUPPRESSION_TOKEN_DETECTED", Details: hits}
	}
	return nil
}

func needsTrackedDiff(entries []state.ChangedEntry) bool {
	for _, e := range entries {
		if e.Status != "D" && e.Status != "U" && !isDocumentationPath(e.Path) {
			return true
		}
	}
	return false
}

func parseAddedLinesByFile(diff string) map[string][]string {
	out := map[string][]string{}
	cur, oldRem, newRem := "", 0, 0
	for _, line := range strings.Split(diff, "\n") {
		if oldRem > 0 || newRem > 0 {
			oldRem, newRem = consumeHunkLine(out, cur, line, oldRem, newRem)
			continue
		}
		hdr := strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(hdr, "diff --git "):
			cur = ""
		case strings.HasPrefix(hdr, "+++ "):
			cur = parseDiffPlusHeader(hdr)
		case strings.HasPrefix(hdr, "@@ "):
			oldRem, newRem = parseHunkCounts(hdr)
		}
	}
	return out
}

func consumeHunkLine(out map[string][]string, cur, line string, oldRem, newRem int) (int, int) {
	switch {
	case strings.HasPrefix(line, "+"):
		if cur != "" {
			out[cur] = append(out[cur], line[1:])
		}
		return oldRem, newRem - 1
	case strings.HasPrefix(line, "-"):
		return oldRem - 1, newRem
	case strings.HasPrefix(line, " "):
		return oldRem - 1, newRem - 1
	default:
		return oldRem, newRem
	}
}

func parseDiffPlusHeader(line string) string {
	p := strings.TrimPrefix(line, "+++ ")
	if i := strings.IndexByte(p, '\t'); i >= 0 {
		p = p[:i]
	}
	if p == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(p, "\"") && strings.HasSuffix(p, "\"") {
		if unq, err := strconv.Unquote(p); err == nil {
			p = unq
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(p, "b/"))
}

func parseHunkCounts(line string) (int, int) {
	fields := strings.Fields(strings.TrimPrefix(line, "@@ "))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0
	}
	return parseHunkSpan(fields[0][1:]), parseHunkSpan(fields[1][1:])
}

func parseHunkSpan(spec string) int {
	_, countStr, hasComma := strings.Cut(spec, ",")
	if !hasComma {
		return 1
	}
	n, err := strconv.Atoi(countStr)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func matchCompiledPatterns(filePath string, lines []string, compiled []*regexp.Regexp) []string {
	var hits []string
	for idx, line := range lines {
		for _, re := range compiled {
			if re.MatchString(line) {
				hits = append(hits, fmt.Sprintf("%s (added line %d): matched %q", filePath, idx+1, re.String()))
			}
		}
	}
	return hits
}

// ParseUnitTestCount parses Go JSON, JUnit XML, or TRX structured test reports.
func ParseUnitTestCount(format string, data []byte) (int, error) {
	switch format {
	case "go-json":
		return parseGoTestJSONCount(data)
	case "junit":
		return parseJUnitCount(data)
	case "trx":
		return parseTRXCount(data)
	default:
		return 0, fmt.Errorf("unsupported unit_report_format %q", format)
	}
}

func parseGoTestJSONCount(data []byte) (int, error) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev struct {
			Package string `json:"Package"`
			Test    string `json:"Test"`
			Action  string `json:"Action"`
		}
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if ev.Test != "" && (ev.Action == "pass" || ev.Action == "fail") {
			seen[ev.Package+"::"+ev.Test] = true
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return len(seen), nil
}

func parseJUnitCount(data []byte) (int, error) {
	type testSuite struct {
		Tests int `xml:"tests,attr"`
	}
	type testSuites struct {
		Tests  int         `xml:"tests,attr"`
		Suites []testSuite `xml:"testsuite"`
	}
	var root testSuites
	if err := xml.Unmarshal(data, &root); err == nil {
		if len(root.Suites) > 0 {
			total := 0
			for _, s := range root.Suites {
				total += s.Tests
			}
			if total > 0 {
				return total, nil
			}
		}
		if root.Tests > 0 {
			return root.Tests, nil
		}
	}
	var single testSuite
	if err := xml.Unmarshal(data, &single); err != nil {
		return 0, fmt.Errorf("parse junit xml: %w", err)
	}
	return single.Tests, nil
}

func parseTRXCount(data []byte) (int, error) {
	var trx struct {
		ResultSummary struct {
			Counters struct {
				Total    int `xml:"total,attr"`
				Executed int `xml:"executed,attr"`
			} `xml:"Counters"`
		} `xml:"ResultSummary"`
	}
	if err := xml.Unmarshal(data, &trx); err != nil {
		return 0, fmt.Errorf("parse trx xml: %w", err)
	}
	if trx.ResultSummary.Counters.Executed > 0 {
		return trx.ResultSummary.Counters.Executed, nil
	}
	return trx.ResultSummary.Counters.Total, nil
}

func isDocumentationPath(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".md", ".txt", ".rst", ".adoc":
		return true
	}
	return false
}

func isEvalFixturePath(repoRoot, p string) bool {
	slash := filepath.ToSlash(p)
	if !strings.HasPrefix(slash, "evals/cases/") {
		return false
	}
	parts := strings.Split(slash, "/")
	if len(parts) < 5 || (parts[3] != "before" && parts[3] != "after") {
		return false
	}
	_, err := os.Stat(filepath.Join(repoRoot, "evals", "cases", parts[2], "case.yaml"))
	return err == nil
}
