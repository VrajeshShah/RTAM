package classifier

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var docExtensions = map[string]bool{
	".md": true, ".txt": true, ".rst": true, ".adoc": true,
}

var directiveTokens = []string{
	"//go:build", "//go:embed", "#pragma",
}

// EffectiveTier enforces T_effective = max(T_detected, T_configured, T_requested, T_AI).
func EffectiveTier(detected, configured, requested, ai int) int {
	m := detected
	if configured > m {
		m = configured
	}
	if requested > m {
		m = requested
	}
	if ai > m {
		m = ai
	}
	if m < 0 {
		return 0
	}
	if m > 2 {
		return 2
	}
	return m
}

// ClassifyProvisional computes Stage 0 provisional tier from --slug and --keywords.
func ClassifyProvisional(slug string, keywords []string, cfg *config.RepoConfig) int {
	rawTokens := strings.ToLower(slug + " " + strings.Join(keywords, " "))
	wordTokens := strings.FieldsFunc(rawTokens, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	wordSet := make(map[string]bool, len(wordTokens))
	for _, w := range wordTokens {
		wordSet[w] = true
	}
	matchesToken := func(needle string) bool {
		n := strings.ToLower(strings.TrimSpace(needle))
		if n == "" {
			return false
		}
		if wordSet[n] {
			return true
		}
		for _, w := range wordTokens {
			if strings.HasPrefix(w, n) && len(w) <= len(n)+1 && strings.HasSuffix(w, "s") {
				return true
			}
		}
		return false
	}

	for _, kw := range cfg.RiskTriggers.Tier2Keywords {
		if matchesToken(kw) {
			return 2
		}
	}
	for _, p := range cfg.RiskTriggers.Tier2Paths {
		trimmed := strings.TrimSuffix(p, "/**")
		segs := strings.Split(trimmed, "/")
		base := strings.Trim(segs[len(segs)-1], "*")
		if matchesToken(base) {
			return 2
		}
	}
	return 1
}

// ClassifyDiff computes deterministic T_detected from actual changed paths and diff content.
func ClassifyDiff(
	ctx context.Context,
	git *state.GitClient,
	baseSHA string,
	serviceRelDir string,
	entries []state.ChangedEntry,
	cfg *config.RepoConfig,
) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	allTier0Eligible := true
	nonTestAddedLOC := 0
	for _, e := range entries {
		isTier2, tier0OK, added, err := classifyDiffEntry(ctx, git, baseSHA, serviceRelDir, e, cfg)
		if err != nil {
			return 1, err
		}
		if isTier2 {
			return 2, nil
		}
		if !tier0OK {
			allTier0Eligible = false
		}
		nonTestAddedLOC += added
	}
	if nonTestAddedLOC > cfg.RiskTriggers.Tier2LOCThreshold {
		return 2, nil
	}
	if allTier0Eligible {
		return 0, nil
	}
	return 1, nil
}

func classifyDiffEntry(
	ctx context.Context,
	git *state.GitClient,
	baseSHA string,
	serviceRelDir string,
	e state.ChangedEntry,
	cfg *config.RepoConfig,
) (isTier2 bool, tier0Eligible bool, addedLOC int, err error) {
	rel := stripServiceRel(e.Path, serviceRelDir)
	if isTier2Path(cfg, rel) {
		return true, false, 0, nil
	}
	if e.OldPath != "" && isTier2Path(cfg, stripServiceRel(e.OldPath, serviceRelDir)) {
		return true, false, 0, nil
	}
	if isDocFile(rel) {
		return false, true, 0, nil
	}
	isTest := config.MatchesAny(cfg.TestPaths, rel)
	if isTest && (e.Status == "A" || e.Status == "U") {
		return false, !hasDirectiveInAddedFile(git.RepoRoot, e.Path), 0, nil
	}
	if !isTest && e.Status != "D" {
		added, aerr := countAddedLines(ctx, git, baseSHA, e.Path, e.Status)
		return false, false, added, aerr
	}
	return false, false, 0, nil
}

func stripServiceRel(p, serviceRelDir string) string {
	if stripped, ok := config.StripServiceRelDir(p, serviceRelDir); ok {
		return stripped
	}
	return p
}

func isTier2Path(cfg *config.RepoConfig, rel string) bool {
	return config.MatchesAny(cfg.RiskTriggers.Tier2Paths, rel) || config.MatchesAny(cfg.RiskTriggers.Lockfiles, rel)
}

// ClassifyTargetPaths evaluates Stage 1 architect target_files as an AI floor (never downgrades).
func ClassifyTargetPaths(serviceRelDir string, targetFiles []string, proposedTier int, cfg *config.RepoConfig) int {
	t := proposedTier
	for _, tf := range targetFiles {
		rel := tf
		if stripped, ok := config.StripServiceRelDir(tf, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(cfg.RiskTriggers.Tier2Paths, rel) || config.MatchesAny(cfg.RiskTriggers.Lockfiles, rel) {
			return 2
		}
		if !isDocFile(rel) && !config.MatchesAny(cfg.TestPaths, rel) && t < 1 {
			t = 1
		}
	}
	return t
}

func isDocFile(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	return docExtensions[ext]
}

// IsDocsOnly reports whether every changed entry (both Path and rename OldPath)
// is a non-Tier-2 documentation file. Empty diffs, nil cfg, and typechanges return false.
func IsDocsOnly(serviceRelDir string, entries []state.ChangedEntry, cfg *config.RepoConfig) bool {
	if len(entries) == 0 || cfg == nil {
		return false
	}
	for _, e := range entries {
		if e.Status == "T" || !isPlainDocPath(serviceRelDir, e.Path, cfg) {
			return false
		}
		if e.OldPath != "" && !isPlainDocPath(serviceRelDir, e.OldPath, cfg) {
			return false
		}
	}
	return true
}

func isPlainDocPath(serviceRelDir, raw string, cfg *config.RepoConfig) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(stripServiceRel(raw, serviceRelDir), "\\", "/"))))
	if !isDocFile(norm) || isTier2Path(cfg, stripServiceRel(raw, serviceRelDir)) {
		return false
	}
	if strings.HasPrefix(norm, ".github/") {
		return false
	}
	base := filepath.Base(norm)
	return base != "cmakelists.txt" && !strings.HasPrefix(base, "requirements") && !strings.HasPrefix(base, "constraints")
}

// HasSkillTemplateEntries reports whether any changed entry (Path or OldPath) touches templates/skills/.
func HasSkillTemplateEntries(serviceRelDir string, entries []state.ChangedEntry) bool {
	for _, e := range entries {
		for _, raw := range []string{e.Path, e.OldPath} {
			if raw == "" {
				continue
			}
			rel := strings.ToLower(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(stripServiceRel(raw, serviceRelDir), "\\", "/"))))
			if strings.HasPrefix(rel, "templates/skills/") {
				return true
			}
		}
	}
	return false
}

func hasDirectiveInAddedFile(repoRoot, repoRelPath string) bool {
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(repoRelPath)))
	if err != nil {
		return false
	}
	txt := string(data)
	for _, tok := range directiveTokens {
		if strings.Contains(txt, tok) {
			return true
		}
	}
	return false
}

func countAddedLines(ctx context.Context, git *state.GitClient, baseSHA, repoRelPath, status string) (int, error) {
	if status == "U" {
		data, err := os.ReadFile(filepath.Join(git.RepoRoot, filepath.FromSlash(repoRelPath)))
		if err != nil {
			return 0, err
		}
		if len(data) == 0 {
			return 0, nil
		}
		s := string(data)
		lines := strings.Count(s, "\n")
		if !strings.HasSuffix(s, "\n") {
			lines++
		}
		return lines, nil
	}
	diff, err := git.DiffUnifiedZero(ctx, baseSHA, repoRelPath)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			count++
		}
	}
	return count, nil
}
