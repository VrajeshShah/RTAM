package gates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var (
	reRawColorLiteral = regexp.MustCompile(`(?i)(#[0-9a-f]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\()`)
	reBespokeControl  = regexp.MustCompile(`(?i)<(button|input|dialog)\b`)
	reInlineStyle     = regexp.MustCompile(`(?i)\bstyle\s*=\s*["'{]`)
	reImgTag          = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	reImgAlt          = regexp.MustCompile(`(?i)\balt\s*=`)
	reClickableDiv    = regexp.MustCompile(`(?i)<(div|span)\b[^>]*\bonclick\s*=[^>]*>`)
	reKeyOrRole       = regexp.MustCompile(`(?i)\b(role|onkeydown|onkeyup|onkeypress)\s*=`)
)

// CheckUIConsistency performs fast deterministic UI consistency checks on changed UI files
// (design token path validity, raw color literals outside design_tokens, bespoke controls
// outside primitives_dir, inline styles, missing img alt, and clickable div/span without role/keyboard).
// When diffLines is non-empty for a file, only added lines are scanned to avoid legacy-file noise.
func CheckUIConsistency(repoRoot, serviceRelDir string, entries []state.ChangedEntry, cfg *config.RepoConfig) ([]string, error) {
	return CheckUIConsistencyDiff(repoRoot, serviceRelDir, entries, nil, cfg)
}

// CheckUIConsistencyDiff runs UI consistency checks scoped strictly to added diff lines when provided.
func CheckUIConsistencyDiff(repoRoot, serviceRelDir string, entries []state.ChangedEntry, diffLines map[string]map[int]bool, cfg *config.RepoConfig) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.UI.EnforceConsistency {
		svcDir := repoRoot
		if serviceRelDir != "" && serviceRelDir != "." {
			svcDir = filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir))
		}
		if err := verifyUIConfigPaths(svcDir, cfg.UI); err != nil {
			return nil, err
		}
	}
	var warnings []string
	tokensRel := ""
	if strings.TrimSpace(cfg.UI.DesignTokens) != "" {
		tokensRel = filepath.ToSlash(filepath.Clean(cfg.UI.DesignTokens))
	}
	primRel := ""
	if strings.TrimSpace(cfg.UI.PrimitivesDir) != "" {
		primRel = filepath.ToSlash(filepath.Clean(cfg.UI.PrimitivesDir))
	}
	for _, e := range entries {
		norm := filepath.ToSlash(filepath.Clean(e.Path))
		warnings = append(warnings, checkSingleUIFile(uiCheckReq{
			RepoRoot: repoRoot, ServiceRelDir: serviceRelDir,
			TokensRel: tokensRel, PrimRel: primRel,
			Entry: e, AddedLines: diffLines[norm], Scoped: diffLines != nil, UI: cfg.UI,
		})...)
	}
	return warnings, nil
}

type uiCheckReq struct {
	RepoRoot      string
	ServiceRelDir string
	TokensRel     string
	PrimRel       string
	Entry         state.ChangedEntry
	AddedLines    map[int]bool
	Scoped        bool
	UI            config.UIConfig
}

func checkSingleUIFile(req uiCheckReq) []string {
	if req.Entry.Status == "D" {
		return nil
	}
	norm := filepath.ToSlash(filepath.Clean(req.Entry.Path))
	if !uiExts[strings.ToLower(filepath.Ext(norm))] {
		return nil
	}
	rel := norm
	if req.ServiceRelDir != "" && req.ServiceRelDir != "." {
		rel = strings.TrimPrefix(norm, filepath.ToSlash(req.ServiceRelDir)+"/")
	}
	if rel == req.TokensRel || isThemeFile(rel) {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(req.RepoRoot, filepath.FromSlash(norm)))
	if err != nil {
		return nil
	}
	content := filterAddedLinesContent(string(raw), req.AddedLines, req.Scoped)
	if content == "" {
		return nil
	}
	return inspectUIContent(norm, rel, req.PrimRel, content, req.UI)
}

func filterAddedLinesContent(full string, added map[int]bool, scoped bool) string {
	if !scoped {
		return full
	}
	if len(added) == 0 {
		return ""
	}
	lines := strings.Split(full, "\n")
	var kept []string
	for i, line := range lines {
		if added[i+1] {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func inspectUIContent(norm, rel, primRel, content string, ui config.UIConfig) []string {
	var out []string
	if ui.DesignTokens != "" && reRawColorLiteral.MatchString(content) {
		out = append(out, fmt.Sprintf("UI_TOKEN_DRIFT: %s contains raw color literal(s); prefer tokens from %s", norm, ui.DesignTokens))
	}
	if ui.PrimitivesDir != "" && !strings.HasPrefix(rel, primRel+"/") && reBespokeControl.MatchString(content) {
		out = append(out, fmt.Sprintf("UI_PRIMITIVE_REUSE: %s renders raw <button>/<input>/<dialog>; prefer shared primitive from %s", norm, ui.PrimitivesDir))
	}
	if reInlineStyle.MatchString(content) {
		out = append(out, fmt.Sprintf("UI_INLINE_STYLE: %s uses inline style=; prefer design tokens/classes", norm))
	}
	for _, tag := range reImgTag.FindAllString(content, -1) {
		if !reImgAlt.MatchString(tag) {
			out = append(out, fmt.Sprintf("UI_A11Y_IMG_ALT: %s has <img> without alt attribute", norm))
			break
		}
	}
	for _, tag := range reClickableDiv.FindAllString(content, -1) {
		if !reKeyOrRole.MatchString(tag) {
			out = append(out, fmt.Sprintf("UI_A11Y_CLICKABLE_DIV: %s has clickable <div>/<span> without role or keyboard handler", norm))
			break
		}
	}
	return out
}

func verifyUIConfigPaths(svcDir string, ui config.UIConfig) error {
	if ui.DesignTokens != "" {
		if _, err := os.Stat(filepath.Join(svcDir, filepath.FromSlash(ui.DesignTokens))); err != nil {
			return fmt.Errorf("UI_CONFIG_INVALID: ui.design_tokens %q does not exist", ui.DesignTokens)
		}
	}
	if ui.PrimitivesDir != "" {
		if info, err := os.Stat(filepath.Join(svcDir, filepath.FromSlash(ui.PrimitivesDir))); err != nil || !info.IsDir() {
			return fmt.Errorf("UI_CONFIG_INVALID: ui.primitives_dir %q does not exist or is not a directory", ui.PrimitivesDir)
		}
	}
	return nil
}

func isThemeFile(rel string) bool {
	low := strings.ToLower(rel)
	return strings.Contains(low, "theme") || strings.Contains(low, "token") || strings.Contains(low, "tailwind.config")
}
