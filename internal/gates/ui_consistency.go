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
)

// CheckUIConsistency performs fast deterministic UI consistency checks on changed UI files
// (design token path validity, raw color literals outside design_tokens, and bespoke controls
// outside primitives_dir). Returns warnings for advisory checks and an error on missing config paths.
func CheckUIConsistency(repoRoot, serviceRelDir string, entries []state.ChangedEntry, cfg *config.RepoConfig) ([]string, error) {
	if cfg == nil || !cfg.UI.EnforceConsistency {
		return nil, nil
	}
	svcDir := repoRoot
	if serviceRelDir != "" && serviceRelDir != "." {
		svcDir = filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir))
	}
	if err := verifyUIConfigPaths(svcDir, cfg.UI); err != nil {
		return nil, err
	}
	var warnings []string
	tokensRel := filepath.ToSlash(filepath.Clean(cfg.UI.DesignTokens))
	primRel := filepath.ToSlash(filepath.Clean(cfg.UI.PrimitivesDir))
	for _, e := range entries {
		warnings = append(warnings, checkSingleUIFile(repoRoot, serviceRelDir, tokensRel, primRel, e, cfg.UI)...)
	}
	return warnings, nil
}

func checkSingleUIFile(repoRoot, serviceRelDir, tokensRel, primRel string, e state.ChangedEntry, ui config.UIConfig) []string {
	if e.Status == "D" {
		return nil
	}
	norm := filepath.ToSlash(filepath.Clean(e.Path))
	if !uiExts[strings.ToLower(filepath.Ext(norm))] {
		return nil
	}
	rel := norm
	if serviceRelDir != "" && serviceRelDir != "." {
		rel = strings.TrimPrefix(norm, filepath.ToSlash(serviceRelDir)+"/")
	}
	if rel == tokensRel || isThemeFile(rel) {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(norm)))
	if err != nil {
		return nil
	}
	content := string(raw)
	var out []string
	if reRawColorLiteral.MatchString(content) {
		out = append(out, fmt.Sprintf("UI_TOKEN_DRIFT: %s contains raw color literal(s); prefer tokens from %s", norm, defaultLabel(ui.DesignTokens, "design_tokens")))
	}
	if ui.PrimitivesDir != "" && !strings.HasPrefix(rel, primRel+"/") && reBespokeControl.MatchString(content) {
		out = append(out, fmt.Sprintf("UI_PRIMITIVE_REUSE: %s renders raw <button>/<input>/<dialog>; prefer shared primitive from %s", norm, ui.PrimitivesDir))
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

func defaultLabel(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
