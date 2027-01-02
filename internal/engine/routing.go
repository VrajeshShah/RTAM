package engine

import (
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// ModelHint gives any AI harness a vendor-neutral capability tier and reasoning-effort hint.
// Harnesses map tiers to their own available models; RTAM never prescribes specific model names.
type ModelHint struct {
	Tier   string `json:"tier"`   // fast | balanced | strong
	Effort string `json:"effort"` // low | medium | high
	Reason string `json:"reason,omitempty"`
}

var extraSensitiveRoutingTokens = []string{
	"security", "policy", "proto", "contract", "workflow",
	"templates/skills/", "package.json", "cargo.toml", "lockfile",
	"dockerfile", "containerfile", "docker-compose",
	".golangci.y", "ruff.toml", "biome.json", "checkstyle.xml",
	"pmd.xml", "directory.build.props", ".editorconfig", ".eslintrc",
	"build.gradle", "gemfile", "composer.json",
}

// HasSensitiveRoutingPaths reports whether any path touches auth, contract, policy, SQL, governance, or dependency surfaces.
func HasSensitiveRoutingPaths(files []string) bool {
	for _, f := range files {
		raw := strings.ReplaceAll(strings.TrimSpace(f), "\\", "/")
		if raw == "" {
			continue
		}
		norm := strings.ToLower(filepath.ToSlash(filepath.Clean(raw)))
		if containsAnyToken(norm, config.DefaultTier2Keywords) ||
			containsAnyToken(norm, safeTier1DeniedTokens) ||
			containsAnyToken(norm, extraSensitiveRoutingTokens) {
			return true
		}
	}
	return false
}

// manifestEntryPaths returns both Path and non-empty OldPath so renames cannot mask sensitive files.
func manifestEntryPaths(entries []state.ChangedEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Path != "" {
			out = append(out, e.Path)
		}
		if e.OldPath != "" {
			out = append(out, e.OldPath)
		}
	}
	return out
}

func parseNameStatusPaths(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		for i := 1; i < len(fields); i++ {
			if p := strings.TrimSpace(fields[i]); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func containsAnyToken(s string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

// StepRoutingHint deterministically recommends a vendor-neutral tier and effort level for a stage.
// Core design, coding, and code-review roles receive strong/high; QA and clean security checks use balanced/high;
// mechanical stages (wiki, commit, summary) use fast/low.
func StepRoutingHint(stage string, tier, convergenceRound int, sensitive bool) ModelHint {
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "commit", "wiki", "summary":
		return ModelHint{Tier: "fast", Effort: "low", Reason: "mechanical_stage"}
	case "architect":
		return ModelHint{Tier: "strong", Effort: "high", Reason: "architect_design_and_blast_radius"}
	case "spec_audit", "audit":
		return ModelHint{Tier: "strong", Effort: "high", Reason: "code_review_and_spec_rigor"}
	case "security_audit":
		if tier >= 2 || sensitive || convergenceRound >= 1 {
			return ModelHint{Tier: "strong", Effort: "high", Reason: "trust_boundary_or_tier2_security"}
		}
		return ModelHint{Tier: "balanced", Effort: "high", Reason: "standard_security_specialist"}
	case "qa":
		if tier <= 0 && !sensitive {
			return ModelHint{Tier: "fast", Effort: "medium", Reason: "clean_tier0_qa"}
		}
		return ModelHint{Tier: "balanced", Effort: "high", Reason: "adversarial_qa"}
	default:
		return ModelHint{Tier: "strong", Effort: "high", Reason: "developer_first_pass_quality"}
	}
}

// BuildStageRouting returns the vendor-neutral tier and effort plan across every workflow stage.
func BuildStageRouting(tier, convergenceRound int, sensitive bool) map[string]ModelHint {
	return map[string]ModelHint{
		"architect":      StepRoutingHint("architect", tier, convergenceRound, sensitive),
		"implement":      StepRoutingHint("implement", tier, convergenceRound, sensitive),
		"qa":             StepRoutingHint("qa", tier, convergenceRound, sensitive),
		"spec_audit":     StepRoutingHint("spec_audit", tier, convergenceRound, sensitive),
		"security_audit": StepRoutingHint("security_audit", tier, convergenceRound, sensitive || tier >= 2),
		"wiki":           StepRoutingHint("wiki", tier, convergenceRound, sensitive),
		"commit":         StepRoutingHint("commit", tier, convergenceRound, sensitive),
	}
}

func modelHintForState(stage string, st *state.RunState, files []string) *ModelHint {
	if st == nil {
		h := StepRoutingHint(stage, 1, 0, HasSensitiveRoutingPaths(files))
		return &h
	}
	if len(files) == 0 {
		files = st.VerifiedFiles
	}
	h := StepRoutingHint(stage, st.Tier, st.ConvergenceRound, HasSensitiveRoutingPaths(files))
	return &h
}
