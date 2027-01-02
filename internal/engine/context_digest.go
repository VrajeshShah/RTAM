package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

// RunContextDigest bundles the minimum high-signal context needed by any RTAM stage
// so subagents avoid re-reading many full files on every turn.
type RunContextDigest struct {
	RunID           string                 `json:"run_id"`
	Slug            string                 `json:"slug"`
	Status          string                 `json:"status"`
	Tier            int                    `json:"tier"`
	Capabilities    map[string]bool        `json:"capabilities,omitempty"`
	Goal            string                 `json:"goal,omitempty"`
	TargetFiles     []string               `json:"target_files,omitempty"`
	CriteriaCount   int                    `json:"criteria_count,omitempty"`
	VerifiedFiles   []string               `json:"verified_files,omitempty"`
	BreakingWaivers int                    `json:"breaking_waivers,omitempty"`
	PendingBreaking int                    `json:"pending_breaking,omitempty"`
	PendingApprove  int                    `json:"pending_approvals,omitempty"`
	WikiID          string                 `json:"wiki_id,omitempty"`
	WikiIndex       string                 `json:"wiki_index,omitempty"`
	MatchedLessons  []WikiMatch            `json:"matched_lessons,omitempty"`
	SlowestGates    []string               `json:"slowest_gates,omitempty"`
	StepEstimates   []StepEstimate         `json:"step_estimates,omitempty"`
	Routing         map[string]ModelHint   `json:"routing,omitempty"`
	ExecutionPlan   *ExecutionPlan         `json:"execution_plan,omitempty"`
	BlastRadius     []gates.BlastRadiusHit `json:"blast_radius,omitempty"`
}

// BuildRunContext builds a compact, deterministic digest for a run without calling any LLM or container.
func BuildRunContext(ctx context.Context, repoRoot, runID string) (*RunContextDigest, error) {
	store, err := state.OpenExistingRunStore(repoRoot, runID)
	if err != nil {
		return nil, err
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		return nil, err
	}
	dig := &RunContextDigest{
		RunID:           st.RunID,
		Slug:            st.Slug,
		Status:          st.Status,
		Tier:            st.Tier,
		Capabilities:    st.Capabilities,
		VerifiedFiles:   st.VerifiedFiles,
		BreakingWaivers: len(st.ApprovedBreakingWaivers),
		PendingBreaking: len(st.PendingBreakingFindings),
		PendingApprove:  len(st.PendingApprovals),
	}
	if st.BaseSHA != "" {
		if out, derr := exec.CommandContext(ctx, "git", "-C", repoRoot, "diff", "--unified=0", st.BaseSHA).Output(); derr == nil && len(out) > 0 {
			if syms := gates.ExtractChangedExportedSymbols(string(out)); len(syms) > 0 {
				dig.BlastRadius = gates.FindBlastRadiusCallers(ctx, repoRoot, syms)
			}
		}
	}
	if imRaw, rerr := os.ReadFile(filepath.Join(store.RunDir, "impact-map.json")); rerr == nil {
		var im struct {
			TargetFiles []string `json:"target_files"`
			Criteria    []any    `json:"behavioral_acceptance_criteria"`
			IntentEcho  struct {
				Goal string `json:"goal"`
			} `json:"intent_echo"`
		}
		if json.Unmarshal(imRaw, &im) == nil {
			dig.TargetFiles = im.TargetFiles
			dig.CriteriaCount = len(im.Criteria)
			dig.Goal = im.IntentEcho.Goal
		}
	}
	if id, idx, werr := ReadWikiIndex(ctx, repoRoot); werr == nil {
		dig.WikiID = id
		dig.WikiIndex = strings.TrimSpace(idx)
	}
	kw := collectContextKeywords(st.Slug, dig.Goal, dig.TargetFiles)
	stack := ""
	var repoCfg *config.RepoConfig
	if loaded, lerr := config.DiscoverAndLoad(repoRoot, "", repoRoot); lerr == nil && loaded != nil {
		stack = loaded.Config.Stack
		repoCfg = &loaded.Config
	}
	dig.MatchedLessons = MatchWikiEntries(ctx, repoRoot, kw, stack, 3)
	dig.StepEstimates = LoadStepEstimates(ctx, repoRoot)
	dig.Routing = buildContextRouting(ctx, repoRoot, st, dig)
	if plan, perr := buildContextExecutionPlan(ctx, repoRoot, store.RunDir, st, repoCfg, dig); perr == nil {
		dig.ExecutionPlan = plan
	}
	if len(st.GateTimingsMS) > 0 {
		stats := topSlowestGates(mapFromSingleRun(st.GateTimingsMS), 3)
		for _, s := range stats {
			dig.SlowestGates = append(dig.SlowestGates, fmt.Sprintf("%s=%dms", s.Gate, s.P50MS))
		}
	}
	return dig, nil
}

func buildContextRouting(ctx context.Context, repoRoot string, st *state.RunState, dig *RunContextDigest) map[string]ModelHint {
	routingFiles := make([]string, 0, len(dig.TargetFiles)+len(dig.VerifiedFiles))
	routingFiles = append(routingFiles, dig.TargetFiles...)
	routingFiles = append(routingFiles, dig.VerifiedFiles...)
	if st.BaseSHA != "" {
		if nsOut, nerr := exec.CommandContext(ctx, "git", "-C", repoRoot, "diff", "--name-status", "-M", st.BaseSHA).Output(); nerr == nil {
			routingFiles = append(routingFiles, parseNameStatusPaths(string(nsOut))...)
		}
	}
	return BuildStageRouting(st.Tier, st.ConvergenceRound, HasSensitiveRoutingPaths(routingFiles))
}

func buildContextExecutionPlan(ctx context.Context, repoRoot, runDir string, st *state.RunState, cfg *config.RepoConfig, dig *RunContextDigest) (*ExecutionPlan, error) {
	stack := ""
	if cfg != nil {
		stack = cfg.Stack
	}
	var paths []string
	paths = append(paths, dig.TargetFiles...)
	paths = append(paths, dig.VerifiedFiles...)
	if st.BaseSHA != "" {
		if nsOut, nerr := exec.CommandContext(ctx, "git", "-C", repoRoot, "diff", "--name-status", "-M", st.BaseSHA).Output(); nerr == nil {
			paths = append(paths, parseNameStatusPaths(string(nsOut))...)
		}
	}
	entries := make([]state.ChangedEntry, 0, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) != "" {
			entries = append(entries, state.ChangedEntry{Path: p, Status: "M"})
		}
	}
	var archLanes []string
	if rawIM, rerr := os.ReadFile(filepath.Join(runDir, "impact-map.json")); rerr == nil {
		var im parsedImpactMap
		if json.Unmarshal(rawIM, &im) == nil {
			archLanes = im.RecommendedLanes
		}
	}
	return BuildExecutionPlan(PlanRequest{
		ServiceRelDir:      st.ServiceRelDir,
		Stack:              stack,
		Config:             cfg,
		Entries:            entries,
		BlastRadiusCallers: ExtractCallerFiles(dig.BlastRadius),
		ArchitectLanes:     archLanes,
		Tier:               st.Tier,
	})
}

func mapFromSingleRun(m map[string]int64) map[string][]int64 {
	out := make(map[string][]int64, len(m))
	for k, v := range m {
		if v > 0 {
			out[k] = []int64{v}
		}
	}
	return out
}

func collectContextKeywords(slug, goal string, targetFiles []string) []string {
	kw := []string{slug, goal}
	for _, f := range targetFiles {
		kw = append(kw, filepath.Base(f))
	}
	return kw
}

// buildWikiSuggestion returns a ready-to-save `rtam run wiki add` hint only when a run
// surfaced a notable lesson (caught blocker, breaking waiver, or retry convergence).
// Returns "" on clean trivial green runs so wiki never collects noise.
func buildWikiSuggestion(st *state.RunState) string {
	var reasons []string
	if len(st.AcceptedFindings) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d audit blocker(s)", len(st.AcceptedFindings)))
	}
	if len(st.ApprovedBreakingWaivers) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d breaking waiver(s)", len(st.ApprovedBreakingWaivers)))
	}
	if st.ConvergenceRound > 0 || st.FastGateAttempts > 1 || st.FullGateAttempts > 1 {
		reasons = append(reasons, fmt.Sprintf("convergence=%d retries=%d/%d", st.ConvergenceRound, st.FastGateAttempts, st.FullGateAttempts))
	}
	if len(reasons) == 0 {
		return ""
	}
	var cues []string
	if st.ConvergenceRound >= 2 || st.FastGateAttempts >= 2 {
		cues = append(cues, "high_convergence")
	}
	for _, w := range strings.Split(st.Slug, "-") {
		if len(w) >= 3 {
			cues = append(cues, strings.ToLower(w))
		}
	}
	cueFlag := ""
	if len(cues) > 0 {
		cueFlag = fmt.Sprintf(" --cues %q", strings.Join(normalizeCues(cues), ","))
	}
	runFlag := ""
	if st.RunID != "" {
		runFlag = fmt.Sprintf(" --run-id %q", st.RunID)
	}
	outcome := strings.Join(reasons, ", ")
	return fmt.Sprintf(`rtam run wiki add --topic %q --title %q%s%s --outcome %q --body "Notable run (%s): <summarize root cause and fix>"`,
		st.Slug, "Lesson from "+st.Slug, cueFlag, runFlag, outcome, outcome)
}

func persistGateTimings(store *state.Store, st *state.RunState, snap map[string]int64) {
	if store == nil || st == nil || len(snap) == 0 {
		return
	}
	merged := make(map[string]int64, len(st.GateTimingsMS)+len(snap))
	for k, v := range st.GateTimingsMS {
		merged[k] = v
	}
	for k, v := range snap {
		if v > 0 {
			merged[k] = v
		}
	}
	st.GateTimingsMS = merged
	if _, err := store.AppendEvent("STATE_PATCH", map[string]any{"gate_timings_ms": merged}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: persist gate timings: %v\n", err)
	}
}
