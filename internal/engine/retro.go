package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// ReasonCount summarizes a repeated escalation or failure reason across runs.
type ReasonCount struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

// GateTimingStat summarizes median and worst observed duration for a single gate across runs.
type GateTimingStat struct {
	Gate  string `json:"gate"`
	Runs  int    `json:"runs"`
	P50MS int64  `json:"p50_ms"`
	MaxMS int64  `json:"max_ms"`
}

// LayerSuggestion maps a recurring failure reason to the exact Harness² layer to patch.
type LayerSuggestion struct {
	Layer  string `json:"layer"` // skill | wiki | gate | audit
	Reason string `json:"reason"`
	Count  int    `json:"count"`
	Target string `json:"target"`
}

// HarnessMetrics summarizes real run outcomes grouped by HarnessDigest (zero LLM tokens).
type HarnessMetrics struct {
	HarnessDigest        string  `json:"harness_digest"`
	Runs                 int     `json:"runs"`
	AvgFastRetries       float64 `json:"avg_fast_retries"`
	AvgConvergenceRounds float64 `json:"avg_convergence_rounds"`
	EscalationRate       float64 `json:"escalation_rate"`
	AvgWallClockMS       int64   `json:"avg_wall_clock_ms"`
}

// RetroReport aggregates historical RTAM run metadata with zero LLM/Docker calls.
type RetroReport struct {
	RepoID                  string            `json:"repo_id"`
	TotalRuns               int               `json:"total_runs"`
	Completed               int               `json:"completed"`
	Escalated               int               `json:"escalated"`
	BreakingWaiversApproved int               `json:"breaking_waivers_approved"`
	TotalFastAttempts       int               `json:"total_fast_attempts"`
	TotalFullAttempts       int               `json:"total_full_attempts"`
	TotalApprovalsGranted   int               `json:"total_approvals_granted"`
	TotalNetLOC             int               `json:"total_net_loc,omitempty"`
	TotalLockfilesChanged   int               `json:"total_lockfiles_changed,omitempty"`
	TopReasons              []ReasonCount     `json:"top_reasons,omitempty"`
	SlowestGates            []GateTimingStat  `json:"slowest_gates,omitempty"`
	StepEstimates           []StepEstimate    `json:"step_estimates,omitempty"`
	LayerSuggestions        []LayerSuggestion `json:"layer_suggestions,omitempty"`
	TuningSuggestions       []string          `json:"tuning_suggestions,omitempty"`
	HarnessComparison       []HarnessMetrics  `json:"harness_comparison,omitempty"`
}

// ComputeHarnessDigest returns a short SHA-256 digest of RTAM version plus embedded skill templates.
func ComputeHarnessDigest(version string) string {
	skillHash, err := EmbeddedSkillHash()
	if err != nil {
		skillHash = ""
	}
	sum := sha256.Sum256([]byte(version + "\x00" + skillHash))
	return hex.EncodeToString(sum[:])[:16]
}

type harnessAccum struct {
	runs        int
	fastRetries int
	convRounds  int
	escalated   int
	wallMS      int64
}

// BuildRetroReport reads state.json from recent runs for repoRoot under ~/.rtam/projects/<project_id>/runs/.
func BuildRetroReport(repoRoot string, limit int) (*RetroReport, error) {
	repoID, projDir, err := config.ProjectDir(context.Background(), repoRoot)
	if err != nil {
		return nil, err
	}
	runsRoot := filepath.Join(projDir, "runs")
	entries, err := os.ReadDir(runsRoot)
	if os.IsNotExist(err) {
		return &RetroReport{RepoID: repoID}, nil
	}
	if err != nil {
		return nil, err
	}
	names := collectSortedRunNames(entries, limit)
	rep := &RetroReport{RepoID: repoID}
	reasons := map[string]int{}
	timeoutCounts := map[string]int{}
	timings := map[string][]int64{}
	byHarness := map[string]*harnessAccum{}
	for _, name := range names {
		runDir := filepath.Join(runsRoot, name)
		raw, rerr := os.ReadFile(filepath.Join(runDir, "state.json"))
		if rerr != nil {
			continue
		}
		var st state.RunState
		if json.Unmarshal(raw, &st) != nil {
			continue
		}
		accumulateRetroRun(rep, &st, reasons, timings)
		accumulateHarnessStats(byHarness, &st)
		accumulateTuningBumpEvents(filepath.Join(runDir, "events.jsonl"), timeoutCounts)
	}
	rep.TopReasons = topReasonsSorted(reasons)
	rep.SlowestGates = topSlowestGates(timings, 5)
	rep.StepEstimates = LoadStepEstimates(context.Background(), repoRoot)
	rep.LayerSuggestions = buildLayerSuggestions(rep.TopReasons)
	rep.TuningSuggestions = buildTuningSuggestions(timeoutCounts)
	rep.HarnessComparison = finalizeHarnessComparison(byHarness)
	return rep, nil
}

func accumulateTuningBumpEvents(eventsPath string, counts map[string]int) {
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, "AUTO_TUNING_BUMPED") {
			continue
		}
		var ev struct {
			EventType string `json:"event_type"`
			Payload   struct {
				Kind string `json:"kind"`
			} `json:"payload"`
		}
		if json.Unmarshal([]byte(line), &ev) == nil && ev.EventType == "AUTO_TUNING_BUMPED" && ev.Payload.Kind != "" {
			counts[ev.Payload.Kind]++
		}
	}
}

func buildTuningSuggestions(counts map[string]int) []string {
	var out []string
	if counts["mutation"] >= 3 {
		out = append(out, "Repeated MUTATION_TIMEOUT (3+ auto-bumps): consider committing a higher mutation.campaign_timeout_seconds to rtam.yaml.")
	}
	if counts["dast"] >= 3 {
		out = append(out, "Repeated DAST_INFRA_ERROR timeout (3+ auto-bumps): consider committing higher dast.scanner_timeout_seconds / dast.scanner_memory to rtam.yaml.")
	}
	return out
}

func accumulateHarnessStats(byHarness map[string]*harnessAccum, st *state.RunState) {
	key := strings.TrimSpace(st.HarnessDigest)
	if key == "" {
		key = "legacy"
	}
	acc, ok := byHarness[key]
	if !ok {
		acc = &harnessAccum{}
		byHarness[key] = acc
	}
	acc.runs++
	acc.fastRetries += st.FastGateAttempts
	acc.convRounds += st.ConvergenceRound
	if st.Status == "ESCALATED" {
		acc.escalated++
	}
	for _, ms := range st.GateTimingsMS {
		if ms > 0 {
			acc.wallMS += ms
		}
	}
}

func finalizeHarnessComparison(byHarness map[string]*harnessAccum) []HarnessMetrics {
	if len(byHarness) == 0 {
		return nil
	}
	out := make([]HarnessMetrics, 0, len(byHarness))
	for k, acc := range byHarness {
		n := float64(acc.runs)
		out = append(out, HarnessMetrics{
			HarnessDigest:        k,
			Runs:                 acc.runs,
			AvgFastRetries:       float64(acc.fastRetries) / n,
			AvgConvergenceRounds: float64(acc.convRounds) / n,
			EscalationRate:       float64(acc.escalated) / n,
			AvgWallClockMS:       acc.wallMS / int64(acc.runs),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HarnessDigest < out[j].HarnessDigest })
	return out
}

func buildLayerSuggestions(reasons []ReasonCount) []LayerSuggestion {
	if len(reasons) == 0 {
		return nil
	}
	out := make([]LayerSuggestion, 0, len(reasons))
	for _, rc := range reasons {
		layer, target := mapReasonToHarnessLayer(rc.Reason)
		out = append(out, LayerSuggestion{Layer: layer, Reason: rc.Reason, Count: rc.Count, Target: target})
	}
	return out
}

func mapReasonToHarnessLayer(reason string) (layer, target string) {
	up := strings.ToUpper(reason)
	switch {
	case strings.Contains(up, "SCHEMA") || strings.Contains(up, "INTENT_ECHO"):
		return "skill", "templates/skills/rtam/steps/01-architect.md"
	case strings.Contains(up, "AUDIT_REGRESSION") || strings.Contains(up, "CONVERGENCE") || strings.Contains(up, "STAGE5"):
		return "wiki", "rtam run wiki add --cues high_convergence"
	case strings.Contains(up, "POLICY") || strings.Contains(up, "PROTECTED") || strings.Contains(up, "SUPPRESSION") || strings.Contains(up, "SECRET") || strings.Contains(up, "SECURITY"):
		return "audit", "templates/skills/rtam/steps/05-security-audit.md"
	case strings.Contains(up, "RETRIES") || strings.Contains(up, "COVERAGE") || strings.Contains(up, "COMPLEXITY"):
		return "gate", "templates/skills/rtam/steps/02-developer.md"
	default:
		return "wiki", "rtam run wiki add"
	}
}

func collectSortedRunNames(entries []os.DirEntry, limit int) []string {
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if limit <= 0 {
		limit = 25
	}
	if len(names) > limit {
		names = names[:limit]
	}
	return names
}

func accumulateRetroRun(rep *RetroReport, st *state.RunState, reasons map[string]int, timings map[string][]int64) {
	rep.TotalRuns++
	rep.TotalFastAttempts += st.FastGateAttempts
	rep.TotalFullAttempts += st.FullGateAttempts
	rep.BreakingWaiversApproved += len(st.ApprovedBreakingWaivers)
	rep.TotalApprovalsGranted += len(st.ApprovedApprovals)
	rep.TotalNetLOC += metricInt(st.QualityMetrics, "net_loc")
	rep.TotalLockfilesChanged += metricInt(st.QualityMetrics, "lockfiles_changed")
	if st.Status == "COMPLETED" {
		rep.Completed++
	}
	if st.Status == "ESCALATED" {
		rep.Escalated++
		if st.EscalationReason != "" {
			reasons[st.EscalationReason]++
		}
	}
	for gate, ms := range st.GateTimingsMS {
		if ms > 0 {
			timings[gate] = append(timings[gate], ms)
		}
	}
}

func topReasonsSorted(reasons map[string]int) []ReasonCount {
	var out []ReasonCount
	for r, c := range reasons {
		out = append(out, ReasonCount{Reason: r, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

func topSlowestGates(timings map[string][]int64, limit int) []GateTimingStat {
	var out []GateTimingStat
	for gate, vals := range timings {
		sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
		out = append(out, GateTimingStat{
			Gate:  gate,
			Runs:  len(vals),
			P50MS: vals[len(vals)/2],
			MaxMS: vals[len(vals)-1],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].P50MS != out[j].P50MS {
			return out[i].P50MS > out[j].P50MS
		}
		return out[i].Gate < out[j].Gate
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func metricInt(m map[string]any, key string) int {
	if len(m) == 0 {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	default:
		return 0
	}
}

func copyQualityMetrics(src map[string]any) map[string]any {
	out := make(map[string]any, len(src)+2)
	for k, v := range src {
		out[k] = v
	}
	return out
}

func countMatchingLockfiles(files, globs []string) int {
	n := 0
	for _, f := range files {
		for _, g := range globs {
			if config.GlobMatch(g, f) {
				n++
				break
			}
		}
	}
	return n
}
