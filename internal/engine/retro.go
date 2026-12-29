package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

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

// RetroReport aggregates historical RTAM run metadata with zero LLM/Docker calls.
type RetroReport struct {
	RepoID                  string           `json:"repo_id"`
	TotalRuns               int              `json:"total_runs"`
	Completed               int              `json:"completed"`
	Escalated               int              `json:"escalated"`
	BreakingWaiversApproved int              `json:"breaking_waivers_approved"`
	TotalFastAttempts       int              `json:"total_fast_attempts"`
	TotalFullAttempts       int              `json:"total_full_attempts"`
	TotalApprovalsGranted   int              `json:"total_approvals_granted"`
	TotalNetLOC             int              `json:"total_net_loc,omitempty"`
	TotalLockfilesChanged   int              `json:"total_lockfiles_changed,omitempty"`
	TopReasons              []ReasonCount    `json:"top_reasons,omitempty"`
	SlowestGates            []GateTimingStat `json:"slowest_gates,omitempty"`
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
	timings := map[string][]int64{}
	for _, name := range names {
		raw, rerr := os.ReadFile(filepath.Join(runsRoot, name, "state.json"))
		if rerr != nil {
			continue
		}
		var st state.RunState
		if json.Unmarshal(raw, &st) != nil {
			continue
		}
		accumulateRetroRun(rep, &st, reasons, timings)
	}
	rep.TopReasons = topReasonsSorted(reasons)
	rep.SlowestGates = topSlowestGates(timings, 5)
	return rep, nil
}

func collectSortedRunNames(entries []os.DirEntry, limit int) []string {
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if limit > 0 && len(names) > limit {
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
