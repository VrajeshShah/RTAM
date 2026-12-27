package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	"github.com/rtam-dev/rtam/internal/state"
)

// ReasonCount summarizes a repeated escalation or failure reason across runs.
type ReasonCount struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

// RetroReport aggregates historical RTAM run metadata with zero LLM/Docker calls.
type RetroReport struct {
	RepoID                  string        `json:"repo_id"`
	TotalRuns               int           `json:"total_runs"`
	Completed               int           `json:"completed"`
	Escalated               int           `json:"escalated"`
	BreakingWaiversApproved int           `json:"breaking_waivers_approved"`
	TotalFastAttempts       int           `json:"total_fast_attempts"`
	TotalFullAttempts       int           `json:"total_full_attempts"`
	TopReasons              []ReasonCount `json:"top_reasons,omitempty"`
}

// BuildRetroReport reads state.json from recent runs for repoRoot under ~/.rtam/runs/<repo_id>/.
func BuildRetroReport(repoRoot string, limit int) (*RetroReport, error) {
	home, err := state.RTAMHome()
	if err != nil {
		return nil, err
	}
	repoID := state.ComputeRepoID(repoRoot)
	runsRoot := filepath.Join(home, "runs", repoID)
	entries, err := os.ReadDir(runsRoot)
	if os.IsNotExist(err) {
		return &RetroReport{RepoID: repoID}, nil
	}
	if err != nil {
		return nil, err
	}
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
	rep := &RetroReport{RepoID: repoID}
	reasons := map[string]int{}
	for _, name := range names {
		raw, rerr := os.ReadFile(filepath.Join(runsRoot, name, "state.json"))
		if rerr != nil {
			continue
		}
		var st state.RunState
		if json.Unmarshal(raw, &st) != nil {
			continue
		}
		rep.TotalRuns++
		rep.TotalFastAttempts += st.FastGateAttempts
		rep.TotalFullAttempts += st.FullGateAttempts
		rep.BreakingWaiversApproved += len(st.ApprovedBreakingWaivers)
		if st.Status == "COMPLETED" {
			rep.Completed++
		}
		if st.Status == "ESCALATED" {
			rep.Escalated++
			if st.EscalationReason != "" {
				reasons[st.EscalationReason]++
			}
		}
	}
	for r, c := range reasons {
		rep.TopReasons = append(rep.TopReasons, ReasonCount{Reason: r, Count: c})
	}
	sort.Slice(rep.TopReasons, func(i, j int) bool {
		if rep.TopReasons[i].Count != rep.TopReasons[j].Count {
			return rep.TopReasons[i].Count > rep.TopReasons[j].Count
		}
		return rep.TopReasons[i].Reason < rep.TopReasons[j].Reason
	})
	return rep, nil
}
