package eval

import "fmt"

// EvalDelta captures recall, false-positive, and latency deltas between two golden eval runs.
type EvalDelta struct {
	RecallDelta        float64 `json:"recall_delta"`
	FalsePositiveDelta float64 `json:"false_positive_delta"`
	Regressed          bool    `json:"regressed"`
	Summary            string  `json:"summary"`
}

// CompareScorecards checks whether current regressed against baseline on recall or false-positive rate.
func CompareScorecards(baseline, current *Scorecard) EvalDelta {
	d := EvalDelta{
		RecallDelta:        current.Recall - baseline.Recall,
		FalsePositiveDelta: current.FalsePositiveRate - baseline.FalsePositiveRate,
	}
	if d.RecallDelta < -1e-9 || d.FalsePositiveDelta > 1e-9 {
		d.Regressed = true
		d.Summary = fmt.Sprintf("EVAL_REGRESSION: recall delta=%+.2f%%, fp delta=%+.2f%%", d.RecallDelta*100, d.FalsePositiveDelta*100)
		return d
	}
	d.Summary = fmt.Sprintf("EVAL_OK: recall delta=%+.2f%%, fp delta=%+.2f%%", d.RecallDelta*100, d.FalsePositiveDelta*100)
	return d
}
