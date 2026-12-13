package gates

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
)

// MutationStatus enumerates normalized differential mutation outcomes.
type MutationStatus string

const (
	MutationPass              MutationStatus = "PASS"
	MutationNoEligibleMutants MutationStatus = "NO_ELIGIBLE_MUTANTS"
	MutationUncovered         MutationStatus = "MUTANTS_UNCOVERED"
	MutationEfficacyFailed    MutationStatus = "EFFICACY_BELOW_THRESHOLD"
	MutationTimeout           MutationStatus = "MUTATION_TIMEOUT"
	MutationParseError        MutationStatus = "MUTATION_PARSE_ERROR"
)

// MutationResult is the stack-agnostic normalized differential mutation result.
type MutationResult struct {
	Killed            int            `json:"killed"`
	Lived             int            `json:"lived"`
	TimedOut          int            `json:"timed_out"`
	NotCovered        int            `json:"not_covered"`
	NotViable         int            `json:"not_viable"`
	EfficacyPct       float64        `json:"efficacy_pct"`
	CoveragePct       float64        `json:"coverage_pct"`
	CampaignTimedOut  bool           `json:"campaign_timed_out"`
	Status            MutationStatus `json:"status"`
	Reason            string         `json:"reason,omitempty"`
}

// EvaluateMutationThresholds computes efficacy_pct, coverage_pct, and enforces thresholds cleanly.
func EvaluateMutationThresholds(res MutationResult, cfg config.MutationConfig) MutationResult {
	if res.CampaignTimedOut {
		if cfg.OnTimeout == "warn" {
			res.Status = MutationPass
			res.Reason = "campaign timed out (permitted via mutation.on_timeout=warn)"
			return res
		}
		res.Status = MutationTimeout
		res.Reason = fmt.Sprintf("mutation campaign exceeded %ds timeout", cfg.CampaignTimeoutSeconds)
		return res
	}

	eligible := res.Killed + res.Lived + res.TimedOut + res.NotCovered
	if eligible == 0 {
		res.EfficacyPct = 100
		res.CoveragePct = 100
		res.Status = MutationNoEligibleMutants
		res.Reason = "no eligible mutants in changed code"
		return res
	}

	covered := res.Killed + res.Lived + res.TimedOut
	res.CoveragePct = (float64(covered) / float64(eligible)) * 100.0
	if covered == 0 {
		res.EfficacyPct = 0
	} else {
		// Standard mutation efficacy: (killed + timed_out) / (killed + lived + timed_out) or killed / eligible.
		// Using killed / eligible ensures uncovered mutants cannot inflate efficacy.
		res.EfficacyPct = (float64(res.Killed) / float64(eligible)) * 100.0
	}

	if res.CoveragePct < cfg.MinMutantCoveragePercent {
		res.Status = MutationUncovered
		res.Reason = fmt.Sprintf("mutant coverage %.1f%% < min %.1f%% (%d uncovered)", res.CoveragePct, cfg.MinMutantCoveragePercent, res.NotCovered)
		return res
	}
	if res.EfficacyPct < cfg.MinEfficacyPercent {
		res.Status = MutationEfficacyFailed
		res.Reason = fmt.Sprintf("mutation efficacy %.1f%% < min %.1f%%", res.EfficacyPct, cfg.MinEfficacyPercent)
		return res
	}

	res.Status = MutationPass
	return res
}

// ParseGremlinsJSON normalizes Go `gremlins` JSON output.
func ParseGremlinsJSON(data []byte, cfg config.MutationConfig) (MutationResult, error) {
	var doc struct {
		Killed     int `json:"killed"`
		Lived      int `json:"lived"`
		TimedOut   int `json:"timed_out"`
		NotCovered int `json:"not_covered"`
		NotViable  int `json:"not_viable"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return MutationResult{Status: MutationParseError, Reason: err.Error()}, fmt.Errorf("MUTATION_PARSE_ERROR: %w", err)
	}
	return EvaluateMutationThresholds(MutationResult{
		Killed:     doc.Killed,
		Lived:      doc.Lived,
		TimedOut:   doc.TimedOut,
		NotCovered: doc.NotCovered,
		NotViable:  doc.NotViable,
	}, cfg), nil
}

// ParseStrykerJSON normalizes Stryker.NET JSON mutation reports.
func ParseStrykerJSON(data []byte, cfg config.MutationConfig) (MutationResult, error) {
	var doc struct {
		Files map[string]struct {
			Mutants []struct {
				Status string `json:"status"`
			} `json:"mutants"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return MutationResult{Status: MutationParseError, Reason: err.Error()}, fmt.Errorf("MUTATION_PARSE_ERROR: %w", err)
	}
	var res MutationResult
	for _, f := range doc.Files {
		for _, m := range f.Mutants {
			switch strings.ToLower(m.Status) {
			case "killed":
				res.Killed++
			case "survived":
				res.Lived++
			case "timeout":
				res.TimedOut++
			case "nocoverage":
				res.NotCovered++
			case "compileerror", "ignored", "skipped":
				res.NotViable++
			}
		}
	}
	return EvaluateMutationThresholds(res, cfg), nil
}

// ParseMutmutJSON normalizes Python `mutmut` JSON summaries or plain-text `mutmut results` output.
func ParseMutmutJSON(data []byte, cfg config.MutationConfig) (MutationResult, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		var doc struct {
			Killed     int `json:"killed"`
			Survived   int `json:"survived"`
			Timeout    int `json:"timeout"`
			NoTests    int `json:"no_tests"`
			Skipped    int `json:"skipped"`
			Suspicious int `json:"suspicious"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return MutationResult{Status: MutationParseError, Reason: err.Error()}, fmt.Errorf("MUTATION_PARSE_ERROR: %w", err)
		}
		return EvaluateMutationThresholds(MutationResult{
			Killed:     doc.Killed,
			Lived:      doc.Survived,
			TimedOut:   doc.Timeout,
			NotCovered: doc.NoTests,
			NotViable:  doc.Skipped + doc.Suspicious,
		}, cfg), nil
	}

	// Parse plain-text mutmut v3 `mutmut results --all true` lines (e.g. `mod.fn__mutmut_1: killed`).
	var res MutationResult
	parsedAny := false
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" || !strings.Contains(l, ":") {
			continue
		}
		parts := strings.SplitN(l, ":", 2)
		status := strings.TrimSpace(parts[1])
		switch status {
		case "killed":
			res.Killed++
			parsedAny = true
		case "survived":
			res.Lived++
			parsedAny = true
		case "timeout":
			res.TimedOut++
			parsedAny = true
		case "no tests", "no_tests", "not checked":
			res.NotCovered++
			parsedAny = true
		case "skipped", "suspicious":
			res.NotViable++
			parsedAny = true
		}
	}
	if !parsedAny {
		return MutationResult{Status: MutationParseError, Reason: "unrecognized mutmut output"}, fmt.Errorf("MUTATION_PARSE_ERROR: unrecognized mutmut output")
	}
	return EvaluateMutationThresholds(res, cfg), nil
}

// ParsePITestXML normalizes Java PITest `mutations.xml` reports.
func ParsePITestXML(data []byte, cfg config.MutationConfig) (MutationResult, error) {
	var doc struct {
		Mutations []struct {
			Status string `xml:"status,attr"`
		} `xml:"mutation"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return MutationResult{Status: MutationParseError, Reason: err.Error()}, fmt.Errorf("MUTATION_PARSE_ERROR: %w", err)
	}
	var res MutationResult
	for _, m := range doc.Mutations {
		switch strings.ToUpper(m.Status) {
		case "KILLED":
			res.Killed++
		case "SURVIVED":
			res.Lived++
		case "TIMED_OUT":
			res.TimedOut++
		case "NO_COVERAGE":
			res.NotCovered++
		default:
			res.NotViable++
		}
	}
	return EvaluateMutationThresholds(res, cfg), nil
}
