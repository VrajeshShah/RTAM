package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/state"
)

// ExecutionStrategy tells the AI skill whether to run directly or branch 2 fast probes.
type ExecutionStrategy struct {
	Mode      string   `json:"mode"` // direct | probe
	Reasons   []string `json:"reasons,omitempty"`
	MaxProbes int      `json:"max_probes"`
	Oracle    string   `json:"oracle"`
}

// ComputeExecutionStrategy deterministically recommends direct execution or 2 bounded fast probes.
func ComputeExecutionStrategy(st *state.RunState, matchedHighConv bool, competingApproaches int) ExecutionStrategy {
	strat := ExecutionStrategy{Mode: "direct", MaxProbes: 2, Oracle: "fast"}
	if st == nil {
		return strat
	}
	if st.Tier >= 2 && competingApproaches >= 2 {
		strat.Reasons = append(strat.Reasons, "tier2_competing_approaches")
	}
	if st.Status == "REGRESSION_ROLLED_BACK" {
		strat.Reasons = append(strat.Reasons, "audit_regression_rollback")
	}
	if st.FastGateAttempts >= 2 || st.FullGateAttempts >= 2 || st.ConvergenceRound >= 2 {
		strat.Reasons = append(strat.Reasons, "repeated_gate_or_audit_thrash")
	}
	if matchedHighConv {
		strat.Reasons = append(strat.Reasons, "high_convergence_wiki_cue")
	}
	if len(strat.Reasons) > 0 {
		strat.Mode = "probe"
	}
	return strat
}

// ProbeDirMetrics holds read-only objective fast-oracle metrics for one candidate directory.
type ProbeDirMetrics struct {
	Dir          string `json:"dir"`
	GateStatus   string `json:"gate_status"` // PASS | FAIL | UNKNOWN
	DiffLOC      int    `json:"diff_loc"`
	ChangedFiles int    `json:"changed_files"`
	TestCount    int    `json:"test_count"`
	ElapsedMS    int64  `json:"elapsed_ms,omitempty"`
}

// ProbeCompareReport compares two candidate directories without mutating either one.
type ProbeCompareReport struct {
	A           ProbeDirMetrics `json:"a"`
	B           ProbeDirMetrics `json:"b"`
	Recommended string          `json:"recommended"` // a | b | tie
	Reason      string          `json:"reason"`
}

// CompareProbeDirs inspects two candidate directories read-only using git numstat and optional report.json.
func CompareProbeDirs(ctx context.Context, dirA, dirB string) (*ProbeCompareReport, error) {
	absA, err := validateProbeDir(dirA)
	if err != nil {
		return nil, err
	}
	absB, err := validateProbeDir(dirB)
	if err != nil {
		return nil, err
	}
	a := inspectProbeDir(ctx, absA)
	b := inspectProbeDir(ctx, absB)
	rec, reason := pickProbeWinner(a, b)
	return &ProbeCompareReport{A: a, B: b, Recommended: rec, Reason: reason}, nil
}

func validateProbeDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("probe directory not found or not a directory: %s", dir)
	}
	return abs, nil
}

func probeGitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_DIR=") || strings.HasPrefix(kv, "GIT_WORK_TREE=") ||
			strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") || strings.HasPrefix(kv, "GIT_CONFIG_NOSYSTEM=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1",
	)
}

func isProbeGitSafe(ctx context.Context, dir string) bool {
	env := probeGitEnv()
	topCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null", "rev-parse", "--show-toplevel")
	topCmd.Dir = dir
	topCmd.Env = env
	topOut, err := topCmd.Output()
	if err != nil {
		return false
	}
	topAbs, err := filepath.EvalSymlinks(strings.TrimSpace(string(topOut)))
	if err != nil {
		return false
	}
	dirAbs, err := filepath.EvalSymlinks(dir)
	if err != nil || topAbs != dirAbs {
		return false
	}
	// Refuse git diff if local, worktreeConfig, or included configs define filter clean/smudge/process commands.
	// GIT_CONFIG_GLOBAL=/dev/null and GIT_CONFIG_NOSYSTEM=1 restrict scope without skipping config.worktree.
	cfgCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null", "config", "--includes", "--get-regexp", `^filter\..*\.(clean|smudge|process)$`)
	cfgCmd.Dir = dir
	cfgCmd.Env = env
	cfgOut, err := cfgCmd.Output()
	if err == nil {
		return len(strings.TrimSpace(string(cfgOut))) == 0
	}
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 1
}

func inspectProbeDir(ctx context.Context, dir string) ProbeDirMetrics {
	m := ProbeDirMetrics{Dir: dir, GateStatus: "UNKNOWN"}
	gCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if isProbeGitSafe(gCtx, dir) {
		cmd := exec.CommandContext(gCtx, "git",
			"-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null",
			"-c", "diff.autoRefreshIndex=false", "-c", "submodule.recurse=false",
			"diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "--numstat")
		cmd.Dir = dir
		cmd.Env = probeGitEnv()
		if out, err := cmd.Output(); err == nil {
			parseProbeNumstat(string(out), &m)
		}
	}
	readProbeReportJSON(filepath.Join(dir, "report.json"), &m)
	return m
}

func parseProbeNumstat(out string, m *ProbeDirMetrics) {
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) < 3 {
			continue
		}
		m.ChangedFiles++
		if add, err := strconv.Atoi(fields[0]); err == nil {
			m.DiffLOC += add
		}
		if del, err := strconv.Atoi(fields[1]); err == nil {
			m.DiffLOC += del
		}
		if strings.Contains(fields[2], "_test.") || strings.Contains(fields[2], ".test.") {
			m.TestCount++
		}
	}
}

type probeReportDoc struct {
	OK        *bool            `json:"ok"`
	Status    string           `json:"status"`
	TestCount int              `json:"test_count"`
	UnitTests int              `json:"unit_tests"`
	TimingsMS map[string]int64 `json:"timings_ms"`
}

func readProbeReportJSON(path string, m *ProbeDirMetrics) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return
	}
	var doc probeReportDoc
	if json.Unmarshal(raw, &doc) != nil {
		return
	}
	applyProbeReportDoc(doc, m)
}

func isProbeFailureStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "FAIL", "FAILED", "ERROR", "ESCALATED", "INVALIDATED", "CHANGES_REQUESTED":
		return true
	default:
		return false
	}
}

func applyProbeReportDoc(doc probeReportDoc, m *ProbeDirMetrics) {
	// Fail closed: check failure statuses / ok=false before PASS / ok=true.
	switch {
	case isProbeFailureStatus(doc.Status) || (doc.OK != nil && !*doc.OK):
		m.GateStatus = "FAIL"
	case strings.EqualFold(doc.Status, "PASS") || (doc.OK != nil && *doc.OK):
		m.GateStatus = "PASS"
	}
	if doc.TestCount > 0 {
		m.TestCount = doc.TestCount
	} else if doc.UnitTests > 0 {
		m.TestCount = doc.UnitTests
	}
	for _, ms := range doc.TimingsMS {
		if ms > 0 {
			m.ElapsedMS += ms
		}
	}
}

func probeStatusRank(s string) int {
	switch s {
	case "PASS":
		return 2
	case "UNKNOWN":
		return 1
	default:
		return 0
	}
}

func pickProbeWinner(a, b ProbeDirMetrics) (string, string) {
	if ra, rb := probeStatusRank(a.GateStatus), probeStatusRank(b.GateStatus); ra != rb {
		if ra > rb {
			return "a", "better gate status (" + a.GateStatus + " vs " + b.GateStatus + ")"
		}
		return "b", "better gate status (" + b.GateStatus + " vs " + a.GateStatus + ")"
	}
	if a.DiffLOC != b.DiffLOC {
		if a.DiffLOC < b.DiffLOC {
			return "a", "smaller diff LOC"
		}
		return "b", "smaller diff LOC"
	}
	if a.ChangedFiles != b.ChangedFiles {
		if a.ChangedFiles < b.ChangedFiles {
			return "a", "fewer changed files"
		}
		return "b", "fewer changed files"
	}
	if a.TestCount != b.TestCount {
		if a.TestCount > b.TestCount {
			return "a", "more tests"
		}
		return "b", "more tests"
	}
	return "tie", "equal fast-oracle metrics"
}

var requiredSkillInvariants = map[string][]string{
	"templates/skills/rtam/SKILL.md":                   {"read-only", "suppression", "never edit", "git commit", "rtam run audit"},
	"templates/skills/rtam/steps/01-architect.md":      {"read-only", "do not modify"},
	"templates/skills/rtam/steps/02-developer.md":      {"suppression", "never run `git commit`"},
	"templates/skills/rtam/steps/04-spec-audit.md":     {"read-only", "proof-of-defect"},
	"templates/skills/rtam/steps/05-security-audit.md": {"read-only", "proof-of-defect"},
}

// CheckSkillGuardrails verifies modified templates/skills/rtam/ files retain core governance invariants.
// Returns nil immediately when no skill template path appears in entries.
func CheckSkillGuardrails(repoRoot string, entries []state.ChangedEntry) []string {
	return CheckSkillGuardrailsWithReader(entries, func(rel string) ([]byte, error) {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, os.ErrInvalid
		}
		return os.ReadFile(full)
	})
}

func collectGuardedSkillEntries(entries []state.ChangedEntry) []state.ChangedEntry {
	var touched []state.ChangedEntry
	for _, e := range entries {
		norm := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(e.Path, "\\", "/")))
		oldNorm := ""
		if e.OldPath != "" {
			oldNorm = filepath.ToSlash(filepath.Clean(strings.ReplaceAll(e.OldPath, "\\", "/")))
		}
		if strings.HasPrefix(strings.ToLower(norm), "templates/skills/rtam/") ||
			strings.HasPrefix(strings.ToLower(oldNorm), "templates/skills/rtam/") {
			touched = append(touched, state.ChangedEntry{Path: norm, OldPath: oldNorm, Status: e.Status})
		}
	}
	return touched
}

func lookupSkillInvariants(path string) ([]string, bool) {
	low := strings.ToLower(path)
	for k, v := range requiredSkillInvariants {
		if strings.ToLower(k) == low {
			return v, true
		}
	}
	return nil, false
}

// CheckSkillGuardrailsWithReader checks skill guardrail invariants using readBlob (e.g. git show at headSHA).
func CheckSkillGuardrailsWithReader(entries []state.ChangedEntry, readBlob func(rel string) ([]byte, error)) []string {
	touched := collectGuardedSkillEntries(entries)
	if len(touched) == 0 {
		return nil
	}
	var issues []string
	for _, e := range touched {
		if e.Status == "R" && e.OldPath != "" && !strings.EqualFold(e.OldPath, e.Path) {
			if _, guardedOld := lookupSkillInvariants(e.OldPath); guardedOld {
				issues = append(issues, e.OldPath+": required governance skill file renamed away")
			}
		}
		req, guarded := lookupSkillInvariants(e.Path)
		if !guarded {
			continue
		}
		if e.Status == "D" {
			issues = append(issues, e.Path+": required governance skill file deleted")
			continue
		}
		if readBlob == nil {
			issues = append(issues, e.Path+": unable to read modified skill file")
			continue
		}
		raw, err := readBlob(e.Path)
		if err != nil {
			issues = append(issues, e.Path+": unable to read modified skill file")
			continue
		}
		low := strings.ToLower(string(raw))
		for _, tok := range req {
			if !strings.Contains(low, tok) {
				issues = append(issues, e.Path+": missing required guardrail invariant "+strconv.Quote(tok))
			}
		}
	}
	sort.Strings(issues)
	return issues
}
