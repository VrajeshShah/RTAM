package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var nonResumableEscalationTokens = []string{
	"ANTI_CHEAT",
	"TAMPER",
	"SECRET_DETECTED",
	"OWNERSHIP_VIOLATION",
	"PROTECTED_PATH",
	"POLICY_TAMPER",
	"SYMLINK_ESCAPE",
	"OUT_OF_SCOPE_EDIT",
	"PROTECTED_FILE_EXPOSED",
	"READONLY_VIOLATION",
	"SUPPRESSION_TOKEN",
	"STATE_LEDGER_CORRUPTED",
	"INTENT_DRIFT",
}

// ConfigDigest computes a stable SHA-256 hex digest of the resolved RepoConfig.
func ConfigDigest(cfg *config.RepoConfig) string {
	if cfg == nil {
		return ""
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isNonResumableEscalation(reason string) bool {
	up := strings.ToUpper(reason)
	for _, tok := range nonResumableEscalationTokens {
		if strings.Contains(up, tok) {
			return true
		}
	}
	return false
}

func (e *Engine) openEscalatedRun(ctx context.Context, runID string) (*state.Store, *state.RunState, func(), error) {
	store, err := state.OpenExistingRunStore(e.Git.RepoRoot, runID)
	if err != nil {
		return nil, nil, nil, err
	}
	unlock, err := store.Lock(false)
	if err != nil {
		return nil, nil, nil, err
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		unlock()
		return nil, nil, nil, err
	}
	if st.BaseSHA == "" {
		unlock()
		return nil, nil, nil, fmt.Errorf("run %s has not been started", runID)
	}
	if st.Status != "ESCALATED" {
		unlock()
		return nil, nil, nil, fmt.Errorf("RUN_NOT_ESCALATED: run %s status is %s (expected ESCALATED)", runID, st.Status)
	}
	headSHA, err := e.Git.RevParse(ctx, "HEAD")
	if err != nil {
		unlock()
		return nil, nil, nil, err
	}
	anc, err := e.Git.IsAncestor(ctx, st.BaseSHA, headSHA)
	if err != nil || !anc {
		unlock()
		return nil, nil, nil, errors.New("BASE_SHA_ANCESTRY_BROKEN: base_sha is no longer an ancestor of HEAD")
	}
	return store, st, unlock, nil
}

// ResumeRun unblocks a non-cheating ESCALATED run without losing impact-map.json, answers.json,
// confirmed intent, or cached passing verify-full gates.
// Autonomous (non-TTY) callers are allowed at most once when config or human waivers changed since
// escalation; interactive TTY callers may pass --reason to resume explicitly.
func (e *Engine) ResumeRun(ctx context.Context, runID, reason, actor string, interactiveTTY bool) (*Response, error) {
	store, st, unlock, err := e.openEscalatedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if isNonResumableEscalation(st.EscalationReason) {
		return nil, fmt.Errorf("RESUME_DENIED_SECURITY: escalation %q cannot be resumed", st.EscalationReason)
	}
	curCfgDigest := ConfigDigest(&e.Loaded.Config)
	curWaivers := len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals)
	reason = strings.TrimSpace(reason)
	if err := checkResumeEligibility(st, curCfgDigest, curWaivers, reason, interactiveTTY); err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "auto-resume after config or waiver change"
	}
	autoCount := st.AutoResumeCount
	if !interactiveTTY {
		autoCount++
	}
	if _, err := store.AppendEvent("RUN_RESUMED", map[string]any{
		"actor":           actor,
		"reason":          reason,
		"interactive_tty": interactiveTTY,
		"prev_escalation": st.EscalationReason,
		"config_changed":  curCfgDigest != st.EscalationConfigDigest,
		"waivers_changed": curWaivers > st.EscalationWaiverCount,
		"resumed_at":      time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	updated, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"status":             "RUNNING",
		"escalation_reason":  "",
		"fast_gate_attempts": 0,
		"full_gate_attempts": 0,
		"auto_resume_count":  autoCount,
	})
	if err != nil {
		return nil, err
	}
	nextStep := "rtam run fast --run-id " + updated.RunID
	if updated.VerifyFast == "GREEN" {
		nextStep = "rtam run full --run-id " + updated.RunID
	}
	return &Response{
		OK: true, RunID: updated.RunID, RunDir: store.RunDir,
		Stage: "resume", Status: "RUNNING", Tier: updated.Tier, NextStep: nextStep,
	}, nil
}

func checkResumeEligibility(st *state.RunState, curCfgDigest string, curWaivers int, reason string, interactiveTTY bool) error {
	if interactiveTTY {
		if reason == "" {
			return errors.New("RESUME_REASON_REQUIRED: non-empty --reason is required")
		}
		return nil
	}
	if st.AutoResumeCount >= 1 {
		return errors.New("AUTO_RESUME_EXHAUSTED: automatic resume already used once for this run; resolve interactively with --reason")
	}
	cfgChanged := curCfgDigest != "" && curCfgDigest != st.EscalationConfigDigest
	waiverChanged := curWaivers > st.EscalationWaiverCount
	if !cfgChanged && !waiverChanged {
		return errors.New("RESUME_REQUIRES_CHANGE: non-interactive resume requires a config change or granted human approval since escalation")
	}
	return nil
}
