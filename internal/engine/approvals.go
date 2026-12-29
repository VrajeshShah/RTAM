package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

// ComputeApprovalID returns a short, stable ID derived from scope and digest.
func ComputeApprovalID(scope, digest string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + digest))
	return "apr-" + hex.EncodeToString(sum[:])[:6]
}

// ComputePathsDigest hashes the exact content of the given repo-relative paths.
func ComputePathsDigest(repoRoot string, paths []string) string {
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, rel := range sorted {
		h.Write([]byte(filepath.ToSlash(rel) + "\x00"))
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			h.Write([]byte("<deleted>\x00"))
			continue
		}
		h.Write(raw)
		h.Write([]byte("\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// IsApprovalCovered checks whether approved contains an entry matching exact scope and digest.
func IsApprovalCovered(approved []state.ApprovalRequest, scope, digest string) bool {
	if digest == "" {
		return false
	}
	for _, a := range approved {
		if a.Scope == scope && a.Digest == digest && strings.TrimSpace(a.Reason) != "" {
			return true
		}
	}
	return false
}

// ClassifyPolicyPaths separates ALL protected policy/linter/harness file changes returned by
// gates.MatchedPolicyTamperFiles into pipeline vs config approval requests so no changed file
// can hide behind a benign rtam.yaml edit.
func ClassifyPolicyPaths(serviceRelDir string, entries []state.ChangedEntry) (scope string, matched []string) {
	matched = gates.MatchedPolicyTamperFiles(serviceRelDir, entries)
	if len(matched) == 0 {
		return "", nil
	}
	sort.Strings(matched)
	hasPipeline := false
	hasConfig := false
	for _, norm := range matched {
		if strings.HasPrefix(norm, ".github/workflows/") ||
			norm == ".gitlab-ci.yml" ||
			strings.HasSuffix(norm, "Dockerfile") || strings.Contains(norm, "Dockerfile.") ||
			strings.Contains(norm, "Containerfile") {
			hasPipeline = true
		} else {
			hasConfig = true
		}
	}
	if hasPipeline && !hasConfig {
		return "pipeline", matched
	}
	return "config", matched
}

// BuildPolicyApprovalRequest constructs a structured approval card covering every tampered file.
func BuildPolicyApprovalRequest(repoRoot, serviceRelDir string, entries []state.ChangedEntry, reasonErr error) *state.ApprovalRequest {
	scope, matched := ClassifyPolicyPaths(serviceRelDir, entries)
	if scope == "" || len(matched) == 0 {
		return nil
	}
	digest := ComputePathsDigest(repoRoot, matched)
	return &state.ApprovalRequest{
		ApprovalID:       ComputeApprovalID(scope, digest),
		Scope:            scope,
		Problem:          fmt.Sprintf("Protected %s file(s) changed: %s", scope, strings.Join(matched, ", ")),
		Description:      reasonErr.Error(),
		ProposedSolution: fmt.Sprintf("Review the diff above. Approve this exact digest via `rtam run approve` if intended, or revert: %s", strings.Join(matched, ", ")),
		Risk:             "high",
		Digest:           digest,
	}
}

// ApproveUnified grants a TTY-verified human approval for one pending approval card
// (scopes: deps | breaking | pipeline | config), logs APPROVAL_GRANTED, and never burns retries.
func (e *Engine) ApproveUnified(ctx context.Context, runID, approvalID, reason, actor string) (*Response, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("APPROVAL_REASON_REQUIRED: non-empty --reason is required")
	}
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	idx := findPendingApprovalIdx(st.PendingApprovals, approvalID)
	if idx < 0 {
		return nil, fmt.Errorf("APPROVAL_NOT_FOUND: %q is not in pending_approvals", approvalID)
	}
	card := st.PendingApprovals[idx]
	if card.Scope == "breaking" {
		policy := strings.ToLower(strings.TrimSpace(e.Loaded.Config.Contracts.BreakingPolicy))
		if policy != "approve" {
			if policy == "" {
				policy = "deny"
			}
			return nil, fmt.Errorf("BREAKING_POLICY_DENY: contracts.breaking_policy is %q (set \"approve\" in rtam.yaml to allow breaking-change waivers)", policy)
		}
	}
	card.Reason = reason
	card.Actor = actor
	card.ApprovedAt = time.Now().UTC().Format(time.RFC3339)

	remaining := append(append([]state.ApprovalRequest(nil), st.PendingApprovals[:idx]...), st.PendingApprovals[idx+1:]...)
	approved := append(append([]state.ApprovalRequest(nil), st.ApprovedApprovals...), card)
	nextStatus := "RUNNING"
	if len(remaining) > 0 {
		nextStatus = st.Status
	}
	patch := map[string]any{
		"pending_approvals":  remaining,
		"approved_approvals": approved,
		"status":             nextStatus,
	}
	if card.Scope == "deps" {
		patch["approved_lockfile_digest"] = card.Digest
	}
	if card.Scope == "breaking" && len(st.PendingBreakingFindings) > 0 {
		waivers := append([]state.BreakingWaiver(nil), st.ApprovedBreakingWaivers...)
		for _, f := range st.PendingBreakingFindings {
			f.Reason = reason
			f.Actor = actor
			f.ApprovedAt = card.ApprovedAt
			waivers = append(waivers, f)
		}
		patch["approved_breaking_waivers"] = waivers
		patch["pending_breaking_findings"] = []state.BreakingWaiver{}
	}
	if _, err := store.AppendEvent("APPROVAL_GRANTED", card); err != nil {
		return nil, err
	}
	updated, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	nextStep := "rtam run fast --run-id " + updated.RunID
	if card.Scope == "breaking" {
		nextStep = "rtam run full --run-id " + updated.RunID
	}
	return &Response{
		OK: true, RunID: updated.RunID, RunDir: store.RunDir,
		Stage: "approve", Status: "APPROVED", Tier: updated.Tier,
		NextStep: nextStep,
	}, nil
}

func findPendingApprovalIdx(pending []state.ApprovalRequest, id string) int {
	for i, p := range pending {
		if p.ApprovalID == id {
			return i
		}
	}
	return -1
}

func (e *Engine) pauseForPolicyApproval(store *state.Store, st *state.RunState, mStart *state.ManifestResult, tier int, card *state.ApprovalRequest) (*Response, error) {
	pending := upsertPendingApproval(st.PendingApprovals, *card)
	updated, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"status":            "NEEDS_APPROVAL",
		"pending_approvals": pending,
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir,
		Stage: "verify-fast", Status: "NEEDS_APPROVAL", Reason: "APPROVAL_REQUIRED_" + strings.ToUpper(card.Scope),
		Tier: tier, Attempt: updated.FastGateAttempts, MaxAttempts: 3,
		NextStep:         fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why intended>\"", updated.RunID, card.ApprovalID),
		TreeHash:         mStart.CanonicalHash,
		PendingApprovals: []state.ApprovalRequest{*card},
		DistilledErrors:  []string{card.Problem, card.ProposedSolution},
	}, nil
}

func upsertPendingApproval(existing []state.ApprovalRequest, card state.ApprovalRequest) []state.ApprovalRequest {
	for _, item := range existing {
		if item.ApprovalID == card.ApprovalID {
			return existing
		}
	}
	return append(append([]state.ApprovalRequest(nil), existing...), card)
}
