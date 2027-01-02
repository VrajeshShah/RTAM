package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

type breakingWaiversCtxKey struct{}

// WithApprovedBreakingWaivers attaches approved breaking waivers to ctx for full-gate evaluation.
func WithApprovedBreakingWaivers(ctx context.Context, waivers []state.BreakingWaiver) context.Context {
	return context.WithValue(ctx, breakingWaiversCtxKey{}, waivers)
}

// ApprovedBreakingWaiversFromContext extracts approved breaking waivers from ctx.
func ApprovedBreakingWaiversFromContext(ctx context.Context) []state.BreakingWaiver {
	if ctx == nil {
		return nil
	}
	w, _ := ctx.Value(breakingWaiversCtxKey{}).([]state.BreakingWaiver)
	return w
}

// BreakingApprovalError signals that verify-full hit breaking SQL/OpenAPI changes
// requiring explicit interactive approval via `rtam run approve`.
type BreakingApprovalError struct {
	Findings []state.BreakingWaiver
}

func (e *BreakingApprovalError) Error() string {
	return fmt.Sprintf("NEEDS_BREAKING_APPROVAL: %d breaking change(s) require interactive approval via `rtam run approve`", len(e.Findings))
}

// ComputeBreakingFingerprint hashes (scope, file_path, normalized summary).
func ComputeBreakingFingerprint(scope, filePath, summary string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + filepath.ToSlash(filePath) + "\x00" + strings.TrimSpace(summary)))
	return hex.EncodeToString(sum[:])[:16]
}

// ComputeFileContentDigest returns the SHA-256 hex digest of a file relative to repoRoot.
func ComputeFileContentDigest(repoRoot, relPath string) string {
	if relPath == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ParseBreakingFindings extracts structured, fingerprinted findings from SQL OPA or oasdiff errors.
func ParseBreakingFindings(repoRoot, openAPIPath string, err error) []state.BreakingWaiver {
	return ParseBreakingFindingsInDir(repoRoot, repoRoot, openAPIPath, err)
}

// ParseBreakingFindingsInDir extracts structured breaking findings using serviceDir as a fallback
// root when openAPIPath is relative to a monorepo subdirectory.
func ParseBreakingFindingsInDir(repoRoot, serviceDir, openAPIPath string, err error) []state.BreakingWaiver {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var out []state.BreakingWaiver
	if strings.Contains(msg, "OPA_POLICY_VIOLATION (sql_migrations)") {
		out = append(out, parseSQLBreakingLines(repoRoot, msg)...)
	}
	if strings.Contains(msg, "OPENAPI_BREAKING_CHANGE") {
		out = append(out, parseOpenAPIBreakingLines(repoRoot, serviceDir, openAPIPath, msg)...)
	}
	return out
}

func parseSQLBreakingLines(repoRoot, msg string) []state.BreakingWaiver {
	var out []state.BreakingWaiver
	for _, line := range strings.Split(msg, "\n") {
		trim := normalizeSQLBreakingLine(line)
		if !strings.Contains(trim, "FAIL") && !strings.Contains(trim, "DROP TABLE") && !strings.Contains(trim, "ALTER COLUMN TYPE") {
			continue
		}
		if !strings.Contains(trim, ".sql") {
			continue
		}
		filePath := extractSQLPath(trim)
		summary := trim
		out = append(out, state.BreakingWaiver{
			Scope:       "sql_migrations",
			FilePath:    filePath,
			Fingerprint: ComputeBreakingFingerprint("sql_migrations", filePath, summary),
			DiffDigest:  ComputeFileContentDigest(repoRoot, filePath),
			Summary:     summary,
		})
	}
	return out
}

func normalizeSQLBreakingLine(line string) string {
	trim := strings.TrimSpace(line)
	if idx := strings.Index(trim, "FAIL -"); idx >= 0 {
		return strings.TrimSpace(trim[idx:])
	}
	trim = strings.TrimPrefix(trim, "contracts:")
	trim = strings.TrimSpace(trim)
	trim = strings.TrimPrefix(trim, "OPA_POLICY_VIOLATION (sql_migrations):")
	return strings.TrimSpace(trim)
}

func extractSQLPath(line string) string {
	for _, tok := range strings.Fields(line) {
		if strings.Contains(tok, ".sql") {
			return strings.TrimSuffix(strings.Trim(tok, "`\"',"), ":")
		}
	}
	return ""
}

func parseOpenAPIBreakingLines(repoRoot, serviceDir, openAPIPath, msg string) []state.BreakingWaiver {
	summary := extractOpenAPIBreakingSummary(msg)
	digest := ComputeFileContentDigest(repoRoot, openAPIPath)
	if digest == "" && serviceDir != "" && serviceDir != repoRoot {
		digest = ComputeFileContentDigest(serviceDir, openAPIPath)
	}
	return []state.BreakingWaiver{{
		Scope:       "contract_diffs",
		FilePath:    openAPIPath,
		Fingerprint: ComputeBreakingFingerprint("contract_diffs", openAPIPath, summary),
		DiffDigest:  digest,
		Summary:     summary,
	}}
}

var joinedLanePrefixes = []string{
	"native_sca:", "sca_licenses:", "arch_fitness:", "perf_deterministic:",
	"integration:", "sql_explain:", "dast:", "event_schemas:", "infra_policy:",
	"OPA_POLICY_VIOLATION (",
}

// extractOpenAPIBreakingSummary strips outer lane wrappers (e.g. "contracts: ") and any
// subsequent joined lane errors so fingerprints match identically in hooks and engine.
func extractOpenAPIBreakingSummary(msg string) string {
	if idx := strings.Index(msg, "OPENAPI_BREAKING_CHANGE"); idx >= 0 {
		msg = msg[idx:]
	}
	var kept []string
	for i, line := range strings.Split(msg, "\n") {
		if i > 0 && hasJoinedLanePrefix(strings.TrimSpace(line)) {
			break
		}
		kept = append(kept, line)
	}
	summary := strings.TrimSpace(strings.Join(kept, "\n"))
	if len(summary) > 300 {
		summary = summary[:300]
	}
	return summary
}

func hasJoinedLanePrefix(trimmed string) bool {
	for _, p := range joinedLanePrefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// WaiverCoversFindings returns true iff every finding matches an approved waiver on
// exact (scope, file_path, fingerprint, diff_digest). Any edit invalidates the waiver.
func WaiverCoversFindings(waivers []state.BreakingWaiver, findings []state.BreakingWaiver) bool {
	if len(findings) == 0 {
		return true
	}
	for _, f := range findings {
		matched := false
		for _, w := range waivers {
			if w.Scope == f.Scope && w.FilePath == f.FilePath &&
				w.Fingerprint == f.Fingerprint && w.DiffDigest == f.DiffDigest &&
				f.DiffDigest != "" && strings.TrimSpace(w.Reason) != "" {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// LoadCommittedWaivers reads optional committed .rtam/breaking-waivers.json from the working tree.
func LoadCommittedWaivers(repoRoot string) []state.BreakingWaiver {
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".rtam", "breaking-waivers.json"))
	if err != nil {
		return nil
	}
	return parseCommittedWaivers(raw)
}

// LoadCommittedWaiversFromRef reads .rtam/breaking-waivers.json strictly from a trusted git ref (e.g. BASE_SHA)
// so pull requests cannot self-waive breaking changes during CI verification.
func LoadCommittedWaiversFromRef(ctx context.Context, g *state.GitClient, ref string) []state.BreakingWaiver {
	if g == nil || strings.TrimSpace(ref) == "" {
		return nil
	}
	raw, err := g.ShowFile(ctx, ref, ".rtam/breaking-waivers.json")
	if err != nil {
		return nil
	}
	return parseCommittedWaivers(raw)
}

func parseCommittedWaivers(raw []byte) []state.BreakingWaiver {
	var doc struct {
		Waivers []state.BreakingWaiver `json:"waivers"`
	}
	if json.Unmarshal(raw, &doc) == nil {
		return doc.Waivers
	}
	return nil
}

// EffectiveBreakingPolicy resolves contracts.breaking_policy: explicit value wins,
// otherwise local mode defaults to "approve" (still blocks until explicit `rtam run approve`)
// and CI mode defaults fail-closed to "deny".
func EffectiveBreakingPolicy(cfg *config.RepoConfig, ciMode bool) string {
	policy := ""
	if cfg != nil {
		policy = strings.ToLower(strings.TrimSpace(cfg.Contracts.BreakingPolicy))
	}
	if policy == "approve" || policy == "deny" {
		return policy
	}
	if ciMode {
		return "deny"
	}
	return "approve"
}

// ApproveBreaking records an interactive human waiver for pending breaking SQL/OpenAPI findings.
// It refuses empty reasons, binds waivers to exact (file_path, fingerprint, diff_digest),
// logs a tamper-evident BREAKING_CHANGE_APPROVED event, and does not burn retry budgets.
func (e *Engine) ApproveBreaking(ctx context.Context, runID, scope, reason, actor string) (*Response, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("BREAKING_REASON_REQUIRED: non-empty --reason is required")
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope != "sql_migrations" && scope != "contract_diffs" && scope != "both" {
		return nil, fmt.Errorf("invalid --scope %q (want sql_migrations|contract_diffs|both)", scope)
	}
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	policy := EffectiveBreakingPolicy(&e.Loaded.Config, e.CIMode)
	if policy != "approve" {
		return nil, fmt.Errorf("BREAKING_POLICY_DENY: contracts.breaking_policy is %q. Set contracts.breaking_policy: \"approve\" in rtam.yaml (or ~/.rtam/projects/<project_id>/config/rtam.yaml) to allow interactive breaking-change waivers, then re-run `rtam run full --run-id %s`", policy, runID)
	}
	if len(st.PendingBreakingFindings) == 0 {
		return nil, errors.New("NO_PENDING_BREAKING_CHANGES: no pending breaking findings awaiting approval (run `rtam run full` first)")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	approvedNow, remainingPending, merged := partitionBreakingWaivers(st.PendingBreakingFindings, st.ApprovedBreakingWaivers, scope, reason, actor, now)
	if len(approvedNow) == 0 {
		return nil, fmt.Errorf("no pending breaking findings match --scope %s", scope)
	}
	pendingApprovals := st.PendingApprovals
	if len(remainingPending) == 0 {
		pendingApprovals = dropPendingByScope(st.PendingApprovals, "breaking")
	}
	if _, err := store.AppendEvent("BREAKING_CHANGE_APPROVED", map[string]any{
		"scope":   scope,
		"reason":  reason,
		"actor":   actor,
		"waivers": approvedNow,
	}); err != nil {
		return nil, err
	}
	updated, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"approved_breaking_waivers": merged,
		"pending_breaking_findings": remainingPending,
		"pending_approvals":         pendingApprovals,
		"status":                    "RUNNING",
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: true, RunID: updated.RunID, RunDir: store.RunDir,
		Stage: "approve", Status: "APPROVED", Tier: updated.Tier,
		NextStep: "rtam run full --run-id " + updated.RunID,
	}, nil
}

func partitionBreakingWaivers(pending, existing []state.BreakingWaiver, scope, reason, actor, now string) (approvedNow, remaining, merged []state.BreakingWaiver) {
	merged = append([]state.BreakingWaiver(nil), existing...)
	for _, f := range pending {
		if scope != "both" && f.Scope != scope {
			remaining = append(remaining, f)
			continue
		}
		w := f
		w.Reason = reason
		w.Actor = actor
		w.ApprovedAt = now
		approvedNow = append(approvedNow, w)
		merged = append(merged, w)
	}
	return approvedNow, remaining, merged
}

func (e *Engine) breakingPolicyDenyHint(ferr error) string {
	if e.CIMode || ferr == nil {
		return ""
	}
	policy := EffectiveBreakingPolicy(&e.Loaded.Config, e.CIMode)
	if policy == "approve" {
		return ""
	}
	findings := ParseBreakingFindingsInDir(e.Git.RepoRoot, e.Loaded.ServiceDir, e.Loaded.Config.Contracts.OpenAPI, ferr)
	if len(findings) == 0 {
		return ""
	}
	return fmt.Sprintf("Hint: contracts.breaking_policy is %q. To allow interactive human waivers via `rtam run approve`, set `contracts.breaking_policy: \"approve\"` in rtam.yaml (or ~/.rtam/projects/<project_id>/config/rtam.yaml) and re-run `rtam run full`.", policy)
}

func formatBreakingFindingsSummary(findings []state.BreakingWaiver) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		fp := f.Fingerprint
		if len(fp) > 12 {
			fp = fp[:12]
		}
		line := strings.TrimSpace(fmt.Sprintf("%s | %s | %s | %s", f.Scope, RedactSecrets(f.FilePath, nil), fp, RedactSecrets(f.Summary, nil)))
		out = append(out, line)
	}
	return out
}

func splitNonContractWarnings(ferr error) []string {
	if ferr == nil {
		return nil
	}
	var out []string
	for _, line := range DistillLogs(ferr.Error(), nil) {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "contracts:") ||
			strings.HasPrefix(trim, "OPENAPI_BREAKING_CHANGE") ||
			strings.HasPrefix(trim, "OPA_POLICY_VIOLATION") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func buildBreakingApprovalCard(repoRoot, runID string, findings []state.BreakingWaiver) (state.ApprovalRequest, []string) {
	files := uniqueFindingFiles(findings)
	digest := ComputePathsDigest(repoRoot, files)
	summary := formatBreakingFindingsSummary(findings)
	aprID := ComputeApprovalID("breaking", digest)
	card := state.ApprovalRequest{
		ApprovalID:       aprID,
		Scope:            "breaking",
		Problem:          fmt.Sprintf("%d breaking SQL/OpenAPI change(s) require explicit waiver.", len(findings)),
		Description:      strings.Join(summary, "\n"),
		ProposedSolution: "Review breaking diffs. Approve this exact digest via `rtam run approve` if intended, or revert.",
		Risk:             "high",
		Digest:           digest,
		Decision: &state.DecisionCard{
			Kind:        "breaking",
			Title:       fmt.Sprintf("Approve breaking contract change(s) (%s)", aprID),
			Summary:     fmt.Sprintf("%d breaking SQL/OpenAPI/event finding(s) detected.", len(findings)),
			WhyNeeded:   "Breaking changes can break existing clients or lose data; explicit waiver is required.",
			Risk:        "high",
			BlastRadius: files,
			Evidence:    summary,
			Options: []state.DecisionOption{
				{
					ID:      "approve",
					Label:   "Approve digest-pinned breaking waiver",
					Pros:    []string{"Unblocks this exact change for the current run."},
					Cons:    []string{"Ships a backward-incompatible contract or schema change."},
					Risk:    "high",
					Command: fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why safe>\"", runID, aprID),
				},
				{
					ID:          "revert",
					Label:       "Use backward-compatible expand-and-contract / revert",
					Pros:        []string{"Preserves N-1 compatibility for existing callers."},
					Cons:        []string{"Requires keeping old field/endpoint during transition."},
					Risk:        "low",
					Recommended: true,
				},
				{
					ID:      "inspect",
					Label:   "Inspect contract/migration diff",
					Pros:    []string{"Confirms exact breaking items before waiving."},
					Cons:    []string{"Adds one extra review command."},
					Risk:    "low",
					Command: "git diff -- " + shellQuotePaths(files),
				},
			},
		},
	}
	return card, summary
}

func (e *Engine) handleBreakingPolicyCheck(store *state.Store, st *state.RunState, mQA *state.ManifestResult, tier int, ferr error, fullCache *state.FullGateCache) (*Response, error) {
	if e.CIMode {
		return nil, nil
	}
	policy := EffectiveBreakingPolicy(&e.Loaded.Config, e.CIMode)
	if policy != "approve" {
		return nil, nil
	}
	findings := ParseBreakingFindingsInDir(e.Git.RepoRoot, e.Loaded.ServiceDir, e.Loaded.Config.Contracts.OpenAPI, ferr)
	if len(findings) == 0 {
		return nil, nil
	}
	if WaiverCoversFindings(st.ApprovedBreakingWaivers, findings) {
		return nil, nil
	}
	card, summary := buildBreakingApprovalCard(e.Git.RepoRoot, st.RunID, findings)
	pending := upsertPendingApproval(dropPendingByScope(st.PendingApprovals, "breaking"), card)
	patch := map[string]any{
		"status":                    "NEEDS_BREAKING_APPROVAL",
		"pending_breaking_findings": findings,
		"pending_approvals":         pending,
	}
	if fullCache != nil {
		patch["full_gate_cache"] = fullCache
	}
	updated, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-full",
		Status: "NEEDS_BREAKING_APPROVAL", Reason: "BREAKING_CHANGE_DETECTED", Tier: tier,
		Attempt: updated.FullGateAttempts, MaxAttempts: 3,
		NextStep:         fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why safe>\"", updated.RunID, card.ApprovalID),
		TreeHash:         mQA.CanonicalHash,
		PendingApprovals: []state.ApprovalRequest{card},
		DistilledErrors:  summary,
		Warnings:         splitNonContractWarnings(ferr),
		Decision:         card.Decision,
	}, nil
}

func uniqueFindingFiles(findings []state.BreakingWaiver) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if f.FilePath != "" && !seen[f.FilePath] {
			seen[f.FilePath] = true
			out = append(out, f.FilePath)
		}
	}
	return out
}

func dropPendingByScope(items []state.ApprovalRequest, scope string) []state.ApprovalRequest {
	var out []state.ApprovalRequest
	for _, it := range items {
		if it.Scope != scope {
			out = append(out, it)
		}
	}
	return out
}
