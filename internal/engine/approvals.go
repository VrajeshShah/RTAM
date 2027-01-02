package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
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
	for _, norm := range matched {
		if strings.HasPrefix(norm, ".github/workflows/") ||
			norm == ".gitlab-ci.yml" ||
			strings.HasSuffix(norm, "Dockerfile") || strings.Contains(norm, "Dockerfile.") ||
			strings.Contains(norm, "Containerfile") {
			hasPipeline = true
		}
	}
	if hasPipeline {
		return "pipeline", matched
	}
	return "config", matched
}

// shellQuotePath POSIX single-quotes a path argument for copy-paste-safe shell commands.
func shellQuotePath(p string) string {
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func shellQuotePaths(paths []string) string {
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = shellQuotePath(p)
	}
	return strings.Join(quoted, " ")
}

func isOnlyRTAMYAML(matched []string, serviceRelDir string) bool {
	if len(matched) != 1 {
		return false
	}
	norm := filepath.ToSlash(filepath.Clean(matched[0]))
	want := "rtam.yaml"
	if serviceRelDir != "" && serviceRelDir != "." {
		want = filepath.ToSlash(filepath.Clean(filepath.Join(serviceRelDir, "rtam.yaml")))
	}
	return norm == want
}

func hasPathOrToolConfigChange(baseCfg, headCfg *config.RepoConfig) bool {
	return baseCfg.Stack != headCfg.Stack ||
		baseCfg.Service.Type != headCfg.Service.Type ||
		!reflect.DeepEqual(baseCfg.ProtectedPaths, headCfg.ProtectedPaths) ||
		!reflect.DeepEqual(baseCfg.AllowedPaths, headCfg.AllowedPaths) ||
		!reflect.DeepEqual(baseCfg.TestPaths, headCfg.TestPaths) ||
		!reflect.DeepEqual(baseCfg.InfraPaths, headCfg.InfraPaths) ||
		!reflect.DeepEqual(baseCfg.Manifest, headCfg.Manifest) ||
		!reflect.DeepEqual(baseCfg.AntiCheat, headCfg.AntiCheat) ||
		!reflect.DeepEqual(baseCfg.Commands, headCfg.Commands)
}

func hasGatePolicyConfigChange(baseCfg, headCfg *config.RepoConfig) bool {
	return !reflect.DeepEqual(baseCfg.Contracts, headCfg.Contracts) ||
		!reflect.DeepEqual(baseCfg.RiskTriggers, headCfg.RiskTriggers) ||
		!reflect.DeepEqual(baseCfg.Mutation, headCfg.Mutation) ||
		!reflect.DeepEqual(baseCfg.DAST, headCfg.DAST) ||
		!reflect.DeepEqual(baseCfg.GateImages, headCfg.GateImages) ||
		!reflect.DeepEqual(baseCfg.UI, headCfg.UI) ||
		!reflect.DeepEqual(baseCfg.Perf, headCfg.Perf) ||
		baseCfg.Quality.DeadCode.WhitelistPath != headCfg.Quality.DeadCode.WhitelistPath ||
		!reflect.DeepEqual(baseCfg.Quality.Duplication.IgnoreTestPaths, headCfg.Quality.Duplication.IgnoreTestPaths)
}

func hasUncheckedSecurityConfigChange(baseCfg, headCfg *config.RepoConfig) bool {
	return hasPathOrToolConfigChange(baseCfg, headCfg) || hasGatePolicyConfigChange(baseCfg, headCfg)
}

// BuildPolicyApprovalRequest constructs a structured approval card covering every tampered file.
func BuildPolicyApprovalRequest(repoRoot, serviceRelDir string, entries []state.ChangedEntry, reasonErr error) *state.ApprovalRequest {
	return BuildPolicyApprovalRequestWithDiff(repoRoot, serviceRelDir, entries, reasonErr, nil, nil)
}

// BuildPolicyApprovalRequestWithDiff constructs a policy approval card enriched with downgrade analysis when baseCfg and headCfg are available.
func BuildPolicyApprovalRequestWithDiff(repoRoot, serviceRelDir string, entries []state.ChangedEntry, reasonErr error, baseCfg, headCfg *config.RepoConfig) *state.ApprovalRequest {
	scope, matched := ClassifyPolicyPaths(serviceRelDir, entries)
	if scope == "" || len(matched) == 0 {
		return nil
	}
	digest := ComputePathsDigest(repoRoot, matched)
	risk, evidence := classifyPolicyEvidence(scope, serviceRelDir, matched, reasonErr, baseCfg, headCfg)
	problem := fmt.Sprintf("Protected %s file(s) changed: %s", scope, strings.Join(matched, ", "))
	proposed := fmt.Sprintf("Review the diff above. Approve this exact digest via `rtam run approve` if intended, or revert: %s", strings.Join(matched, ", "))
	aprID := ComputeApprovalID(scope, digest)
	card := &state.ApprovalRequest{
		ApprovalID:       aprID,
		Scope:            scope,
		Problem:          problem,
		Description:      strings.Join(evidence, "\n"),
		ProposedSolution: proposed,
		Risk:             risk,
		Digest:           digest,
	}
	quotedPaths := shellQuotePaths(matched)
	card.Decision = &state.DecisionCard{
		Kind:        scope,
		Title:       fmt.Sprintf("Approve %s file change (%s)", scope, aprID),
		Summary:     problem,
		WhyNeeded:   "Protected governance, linter, CI, or harness files require explicit human digest approval.",
		Risk:        risk,
		BlastRadius: matched,
		Evidence:    evidence,
		Options: []state.DecisionOption{
			{
				ID:      "approve",
				Label:   "Approve exact file digest",
				Pros:    []string{"Unblocks the current run without modifying policy defaults."},
				Cons:    []string{"Accepts the changed governance/pipeline file content for this run."},
				Risk:    risk,
				Command: fmt.Sprintf("rtam run approve --approval-id %s --reason \"<why intended>\"", aprID),
			},
			{
				ID:          "revert",
				Label:       "Revert protected file change(s)",
				Pros:        []string{"Keeps existing governance and CI policy intact."},
				Cons:        []string{"Drops the proposed configuration or workflow update."},
				Risk:        "low",
				Recommended: risk == "high",
				Command:     "git checkout -- " + quotedPaths,
			},
			{
				ID:      "inspect",
				Label:   "Inspect unified diff before deciding",
				Pros:    []string{"Verifies exact changed lines before granting approval."},
				Cons:    []string{"Requires one extra command."},
				Risk:    "low",
				Command: "git diff -- " + quotedPaths,
			},
		},
	}
	return card
}

func classifyPolicyEvidence(scope, serviceRelDir string, matched []string, reasonErr error, baseCfg, headCfg *config.RepoConfig) (risk string, evidence []string) {
	if reasonErr != nil && strings.TrimSpace(reasonErr.Error()) != "" {
		evidence = append(evidence, RedactSecrets(strings.TrimSpace(reasonErr.Error()), nil))
	}
	if scope != "config" || !isOnlyRTAMYAML(matched, serviceRelDir) {
		evidence = append(evidence, "Non-rtam.yaml protected or pipeline file(s) changed; manual diff review required.")
		return "high", evidence
	}
	if baseCfg == nil || headCfg == nil {
		return "high", append(evidence, "Base or head rtam.yaml unavailable; manual diff review required.")
	}
	downgrades := config.DetectPolicyDowngrades(baseCfg, headCfg)
	if len(downgrades) > 0 {
		evidence = append(evidence, "Policy downgrade check: weakens one or more gate thresholds:")
		for _, d := range downgrades {
			evidence = append(evidence, "- "+d)
		}
		return "high", evidence
	}
	if hasUncheckedSecurityConfigChange(baseCfg, headCfg) {
		evidence = append(evidence, "Security-relevant config section changed (stack, service.type, paths, commands, contracts, risk_triggers, anti_cheat, mutation, quality, gate_images, ui, perf, or dast); manual diff review required.")
		return "high", evidence
	}
	return "medium", append(evidence, "Policy downgrade check: no gate thresholds or security-relevant rtam.yaml sections weakened.")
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
		if verr := validateBreakingApproval(e.Git.RepoRoot, &e.Loaded.Config, e.CIMode, st.PendingBreakingFindings, card); verr != nil {
			return nil, verr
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

func validateBreakingApproval(repoRoot string, cfg *config.RepoConfig, ciMode bool, pending []state.BreakingWaiver, card state.ApprovalRequest) error {
	policy := EffectiveBreakingPolicy(cfg, ciMode)
	if policy != "approve" {
		return fmt.Errorf("BREAKING_POLICY_DENY: contracts.breaking_policy is %q (set \"approve\" in rtam.yaml to allow breaking-change waivers)", policy)
	}
	if len(pending) == 0 {
		return errors.New("APPROVAL_DIGEST_MISMATCH: no pending breaking findings match this approval card")
	}
	curDigest := ComputePathsDigest(repoRoot, uniqueFindingFiles(pending))
	if curDigest != card.Digest || ComputeApprovalID("breaking", curDigest) != card.ApprovalID {
		return fmt.Errorf("APPROVAL_DIGEST_MISMATCH: pending breaking findings digest (%s) does not match approval card %s (%s)", curDigest, card.ApprovalID, card.Digest)
	}
	return nil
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
	approveCmd := fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why intended>\"", st.RunID, card.ApprovalID)
	if card.Decision != nil {
		for i := range card.Decision.Options {
			if card.Decision.Options[i].ID == "approve" {
				card.Decision.Options[i].Command = approveCmd
			}
		}
	}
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
		NextStep:         approveCmd,
		TreeHash:         mStart.CanonicalHash,
		PendingApprovals: []state.ApprovalRequest{*card},
		DistilledErrors:  []string{card.Problem, card.ProposedSolution},
		Decision:         card.Decision,
	}, nil
}

// CanAutoApproveLocalDeps allows low-risk patch/minor dependency updates without a TTY prompt
// ONLY in local non-CI runs when OSV vulnerability scanning and license checks are both clean.
func CanAutoApproveLocalDeps(ciMode, osvClean, licenseClean, patchOrMinorOnly bool) bool {
	if ciMode {
		return false
	}
	return osvClean && licenseClean && patchOrMinorOnly
}

// SafeTier1Req describes an architect transition evaluated for safe local auto-confirmation.
type SafeTier1Req struct {
	CIMode           bool
	RequestedTier    int
	DetectedTier     int
	ConfiguredTier   int
	AITier           int
	EffectiveTier    int
	TargetTier       int
	TargetCount      int
	HasAmbiguities   bool
	NeedsADR         bool
	HasEcho          bool
	ServiceRelDir    string
	TargetFiles      []string
	ContractsTouched []string
}

var safeTier1DeniedTokens = []string{
	".env", "auth", "jwt", "oauth", "crypto", "payment", "billing", "secret", "token",
	"migration", "schema", "sql", "db/", "openapi", ".proto", "events/", "rtam.yaml",
	"go.mod", "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
	"cargo.lock", "poetry.lock", "uv.lock", "requirements", "packages.lock.json", "pom.xml",
	".github/", ".gitlab-ci", "policies/", ".claude/", ".agents/", ".rtam/", "scripts/verify-",
	"pyproject.toml", "eslint.config", "tsconfig.json",
}

func isSafeTier1Tier(req SafeTier1Req) bool {
	if req.CIMode || req.RequestedTier > 0 || req.DetectedTier > 1 || req.ConfiguredTier > 1 {
		return false
	}
	return req.AITier <= 1 && req.TargetTier <= 1 && req.EffectiveTier == 1
}

func isSafeTier1Path(serviceRelDir, raw string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if norm == "" || strings.HasPrefix(norm, "/") || strings.Contains(norm, "..") {
		return false
	}
	if len(gates.MatchedPolicyTamperFiles(serviceRelDir, []state.ChangedEntry{{Path: norm, Status: "M"}})) > 0 {
		return false
	}
	low := strings.ToLower(norm)
	for _, tok := range safeTier1DeniedTokens {
		if strings.Contains(low, tok) {
			return false
		}
	}
	return true
}

// IsSafeTier1AutoConfirm reports whether an auto-detected Tier 1 run can skip the interactive
// intent-confirmation stop while still persisting a hash-verified intent-confirmation.json.
func IsSafeTier1AutoConfirm(req SafeTier1Req) bool {
	if !isSafeTier1Tier(req) || req.HasAmbiguities || req.NeedsADR || !req.HasEcho {
		return false
	}
	if req.TargetCount <= 0 || req.TargetCount > 5 || len(req.ContractsTouched) > 0 {
		return false
	}
	for _, raw := range req.TargetFiles {
		if !isSafeTier1Path(req.ServiceRelDir, raw) {
			return false
		}
	}
	return true
}

var (
	reGoModDep   = regexp.MustCompile(`^([+-])\s*(?:require\s+)?([A-Za-z0-9._/\-]+)\s+v(\d+)\.(\d+)\.(\d+)(?:\s*//\s*indirect)?\s*$`)
	rePkgJSONDep = regexp.MustCompile(`^([+-])\s*"([^"]+)"\s*:\s*"[\^~]?(\d+)\.(\d+)\.(\d+)"\s*,?\s*$`)
)

// IsDepScanSummaryClean returns true only when scanErr is nil and the scan summary explicitly
// attests both OSV and license checks passed ("osv_ok=true" and "license_ok=true") with no errors.
func IsDepScanSummaryClean(summary string, scanErr error) bool {
	if scanErr != nil {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(summary))
	if low == "" || !strings.Contains(low, "osv_ok=true") || !strings.Contains(low, "license_ok=true") {
		return false
	}
	for _, tok := range []string{"osv_ok=false", "license_ok=false", "cve-", "ghsa-", "vuln", "vulnerabilit", "critical", "high", "denied", "policy_violation", "fail", "error", "warning:"} {
		if strings.Contains(low, tok) {
			return false
		}
	}
	return true
}

func isDiffHeaderOrMeta(line string) bool {
	return strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "@@") ||
		strings.HasPrefix(line, "diff ") || strings.HasPrefix(line, "index ")
}

func areBumpsPatchOrMinor(removed, added map[string][3]int) bool {
	if len(removed) == 0 || len(removed) != len(added) {
		return false
	}
	for name, oldV := range removed {
		newV, ok := added[name]
		if !ok || newV[0] != oldV[0] {
			return false
		}
		// SemVer v0.x allows breaking changes on minor bumps; allow patch-only on v0.x.
		if oldV[0] == 0 && newV[1] != oldV[1] {
			return false
		}
		if newV[1] < oldV[1] || (newV[1] == oldV[1] && newV[2] <= oldV[2]) {
			return false
		}
	}
	return true
}

// IsPatchOrMinorDiffOnly returns true only when diffText contains at least one dependency version
// bump and every changed dependency is strictly a patch or minor upgrade with matching major version
// (rejecting duplicates, v0 minor bumps, downgrades, additions, removals, or unrecognized lines).
func IsPatchOrMinorDiffOnly(diffText string) bool {
	removed := map[string][3]int{}
	added := map[string][3]int{}
	for _, line := range strings.Split(diffText, "\n") {
		if isDiffHeaderOrMeta(line) || (!strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "-")) {
			continue
		}
		if strings.TrimSpace(line[1:]) == "" {
			continue
		}
		sign, name, ver, ok := parseDepVersionLine(line)
		if !ok {
			return false
		}
		target := added
		if sign == "-" {
			target = removed
		}
		if _, dup := target[name]; dup {
			return false
		}
		target[name] = ver
	}
	return areBumpsPatchOrMinor(removed, added)
}

func parseDepVersionLine(line string) (sign, name string, ver [3]int, ok bool) {
	var m []string
	if m = reGoModDep.FindStringSubmatch(line); m == nil {
		m = rePkgJSONDep.FindStringSubmatch(line)
	}
	if m == nil {
		return "", "", ver, false
	}
	maj, e1 := strconv.Atoi(m[3])
	minV, e2 := strconv.Atoi(m[4])
	pat, e3 := strconv.Atoi(m[5])
	if e1 != nil || e2 != nil || e3 != nil {
		return "", "", ver, false
	}
	return m[1], m[2], [3]int{maj, minV, pat}, true
}

func upsertPendingApproval(existing []state.ApprovalRequest, card state.ApprovalRequest) []state.ApprovalRequest {
	for _, item := range existing {
		if item.ApprovalID == card.ApprovalID {
			return existing
		}
	}
	return append(append([]state.ApprovalRequest(nil), existing...), card)
}
