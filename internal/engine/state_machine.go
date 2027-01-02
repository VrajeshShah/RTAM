package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

// RTAMVersion is injected at build time via -ldflags from the git tag (defaults to "dev" for unversioned builds).
var RTAMVersion = "dev"

// IntentEcho mirrors impact-map.schema.json intent_echo for direct embedding in Response JSON.
type IntentEcho struct {
	Goal             string   `json:"goal"`
	InScope          []string `json:"in_scope"`
	OutOfScope       []string `json:"out_of_scope"`
	UserFlows        []string `json:"user_flows,omitempty"`
	AffectedSurfaces []string `json:"affected_surfaces,omitempty"`
	Assumptions      []string `json:"assumptions,omitempty"`
}

// BlockingAmbiguity mirrors impact-map.schema.json blocking_ambiguities items with optional trade-offs.
type BlockingAmbiguity struct {
	ID                  string   `json:"id"`
	Question            string   `json:"question"`
	Options             []string `json:"options,omitempty"`
	Recommended         string   `json:"recommended,omitempty"`
	Pros                []string `json:"pros,omitempty"`
	Cons                []string `json:"cons,omitempty"`
	DefaultIfUnanswered string   `json:"default_if_unanswered,omitempty"`
}

// Response is the uniform --json envelope returned by all RTAM workflow commands.
type Response struct {
	OK                  bool                         `json:"ok"`
	RunID               string                       `json:"run_id"`
	RunDir              string                       `json:"run_dir,omitempty"`
	Stage               string                       `json:"stage"`
	Status              string                       `json:"status"`
	Reason              string                       `json:"reason,omitempty"`
	Tier                int                          `json:"tier"`
	Attempt             int                          `json:"attempt"`
	MaxAttempts         int                          `json:"max_attempts"`
	NeedsQARerun        bool                         `json:"needs_qa_rerun"`
	NextStep            string                       `json:"next_step,omitempty"`
	TreeHash            string                       `json:"tree_hash,omitempty"`
	EvidenceFile        string                       `json:"evidence_file,omitempty"`
	VerifiedFiles       []string                     `json:"verified_files,omitempty"`
	DistilledErrors     []string                     `json:"distilled_errors,omitempty"`
	Blockers            []state.FingerprintedFinding `json:"blockers,omitempty"`
	NITs                []state.FingerprintedFinding `json:"nits,omitempty"`
	PendingInputFile    string                       `json:"pending_input_file,omitempty"`
	LockfileDigest      string                       `json:"lockfile_digest,omitempty"`
	TimingsMS           map[string]int64             `json:"timings_ms,omitempty"`
	Capabilities        map[string]bool              `json:"capabilities,omitempty"`
	ActiveGates         []string                     `json:"active_gates,omitempty"`
	SkippedGates        []string                     `json:"skipped_gates,omitempty"`
	Warnings            []string                     `json:"warnings,omitempty"`
	WikiSuggestion      string                       `json:"wiki_suggestion,omitempty"`
	PendingApprovals    []state.ApprovalRequest      `json:"pending_approvals,omitempty"`
	Decision            *state.DecisionCard          `json:"decision,omitempty"`
	IntentEcho          *IntentEcho                  `json:"intent_echo,omitempty"`
	BlockingAmbiguities []BlockingAmbiguity          `json:"blocking_ambiguities,omitempty"`
	ExecutionStrategy   *ExecutionStrategy           `json:"execution_strategy,omitempty"`
	StepEstimates       []StepEstimate               `json:"step_estimates,omitempty"`
	ModelHint           *ModelHint                   `json:"model_hint,omitempty"`
	ExecutionPlan       *ExecutionPlan               `json:"execution_plan,omitempty"`
}

// StartOptions configures Stage 0 `rtam start`.
type StartOptions struct {
	Slug                  string
	RequestedTier         int
	HasRequestedTier      bool
	Keywords              []string
	AllowPaths            []string
	AllowPolicyChange     bool
	AllowDirtyBaseline    bool
	AllowBaselineFailures bool
	PreApproved           bool
	BaselineUnitTests     int
}

// Engine executes deterministic state-machine transitions over a repository and RunStore.
type Engine struct {
	Git    *state.GitClient
	Loaded *config.LoadedConfig
	Hooks  gates.GateHooks
	CIMode bool
}

// Start executes Stage 0 (read-only baseline on the developer's current checkout).
func (e *Engine) Start(ctx context.Context, opts StartOptions) (*Response, error) {
	if strings.TrimSpace(opts.Slug) == "" {
		return nil, errors.New("--slug is required")
	}
	baseSHA, err := e.Git.RevParse(ctx, "HEAD")
	if err != nil {
		return nil, err
	}
	allowedRepoGlobs := config.ResolveAllowedRepoGlobs(e.Loaded.ServiceRelDir, e.Loaded.Config.AllowedPaths, opts.AllowPaths)
	dirtyManifest, baselineTests, err := e.prepareBaseline(ctx, baseSHA, allowedRepoGlobs, opts)
	if err != nil {
		return nil, err
	}
	return e.createInitialRun(ctx, baseSHA, dirtyManifest, baselineTests, allowedRepoGlobs, opts)
}

func (e *Engine) prepareBaseline(ctx context.Context, baseSHA string, allowedRepoGlobs []string, opts StartOptions) (string, int, error) {
	statusEntries, err := e.Git.StatusPorcelain(ctx)
	if err != nil {
		return "", 0, err
	}
	if len(statusEntries) > 0 && !opts.AllowDirtyBaseline {
		return "", 0, errors.New("DIRTY_BASELINE: working tree has uncommitted changes (commit/stash or pass --allow-dirty-baseline)")
	}
	var dirtyManifest string
	if len(statusEntries) > 0 {
		m, merr := state.BuildSourceManifest(ctx, state.ManifestReq{
			Git: e.Git, ServiceRelDir: e.Loaded.ServiceRelDir, BaseSHA: baseSHA,
			AllowedRepoGlobs: allowedRepoGlobs, ProtectedPaths: e.Loaded.Config.ProtectedPaths,
			ExcludedBuildDirs: e.Loaded.Config.Manifest.ExcludedBuildDirs,
		})
		if merr != nil {
			return "", 0, merr
		}
		dirtyManifest = m.CanonicalHash
	}
	baselineTests, err := e.measureBaselineTests(ctx, opts.BaselineUnitTests, opts.AllowBaselineFailures)
	if err != nil {
		return "", 0, err
	}
	return dirtyManifest, baselineTests, nil
}

func (e *Engine) measureBaselineTests(ctx context.Context, provided int, allowFailures bool) (int, error) {
	baselineTests := provided
	if baselineTests <= 0 && e.Hooks.RunFastStackGates != nil {
		tmpDir, err := state.MkdirTemp("rtam-baseline-*")
		if err == nil {
			defer func() { _ = os.RemoveAll(tmpDir) }()
			n, gerr := e.Hooks.RunFastStackGates(gates.WithUnitCountOnly(ctx), e.Loaded.ServiceDir, tmpDir, &e.Loaded.Config)
			if gerr != nil && !allowFailures {
				return 0, fmt.Errorf("BASE_BRANCH_BROKEN: %w", gerr)
			}
			baselineTests = n
		}
	}
	if baselineTests <= 0 {
		return 0, errors.New("BASELINE_PARSE_ZERO: baseline unit test count must be > 0")
	}
	return baselineTests, nil
}

func (e *Engine) createInitialRun(ctx context.Context, baseSHA, dirtyManifest string, baselineTests int, allowedRepoGlobs []string, opts StartOptions) (*Response, error) {
	runID := newRunID()
	store, err := state.OpenRunStore(e.Git.RepoRoot, runID)
	if err != nil {
		return nil, err
	}
	unlock, err := store.Lock(false)
	if err != nil {
		return nil, err
	}
	defer unlock()

	provTier := classifier.ClassifyProvisional(opts.Slug, opts.Keywords, &e.Loaded.Config)
	reqTier := 0
	if opts.HasRequestedTier {
		reqTier = opts.RequestedTier
	}
	effectiveTier := classifier.EffectiveTier(provTier, 0, reqTier, 0)
	protDigest, err := state.BuildProtectedInputsManifest(e.Git.RepoRoot, e.Loaded.ServiceRelDir, e.Loaded.Config.ProtectedPaths)
	if err != nil {
		return nil, err
	}
	policyDigest, err := state.ComputePolicyManifestDigest(ctx, e.Git, e.Loaded.ServiceRelDir)
	if err != nil {
		return nil, err
	}
	caps := gates.DetectRepoCapabilities(e.Git.RepoRoot, e.Loaded.ServiceRelDir, &e.Loaded.Config)
	intentConfirmedBy := ""
	if opts.PreApproved {
		intentConfirmedBy = "pre_approved"
	}
	initState := map[string]any{
		"schema_version": 1, "run_id": runID, "repo_id": store.RepoID, "base_sha": baseSHA,
		"service_rel_dir": e.Loaded.ServiceRelDir, "slug": sanitizeSlug(opts.Slug),
		"status": "RUNNING", "tier": effectiveTier, "requested_tier": reqTier,
		"detected_tier": provTier, "configured_tier": 0, "ai_tier": 0,
		"architect": "PENDING", "verify_fast": "PENDING", "verify_full": "PENDING", "audit": "PENDING",
		"qa_edits_allowed": false, "needs_qa_rerun": false,
		"allow_policy_change": opts.AllowPolicyChange, "allow_dirty_baseline": opts.AllowDirtyBaseline,
		"baseline_unit_tests": baselineTests, "allowed_paths": allowedRepoGlobs,
		"harness_digest":  ComputeHarnessDigest(RTAMVersion),
		"protected_paths": e.Loaded.Config.ProtectedPaths, "policy_manifest_digest": policyDigest,
		"protected_inputs_manifest": protDigest, "dirty_baseline_manifest": dirtyManifest,
		"gate_results": map[string]string{}, "quality_metrics": map[string]any{},
		"capabilities": caps.AsMap(), "intent_confirmed": opts.PreApproved, "intent_confirmed_by": intentConfirmedBy,
	}
	st, err := store.AppendEvent("RUN_STARTED", initState)
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "start",
		Status: "READY", Tier: st.Tier, Attempt: 1, MaxAttempts: 1, NextStep: "steps/01-architect.md",
		Capabilities: caps.AsMap(), StepEstimates: LoadStepEstimates(ctx, e.Git.RepoRoot),
		ModelHint: modelHintForState("architect", st, nil),
	}, nil
}

// CheckArchitect executes Stage 1 validation (`impact-map.json`, zero edits, tier floor update).
func (e *Engine) CheckArchitect(ctx context.Context, runID string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	curManifest, err := e.buildCurrentManifest(ctx, st)
	if err != nil {
		return nil, err
	}
	expectedHash := st.DirtyBaselineManifest
	if expectedHash == "" {
		expectedHash = state.EmptyManifestHash()
	}
	if curManifest.CanonicalHash != expectedHash {
		return nil, CheckReadOnlyStage("architect", curManifest.CanonicalHash, expectedHash, curManifest.Entries)
	}
	raw, err := store.ReadRunFile("impact-map.json")
	if err != nil {
		return nil, fmt.Errorf("read impact-map.json: %w", err)
	}
	if verr := config.ValidateJSON("impact-map.schema.json", raw); verr != nil {
		return e.recordSchemaRetry(store, st, "check-architect", "steps/01-architect.md", verr)
	}
	return e.finalizeArchitectSuccess(store, st, raw)
}

func escalationNextStep(runDir, runID, reason string) string {
	ledgerPath := filepath.Join(runDir, "ledger.md")
	if isNonResumableEscalation(reason) {
		return fmt.Sprintf("Inspect %s and resolve the blocking security/integrity issue manually (non-resumable).", ledgerPath)
	}
	return fmt.Sprintf("Inspect %s, fix root cause or update config/waiver, then run: rtam run resume --run-id %s --reason \"<why>\"", ledgerPath, runID)
}

func appendEscalationLedger(store *state.Store, title, reason string, errs []string, blockers []state.FingerprintedFinding, extra []string) {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n", title)
	if reason != "" {
		fmt.Fprintf(&b, "- Reason: %s\n", reason)
	}
	for _, ex := range extra {
		if strings.TrimSpace(ex) != "" {
			fmt.Fprintf(&b, "- %s\n", ex)
		}
	}
	if len(blockers) > 0 {
		b.WriteString("- Blockers:\n")
		for _, f := range blockers {
			fix := ""
			if strings.TrimSpace(f.SuggestedFix) != "" {
				fix = " | fix: " + RedactSecrets(f.SuggestedFix, nil)
			}
			fmt.Fprintf(&b, "  - [%s] %s:%d (%s): %s%s\n", f.Category, RedactSecrets(f.File, nil), f.Line, f.Severity, RedactSecrets(f.InvariantOrExploit, nil), fix)
		}
	}
	if len(errs) > 0 {
		b.WriteString("- Errors:\n")
		for _, e := range errs {
			if strings.TrimSpace(e) != "" {
				fmt.Fprintf(&b, "  - %s\n", RedactSecrets(e, nil))
			}
		}
	}
	_ = store.AppendLedger(b.String())
}

func (e *Engine) recordSchemaRetry(store *state.Store, st *state.RunState, stage, nextStep string, verr error) (*Response, error) {
	retries := st.SchemaRetries + 1
	patch := map[string]any{"schema_retries": retries}
	status := "FAIL"
	errs := []string{verr.Error()}
	if retries >= 3 {
		patch["status"] = "ESCALATED"
		patch["escalation_reason"] = "MAX_SCHEMA_RETRIES_EXCEEDED"
		patch["escalation_config_digest"] = ConfigDigest(&e.Loaded.Config)
		patch["escalation_waiver_count"] = len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals)
		status = "ESCALATED"
		nextStep = escalationNextStep(store.RunDir, st.RunID, "MAX_SCHEMA_RETRIES_EXCEEDED")
		appendEscalationLedger(store, "ESCALATED — "+stage, "MAX_SCHEMA_RETRIES_EXCEEDED", errs, nil, []string{"Resume eligible: yes"})
	}
	updated, perr := store.AppendEvent("STATE_PATCH", patch)
	if perr != nil {
		return nil, perr
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: stage,
		Status: status, Reason: "SCHEMA_VALIDATION_FAILED", Tier: updated.Tier,
		Attempt: retries, MaxAttempts: 3, NextStep: nextStep, DistilledErrors: errs,
	}, nil
}

type parsedImpactMap struct {
	ProposedTier        int                 `json:"proposed_tier"`
	TargetFiles         []string            `json:"target_files"`
	ContractsTouched    []string            `json:"contracts_touched"`
	BlockingAmbiguities []BlockingAmbiguity `json:"blocking_ambiguities"`
	RequiresADRSignoff  bool                `json:"requires_adr_signoff"`
	RecommendedLanes    []string            `json:"recommended_lanes"`
	RiskNotes           string              `json:"risk_notes"`
	IntentEcho          *IntentEcho         `json:"intent_echo"`
}

func (e *Engine) maybeAutoConfirmTier1(store *state.Store, st *state.RunState, im *parsedImpactMap, targetTier, effectiveTier int, raw []byte) bool {
	hasEcho := im.IntentEcho != nil && strings.TrimSpace(im.IntentEcho.Goal) != ""
	if st.IntentConfirmed || !IsSafeTier1AutoConfirm(SafeTier1Req{
		CIMode:           e.CIMode,
		RequestedTier:    st.RequestedTier,
		DetectedTier:     st.DetectedTier,
		ConfiguredTier:   st.ConfiguredTier,
		AITier:           st.AITier,
		EffectiveTier:    effectiveTier,
		TargetTier:       targetTier,
		TargetCount:      len(im.TargetFiles),
		HasAmbiguities:   len(im.BlockingAmbiguities) > 0,
		NeedsADR:         im.RequiresADRSignoff,
		HasEcho:          hasEcho,
		ServiceRelDir:    st.ServiceRelDir,
		TargetFiles:      im.TargetFiles,
		ContractsTouched: im.ContractsTouched,
	}) {
		return false
	}
	sum := sha256.Sum256(raw)
	rec := map[string]any{
		"run_id":          st.RunID,
		"confirmed_by":    "auto_safe_tier1",
		"confirmed_at":    time.Now().UTC().Format(time.RFC3339),
		"impact_map_hash": hex.EncodeToString(sum[:]),
		"note":            "Auto-confirmed safe local Tier 1 run (<=5 non-risky files, 0 ambiguities/contracts)",
	}
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: marshal auto intent confirmation: %v\n", err)
		return false
	}
	if err := store.WriteRunFile("intent-confirmation.json", append(encoded, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "warning: persist auto intent confirmation: %v\n", err)
		return false
	}
	st.IntentConfirmed = true
	return true
}

func (e *Engine) finalizeArchitectSuccess(store *state.Store, st *state.RunState, raw []byte) (*Response, error) {
	var im parsedImpactMap
	if err := json.Unmarshal(raw, &im); err != nil {
		return nil, err
	}
	targetTier := classifier.ClassifyTargetPaths(st.ServiceRelDir, im.TargetFiles, im.ProposedTier, &e.Loaded.Config)
	if targetTier > st.AITier {
		st.AITier = targetTier
	}
	newTier := classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, st.RequestedTier, st.AITier)
	caps := gates.DetectRepoCapabilities(e.Git.RepoRoot, st.ServiceRelDir, &e.Loaded.Config)
	hasEcho := im.IntentEcho != nil && strings.TrimSpace(im.IntentEcho.Goal) != ""
	autoConfirmed := e.maybeAutoConfirmTier1(store, st, &im, targetTier, newTier, raw)
	archState, respStatus, nextStep, pendingFile, runStatus, echoMissing := resolveArchitectTransition(architectTransitionReq{
		RunDir:         store.RunDir,
		State:          st,
		NewTier:        newTier,
		TargetTier:     targetTier,
		TargetCount:    len(im.TargetFiles),
		HasAmbiguities: len(im.BlockingAmbiguities) > 0,
		NeedsADR:       im.RequiresADRSignoff,
		HasEcho:        hasEcho,
		CIMode:         e.CIMode,
	})
	if echoMissing {
		return e.recordSchemaRetry(store, st, "check-architect", "steps/01-architect.md",
			errors.New("INTENT_ECHO_REQUIRED: populate intent_echo (goal, in_scope, out_of_scope) in ASD-STE100 before Tier 1/2 implementation"))
	}
	patch := map[string]any{
		"architect": archState, "ai_tier": st.AITier, "tier": newTier,
		"schema_retries": 0, "status": runStatus, "capabilities": caps.AsMap(),
	}
	if autoConfirmed {
		patch["intent_confirmed"] = true
		patch["intent_confirmed_by"] = "auto_safe_tier1"
	}
	st, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	resp := &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "check-architect",
		Status: respStatus, Tier: st.Tier, Attempt: 1, MaxAttempts: 3,
		NextStep: nextStep, PendingInputFile: pendingFile, Capabilities: caps.AsMap(),
	}
	if respStatus == "READY" {
		resp.ModelHint = modelHintForState("implement", st, im.TargetFiles)
	}
	if respStatus == "NEEDS_INTENT_CONFIRMATION" {
		resp.IntentEcho = im.IntentEcho
	}
	if respStatus == "NEEDS_CLARIFICATION" {
		resp.BlockingAmbiguities = im.BlockingAmbiguities
	}
	goal := ""
	if im.IntentEcho != nil {
		goal = im.IntentEcho.Goal
	}
	if strat := e.computeArchitectStrategy(st, goal, im.TargetFiles, im.BlockingAmbiguities); strat != nil {
		resp.ExecutionStrategy = strat
	}
	return resp, nil
}

func (e *Engine) computeArchitectStrategy(st *state.RunState, goal string, targetFiles []string, ambiguities []BlockingAmbiguity) *ExecutionStrategy {
	maxOpts := 0
	for _, b := range ambiguities {
		if len(b.Options) > maxOpts {
			maxOpts = len(b.Options)
		}
	}
	kw := collectContextKeywords(st.Slug, goal, targetFiles)
	matchedHC := HasHighConvergenceCue(MatchWikiEntries(context.Background(), e.Git.RepoRoot, kw, e.Loaded.Config.Stack, 3))
	strat := ComputeExecutionStrategy(st, matchedHC, maxOpts)
	if strat.Mode == "probe" {
		return &strat
	}
	return nil
}

type architectTransitionReq struct {
	RunDir         string
	State          *state.RunState
	NewTier        int
	TargetTier     int
	TargetCount    int
	HasAmbiguities bool
	NeedsADR       bool
	HasEcho        bool
	CIMode         bool
}

func resolveArchitectTransition(req architectTransitionReq) (archState, respStatus, nextStep, pendingFile, runStatus string, echoMissing bool) {
	if req.HasAmbiguities || (req.NewTier == 2 && req.NeedsADR) {
		return "NEEDS_CLARIFICATION", "NEEDS_CLARIFICATION", "stage-1.5-clarify", filepath.Join(req.RunDir, "impact-map.json"), "NEEDS_CLARIFICATION", false
	}
	needsEcho := req.NewTier >= 1 && !req.State.IntentConfirmed && !req.CIMode
	if needsEcho && req.State.RequestedTier == 0 && req.State.DetectedTier <= 1 && req.TargetTier == 0 && req.TargetCount > 0 {
		needsEcho = false
	}
	if needsEcho {
		if !req.HasEcho {
			return "", "", "", "", "", true
		}
		return "NEEDS_INTENT_CONFIRMATION", "NEEDS_INTENT_CONFIRMATION", "rtam run confirm --run-id " + req.State.RunID, filepath.Join(req.RunDir, "impact-map.json"), "NEEDS_INTENT_CONFIRMATION", false
	}
	return "GREEN", "READY", "steps/02-developer.md", "", "RUNNING", false
}

// ConfirmIntent records user confirmation of the Stage 1 ASD-STE100 intent_echo before Stage 2 coding proceeds.
func (e *Engine) ConfirmIntent(ctx context.Context, runID, note string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if st.Architect == "NEEDS_CLARIFICATION" {
		return nil, errors.New("CLARIFICATION_PENDING: resolve blocking ambiguities with `rtam run answers` first")
	}
	if st.Architect != "NEEDS_INTENT_CONFIRMATION" && st.Architect != "GREEN" {
		return nil, errors.New("ARCHITECT_PENDING: run `rtam run architect` before confirming intent")
	}
	imRaw, err := store.ReadRunFile("impact-map.json")
	if err != nil {
		return nil, fmt.Errorf("read impact-map.json: %w", err)
	}
	sum := sha256.Sum256(imRaw)
	record := map[string]any{
		"run_id":          st.RunID,
		"confirmed_at":    time.Now().UTC().Format(time.RFC3339),
		"impact_map_hash": hex.EncodeToString(sum[:]),
		"confirmed_by":    "user",
		"note":            strings.TrimSpace(note),
	}
	recBytes, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := store.WriteRunFile("intent-confirmation.json", recBytes); err != nil {
		return nil, err
	}
	updated, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"architect":           "GREEN",
		"status":              "RUNNING",
		"intent_confirmed":    true,
		"intent_confirmed_by": "user",
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: true, RunID: updated.RunID, RunDir: store.RunDir, Stage: "confirm-intent",
		Status: "READY", Tier: updated.Tier, Attempt: 1, MaxAttempts: 1,
		NextStep: "steps/02-developer.md", Capabilities: updated.Capabilities,
	}, nil
}

// SaveAnswers executes Stage 1.5, validating answers.json, merging into impact-map.json, and unlocking Stage 2.
func (e *Engine) SaveAnswers(ctx context.Context, runID, answersPath string) (*Response, error) {
	store, _, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	ansRaw, err := os.ReadFile(answersPath)
	if err != nil {
		return nil, fmt.Errorf("read answers file: %w", err)
	}
	if err := config.ValidateJSON("answers.schema.json", ansRaw); err != nil {
		return nil, err
	}
	stCur, _, err := store.LoadOrRecover()
	if err != nil {
		return nil, err
	}
	if stCur.Architect != "NEEDS_CLARIFICATION" {
		return nil, fmt.Errorf("ANSWERS_NOT_EXPECTED: architect status is %s (expected NEEDS_CLARIFICATION)", stCur.Architect)
	}
	if err := store.WriteRunFile("answers.json", ansRaw); err != nil {
		return nil, err
	}

	imRaw, err := store.ReadRunFile("impact-map.json")
	if err != nil {
		return nil, err
	}
	var im map[string]any
	if err := json.Unmarshal(imRaw, &im); err != nil {
		return nil, err
	}
	var ans struct {
		Answers []any `json:"answers"`
	}
	if err := json.Unmarshal(ansRaw, &ans); err != nil {
		return nil, err
	}
	im["resolved_answers"] = ans.Answers
	mergedIM, err := json.MarshalIndent(im, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := config.ValidateJSON("impact-map.schema.json", mergedIM); err != nil {
		return nil, err
	}
	if err := store.WriteRunFile("impact-map.json", mergedIM); err != nil {
		return nil, err
	}

	nextArch, nextStatus, nextRespStatus, nextStep, pendingFile := resolvePostAnswersArchitectState(store.RunDir, stCur, im, e.CIMode)
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"architect": nextArch,
		"status":    nextStatus,
	})
	if err != nil {
		return nil, err
	}

	resp := &Response{
		OK:               true,
		RunID:            st.RunID,
		RunDir:           store.RunDir,
		Stage:            "save-answers",
		Status:           nextRespStatus,
		Tier:             st.Tier,
		Attempt:          1,
		MaxAttempts:      1,
		NextStep:         nextStep,
		PendingInputFile: pendingFile,
		Capabilities:     st.Capabilities,
	}
	if nextRespStatus == "NEEDS_INTENT_CONFIRMATION" {
		resp.IntentEcho = readIntentEcho(mergedIM)
	}
	return resp, nil
}

func readIntentEcho(raw []byte) *IntentEcho {
	var holder struct {
		IntentEcho *IntentEcho `json:"intent_echo"`
	}
	if err := json.Unmarshal(raw, &holder); err != nil {
		return nil
	}
	return holder.IntentEcho
}

func resolvePostAnswersArchitectState(runDir string, st *state.RunState, im map[string]any, ciMode bool) (arch, runStatus, respStatus, nextStep, pendingFile string) {
	if st.Tier >= 1 && !st.IntentConfirmed && !ciMode && hasIntentEchoGoal(im) {
		return "NEEDS_INTENT_CONFIRMATION", "NEEDS_INTENT_CONFIRMATION", "NEEDS_INTENT_CONFIRMATION", "rtam run confirm --run-id " + st.RunID, filepath.Join(runDir, "impact-map.json")
	}
	return "GREEN", "RUNNING", "READY", "steps/02-developer.md", ""
}

func hasIntentEchoGoal(im map[string]any) bool {
	echo, ok := im["intent_echo"].(map[string]any)
	if !ok {
		return false
	}
	goal, _ := echo["goal"].(string)
	return strings.TrimSpace(goal) != ""
}

// VerifyFast executes Stage 3 fast deterministic gates with canonical manifest invariance.
func (e *Engine) VerifyFast(ctx context.Context, runID string) (resp *Response, err error) {
	rec := gates.NewTimingRecorder()
	ctx = gates.WithTimingRecorder(ctx, rec)
	warnRec := gates.NewWarningRecorder()
	ctx = gates.WithWarningRecorder(ctx, warnRec)
	defer func() {
		if resp != nil {
			resp.TimingsMS = rec.Snapshot()
			if ws := warnRec.Snapshot(); len(ws) > 0 {
				resp.Warnings = append(resp.Warnings, ws...)
			}
		}
	}()
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() {
		snap := rec.Snapshot()
		persistGateTimings(store, st, snap)
		if resp != nil {
			outBytes := int64(0)
			if rawResp, merr := json.Marshal(resp); merr == nil {
				outBytes = int64(len(rawResp))
			}
			RecordStepTelemetry(ctx, e.Git.RepoRoot, StepRecord{
				RunID: st.RunID, Stage: "verify-fast", Tier: st.Tier,
				DurationMS:      snap["fast_gates"],
				OutputBytes:     outBytes,
				OutputTokensEst: EstimateTokens(int(outBytes)),
				HumanRequired:   resp.Status == "NEEDS_APPROVAL" || resp.Status == "ESCALATED",
				Outcome:         resp.Status,
			})
		}
	}()
	if err := assertArchitectAndIntent(store, st); err != nil {
		return nil, err
	}
	mStart, err := e.checkInvariance(ctx, st, "")
	if err != nil {
		return nil, err
	}
	newTier, err := e.updateDetectedTier(ctx, st, mStart.Entries, mStart.Records)
	if err != nil {
		return nil, err
	}
	if resp, err := e.runFastPhases(ctx, store, st, mStart, newTier); err != nil || resp != nil {
		return resp, err
	}
	mEnd, err := e.checkInvariance(ctx, st, mStart.CanonicalHash)
	if err != nil {
		return nil, err
	}
	warnings, failResp, ferr := e.checkFastScopeAndUI(store, st, mEnd, newTier)
	if failResp != nil || ferr != nil {
		return failResp, ferr
	}
	resp, err = e.finalizeVerifyFastPass(ctx, store, st, mEnd, newTier)
	if resp != nil && len(warnings) > 0 {
		resp.Warnings = append(resp.Warnings, warnings...)
	}
	return resp, err
}

func (e *Engine) runFastPhases(ctx context.Context, store *state.Store, st *state.RunState, mStart *state.ManifestResult, tier int) (*Response, error) {
	if resp, err := e.runFastSecurityChecks(ctx, store, st, mStart, tier); err != nil || resp != nil {
		return resp, err
	}
	if resp, err := e.checkLockfileGate(ctx, store, st, mStart, tier); err != nil || resp != nil {
		return resp, err
	}
	return e.runFastStackAndFloor(ctx, store, st, mStart, tier)
}

func (e *Engine) checkFastScopeAndUI(store *state.Store, st *state.RunState, mEnd *state.ManifestResult, tier int) ([]string, *Response, error) {
	warnings, scopeErr := e.checkSurgicalDiff(store, st, mEnd.Entries, tier)
	if scopeErr != "" {
		resp, err := e.handleVerifyFastFailure(store, st, tier, mEnd.CanonicalHash, "SURGICAL_DIFF_SCOPE_VIOLATION", []string{scopeErr})
		return nil, resp, err
	}
	uiWarns, uiErr := gates.CheckUIConsistency(e.Git.RepoRoot, st.ServiceRelDir, mEnd.Entries, &e.Loaded.Config)
	if uiErr != nil {
		resp, err := e.handleVerifyFastFailure(store, st, tier, mEnd.CanonicalHash, "UI_CONFIG_INVALID", []string{uiErr.Error()})
		return nil, resp, err
	}
	return append(warnings, uiWarns...), nil, nil
}

func (e *Engine) checkInvariance(ctx context.Context, st *state.RunState, expectedManifest string) (*state.ManifestResult, error) {
	return gates.VerifyManifestInvariance(ctx, gates.InvarianceReq{
		Git:                     e.Git,
		ServiceRelDir:           st.ServiceRelDir,
		BaseSHA:                 st.BaseSHA,
		AllowedRepoGlobs:        st.AllowedPaths,
		ProtectedPaths:          st.ProtectedPaths,
		ExcludedBuildDirs:       e.Loaded.Config.Manifest.ExcludedBuildDirs,
		ExpectedManifest:        expectedManifest,
		ExpectedProtectedDigest: st.ProtectedInputsManifest,
	})
}

func (e *Engine) updateDetectedTier(ctx context.Context, st *state.RunState, entries []state.ChangedEntry, records []state.FileRecord) (int, error) {
	detectedTier, err := classifier.ClassifyDiff(ctx, e.Git, st.BaseSHA, st.ServiceRelDir, entries, &e.Loaded.Config)
	if err != nil {
		return 0, err
	}
	if detectedTier == 0 && !e.CIMode && st.DetectedTier <= 1 &&
		!hasSymlinkOrTypechange(entries, records) &&
		classifier.IsDocsOnly(st.ServiceRelDir, entries, &e.Loaded.Config) &&
		st.RequestedTier == 0 && st.ConfiguredTier == 0 && st.AITier == 0 {
		st.DetectedTier = 0
		return 0, nil
	}
	if detectedTier > st.DetectedTier {
		st.DetectedTier = detectedTier
	}
	return classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, st.RequestedTier, st.AITier), nil
}

func hasSymlinkOrTypechange(entries []state.ChangedEntry, records []state.FileRecord) bool {
	for _, e := range entries {
		if e.Status == "T" {
			return true
		}
	}
	for _, r := range records {
		if r.FileMode == "120000" {
			return true
		}
	}
	return false
}

func (e *Engine) isLocalDocsOnly(serviceRelDir string, tier int, entries []state.ChangedEntry, records []state.FileRecord) bool {
	return tier == 0 && !e.CIMode && !hasSymlinkOrTypechange(entries, records) &&
		classifier.IsDocsOnly(serviceRelDir, entries, &e.Loaded.Config)
}

func (e *Engine) loadBaseRepoConfig(ctx context.Context, st *state.RunState) *config.RepoConfig {
	cfgRel := "rtam.yaml"
	if st.ServiceRelDir != "" && st.ServiceRelDir != "." {
		cfgRel = filepath.ToSlash(filepath.Join(st.ServiceRelDir, "rtam.yaml"))
	}
	raw, err := e.Git.ShowFile(ctx, st.BaseSHA, cfgRel)
	if err != nil || len(raw) == 0 {
		return nil
	}
	cfg, err := config.ParseAndValidate(raw)
	if err != nil {
		return nil
	}
	return cfg
}

func (e *Engine) runFastSecurityChecks(ctx context.Context, store *state.Store, st *state.RunState, mStart *state.ManifestResult, tier int) (*Response, error) {
	antiStart := time.Now()
	if err := gates.CheckPolicyTamper(ctx, e.Git, st.ServiceRelDir, st.PolicyManifestDigest, mStart.Entries, st.AllowPolicyChange); err != nil {
		baseCfg := e.loadBaseRepoConfig(ctx, st)
		if card := BuildPolicyApprovalRequestWithDiff(e.Git.RepoRoot, st.ServiceRelDir, mStart.Entries, err, baseCfg, &e.Loaded.Config); card != nil {
			if IsApprovalCovered(st.ApprovedApprovals, card.Scope, card.Digest) {
				// Human explicitly approved this exact pipeline/config digest via TTY.
			} else {
				gates.RecordTiming(ctx, "anti_cheat", antiStart)
				return e.pauseForPolicyApproval(store, st, mStart, tier, card)
			}
		} else {
			gates.RecordTiming(ctx, "anti_cheat", antiStart)
			return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "POLICY_TAMPER_DETECTED", []string{err.Error()})
		}
	}
	if issues := CheckSkillGuardrails(e.Git.RepoRoot, mStart.Entries); len(issues) > 0 {
		gates.RecordTiming(ctx, "anti_cheat", antiStart)
		return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "POLICY_TAMPER_DETECTED", issues)
	}
	if err := gates.CheckSuppressionTokens(ctx, e.Git, st.BaseSHA, mStart.Entries, e.Loaded.Config.AntiCheat.ExtraSuppressionPatterns); err != nil {
		gates.RecordTiming(ctx, "anti_cheat", antiStart)
		return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "SUPPRESSION_TOKEN_DETECTED", []string{err.Error()})
	}
	gates.RecordTiming(ctx, "anti_cheat", antiStart)
	if _, err := e.checkInvariance(ctx, st, mStart.CanonicalHash); err != nil {
		return nil, err
	}
	glStart := time.Now()
	err := e.runScopedSecretCheck(ctx, store, mStart.Entries)
	gates.RecordTiming(ctx, "gitleaks", glStart)
	if err != nil {
		var mErr *gates.MissingToolError
		if errors.As(err, &mErr) || strings.Contains(err.Error(), "CONTAINER_RUNTIME_UNAVAILABLE") {
			return nil, err
		}
		if IsInfraError(err) {
			return &Response{
				OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-fast",
				Status: "FAIL", Reason: "INFRA_ERROR", Tier: tier,
				Attempt: st.FastGateAttempts, MaxAttempts: 3,
				NextStep: "rtam run fast --run-id " + st.RunID,
				TreeHash: mStart.CanonicalHash, DistilledErrors: DistillLogs(err.Error(), nil),
			}, nil
		}
		return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "SECRET_DETECTED", DistillLogs(err.Error(), nil))
	}
	return nil, nil
}

func (e *Engine) runScopedSecretCheck(ctx context.Context, store *state.Store, entries []state.ChangedEntry) error {
	if e.Hooks.RunSecretScan != nil {
		return e.Hooks.RunSecretScan(ctx, store.TempGitleaksDir())
	}
	if len(entries) == 0 {
		return nil
	}
	return gates.RunScopedGitleaks(ctx, e.Git.RepoRoot, store.TempGitleaksDir(), e.Loaded.Config.CoreImage(), e.CIMode, entries)
}

func (e *Engine) buildDepsApprovalCard(st *state.RunState, entries []state.ChangedEntry, lockDigest string, depNotes []string, scanErr error) state.ApprovalRequest {
	var lockfiles []string
	for _, entry := range entries {
		rel := entry.Path
		if stripped, ok := config.StripServiceRelDir(entry.Path, st.ServiceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(e.Loaded.Config.RiskTriggers.Lockfiles, rel) {
			lockfiles = append(lockfiles, entry.Path)
		}
	}
	var evidence []string
	if len(lockfiles) > 0 {
		evidence = append(evidence, "Changed lockfiles: "+strings.Join(lockfiles, ", "))
	}
	risk := "medium"
	switch {
	case scanErr != nil:
		risk = "high"
		evidence = append(evidence, "Dependency scan status: FAIL ("+scanErr.Error()+")")
	case len(depNotes) > 0:
		evidence = append(evidence, "Dependency scan status: "+strings.Join(depNotes, "; "))
	case e.Hooks.RunDependencyScan == nil:
		evidence = append(evidence, "Dependency scan status: not run (no dependency scanner hook attached)")
	default:
		evidence = append(evidence, "Dependency scan status: PASS (no advisories or license violations reported)")
	}
	aprID := ComputeApprovalID("deps", lockDigest)
	return state.ApprovalRequest{
		ApprovalID:       aprID,
		Scope:            "deps",
		Problem:          "Dependency lockfile changed (digest " + lockDigest[:12] + ").",
		Description:      strings.Join(evidence, "\n"),
		ProposedSolution: "Review dependency changes. Approve this exact digest via `rtam run approve` if intended, or revert lockfile changes.",
		Risk:             risk,
		Digest:           lockDigest,
		Decision: &state.DecisionCard{
			Kind:        "deps",
			Title:       fmt.Sprintf("Approve dependency lockfile change (%s)", aprID),
			Summary:     "Dependency lockfile digest changed: " + lockDigest[:12],
			WhyNeeded:   "Supply-chain changes require explicit review of added/updated packages, CVEs, and licenses.",
			Risk:        risk,
			BlastRadius: lockfiles,
			Evidence:    evidence,
			Options: []state.DecisionOption{
				{
					ID:          "approve",
					Label:       "Approve exact lockfile digest",
					Pros:        []string{"Unblocks the run with this exact locked dependency graph."},
					Cons:        []string{"Accepts the changed package versions into the project."},
					Risk:        risk,
					Recommended: scanErr == nil,
					Command:     fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why needed>\"", st.RunID, aprID),
				},
				{
					ID:          "revert",
					Label:       "Revert lockfile change(s)",
					Pros:        []string{"Restores previously audited dependencies."},
					Cons:        []string{"Drops dependency upgrades or newly added packages."},
					Risk:        "low",
					Recommended: scanErr != nil,
					Command:     "git checkout -- " + shellQuotePaths(lockfiles),
				},
			},
		},
	}
}

func (e *Engine) checkLockfileGate(ctx context.Context, store *state.Store, st *state.RunState, mStart *state.ManifestResult, tier int) (*Response, error) {
	lockDigest, changed, err := gates.ComputeLockfileDigest(e.Git.RepoRoot, st.ServiceRelDir, mStart.Entries, e.Loaded.Config.RiskTriggers.Lockfiles)
	if err != nil || !changed || lockDigest == st.ApprovedLockfileDigest {
		return nil, err
	}
	var depNotes []string
	var scanErr error
	if e.Hooks.RunDependencyScan != nil {
		if summary, derr := e.Hooks.RunDependencyScan(ctx, mStart.Entries); derr != nil {
			redacted := RedactSecrets(derr.Error(), nil)
			scanErr = errors.New(redacted)
			depNotes = append(depNotes, redacted)
		} else if summary != "" {
			depNotes = append(depNotes, RedactSecrets(summary, nil))
		}
		if e.tryAutoApproveLocalDeps(ctx, autoDepsReq{
			Store: store, State: st, Entries: mStart.Entries, LockDigest: lockDigest,
			Summary: strings.Join(depNotes, "\n"), ScanErr: scanErr,
		}) {
			return nil, nil
		}
	}
	card := e.buildDepsApprovalCard(st, mStart.Entries, lockDigest, depNotes, scanErr)
	pending := upsertPendingApproval(st.PendingApprovals, card)
	updated, err := store.AppendEvent("STATE_PATCH", map[string]any{"status": "NEEDS_APPROVAL", "tier": tier, "pending_approvals": pending})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-fast",
		Status: "NEEDS_APPROVAL", Reason: "LOCKFILE_CHANGED", Tier: tier,
		Attempt: updated.FastGateAttempts, MaxAttempts: 3,
		NextStep:         fmt.Sprintf("rtam run approve --run-id %s --approval-id %s --reason \"<why needed>\"", updated.RunID, card.ApprovalID),
		TreeHash:         mStart.CanonicalHash,
		LockfileDigest:   lockDigest,
		PendingApprovals: []state.ApprovalRequest{card},
		DistilledErrors:  depNotes,
		Decision:         card.Decision,
	}, nil
}

type autoDepsReq struct {
	Store      *state.Store
	State      *state.RunState
	Entries    []state.ChangedEntry
	LockDigest string
	Summary    string
	ScanErr    error
}

func (e *Engine) tryAutoApproveLocalDeps(ctx context.Context, req autoDepsReq) bool {
	if e.CIMode || !IsDepScanSummaryClean(req.Summary, req.ScanErr) {
		return false
	}
	var lockPaths []string
	for _, ent := range req.Entries {
		if !isLockfileEntry(e.Git.RepoRoot, req.State.ServiceRelDir, ent.Path, e.Loaded.Config.RiskTriggers.Lockfiles) {
			continue
		}
		// Only modifications to already-tracked lockfiles can auto-approve; reject U/A/D/R.
		if ent.Status != "M" {
			return false
		}
		lockPaths = append(lockPaths, ent.Path)
	}
	if len(lockPaths) == 0 {
		return false
	}
	diffText, err := e.Git.DiffUnifiedZero(ctx, req.State.BaseSHA, lockPaths...)
	if err != nil || !diffCoversAllPaths(diffText, lockPaths) || !CanAutoApproveLocalDeps(e.CIMode, true, true, IsPatchOrMinorDiffOnly(diffText)) {
		return false
	}
	card := state.ApprovalRequest{
		ApprovalID: ComputeApprovalID("deps", req.LockDigest),
		Scope:      "deps",
		Problem:    "Patch/minor dependency update: " + strings.Join(lockPaths, ", "),
		Risk:       "low",
		Digest:     req.LockDigest,
		Reason:     "auto-approved clean local patch/minor update (OSV + license clean)",
		Actor:      "auto_local_deps",
		ApprovedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := req.Store.AppendEvent("AUTO_APPROVED_LOCAL_DEPS", card); err != nil {
		return false
	}
	approved := append(append([]state.ApprovalRequest(nil), req.State.ApprovedApprovals...), card)
	if _, err := req.Store.AppendEvent("STATE_PATCH", map[string]any{
		"approved_lockfile_digest": req.LockDigest,
		"approved_approvals":       approved,
	}); err != nil {
		return false
	}
	req.State.ApprovedLockfileDigest = req.LockDigest
	req.State.ApprovedApprovals = approved
	return true
}

func diffCoversAllPaths(diffText string, paths []string) bool {
	for _, p := range paths {
		norm := filepath.ToSlash(p)
		if !strings.Contains(diffText, "diff --git a/"+norm+" b/"+norm) {
			return false
		}
	}
	return true
}

func isLockfileEntry(_, serviceRelDir, relPath string, configured []string) bool {
	rel := relPath
	if stripped, ok := config.StripServiceRelDir(relPath, serviceRelDir); ok {
		rel = stripped
	}
	return config.MatchesAny(configured, rel)
}

func (e *Engine) buildPlan(ctx context.Context, st *state.RunState, tier int, entries []state.ChangedEntry, records []state.FileRecord, archLanes []string) (*ExecutionPlan, error) {
	ov := LaneOverridesFromContext(ctx)
	var callers []string
	if st.BaseSHA != "" && len(entries) > 0 && e.Git != nil {
		if diffTxt, err := e.Git.DiffUnifiedZero(ctx, st.BaseSHA); err == nil && diffTxt != "" {
			if syms := gates.ExtractChangedExportedSymbols(diffTxt); len(syms) > 0 {
				callers = gates.FindAllBlastRadiusCallerFiles(ctx, e.Git.RepoRoot, syms)
			}
		}
	}
	return BuildExecutionPlan(PlanRequest{
		ServiceRelDir:      st.ServiceRelDir,
		Stack:              e.Loaded.Config.Stack,
		Config:             &e.Loaded.Config,
		Entries:            entries,
		Records:            records,
		BlastRadiusCallers: callers,
		ArchitectLanes:     archLanes,
		RequireLanes:       ov.RequireLanes,
		Tier:               tier,
		CIMode:             e.CIMode,
		SkipLanes:          ov.SkipLanes,
		SkipReason:         ov.Reason,
	})
}

func (e *Engine) buildPlanForStore(ctx context.Context, store *state.Store, st *state.RunState, tier int, entries []state.ChangedEntry, records []state.FileRecord) (*ExecutionPlan, error) {
	var archLanes []string
	if store != nil {
		if rawIM, rerr := store.ReadRunFile("impact-map.json"); rerr == nil && len(rawIM) > 0 {
			var im parsedImpactMap
			if json.Unmarshal(rawIM, &im) == nil {
				archLanes = im.RecommendedLanes
			}
		}
	}
	return e.buildPlan(ctx, st, tier, entries, records, archLanes)
}

func persistAutoLaneSkips(store *state.Store, st *state.RunState, stage string, plan *ExecutionPlan) {
	if store == nil || st == nil {
		return
	}
	metrics := copyQualityMetrics(st.QualityMetrics)
	nextVal, changed := updateStageSkipSummary(metrics["auto_lane_skips"], stage, FormatLaneSkipsSummary(plan))
	if !changed {
		return
	}
	if nextVal == "" {
		delete(metrics, "auto_lane_skips")
	} else {
		metrics["auto_lane_skips"] = nextVal
	}
	st.QualityMetrics = metrics
	if _, err := store.AppendEvent("STATE_PATCH", map[string]any{"quality_metrics": metrics}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: persist auto_lane_skips: %v\n", err)
	}
}

func updateStageSkipSummary(raw any, stage, sum string) (string, bool) {
	byStage := parseStageSkipMap(raw)
	if sum == "" {
		if _, had := byStage[stage]; !had {
			return "", false
		}
		delete(byStage, stage)
	} else if byStage[stage] == sum {
		return "", false
	} else {
		byStage[stage] = sum
	}
	return formatStageSkipMap(byStage), true
}

func parseStageSkipMap(raw any) map[string]string {
	byStage := map[string]string{}
	existing, ok := raw.(string)
	if !ok || strings.TrimSpace(existing) == "" {
		return byStage
	}
	for _, part := range strings.Split(existing, " | ") {
		if idx := strings.Index(part, ": "); idx > 0 {
			byStage[strings.TrimSpace(part[:idx])] = strings.TrimSpace(part[idx+2:])
		}
	}
	return byStage
}

func formatStageSkipMap(byStage map[string]string) string {
	if len(byStage) == 0 {
		return ""
	}
	keys := make([]string, 0, len(byStage))
	for k := range byStage {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+byStage[k])
	}
	return strings.Join(parts, " | ")
}

func (e *Engine) runFastStackAndFloor(ctx context.Context, store *state.Store, st *state.RunState, mStart *state.ManifestResult, tier int) (*Response, error) {
	if e.isLocalDocsOnly(st.ServiceRelDir, tier, mStart.Entries, mStart.Records) {
		return nil, nil
	}
	plan, perr := e.buildPlanForStore(ctx, store, st, tier, mStart.Entries, mStart.Records)
	if perr != nil {
		return nil, perr
	}
	persistAutoLaneSkips(store, st, "verify-fast", plan)
	if !plan.HasActiveLane("stack_checks") {
		return nil, nil
	}
	if e.Hooks.RunFastStackGates == nil {
		return nil, nil
	}
	fgStart := time.Now()
	executedTests, gerr := e.Hooks.RunFastStackGates(ctx, e.Loaded.ServiceDir, store.ReportsDir(), &e.Loaded.Config)
	gates.RecordTiming(ctx, "fast_gates", fgStart)
	if gerr != nil {
		if _, invErr := e.checkInvariance(ctx, st, mStart.CanonicalHash); invErr != nil {
			return nil, invErr
		}
		if IsInfraError(gerr) {
			return &Response{
				OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-fast",
				Status: "FAIL", Reason: "INFRA_ERROR", Tier: tier,
				Attempt: st.FastGateAttempts, MaxAttempts: 3,
				NextStep: "rtam run fast --run-id " + st.RunID,
				TreeHash: mStart.CanonicalHash, DistilledErrors: DistillLogs(gerr.Error(), nil),
			}, nil
		}
		return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "FAST_GATE_FAILED", DistillLogs(gerr.Error(), nil))
	}
	if st.BaselineUnitTests > 0 && executedTests < st.BaselineUnitTests {
		return e.handleVerifyFastFailure(store, st, tier, mStart.CanonicalHash, "TEST_COUNT_FLOOR_VIOLATED", []string{
			fmt.Sprintf("executed unit tests (%d) dropped below Stage 0 baseline (%d)", executedTests, st.BaselineUnitTests),
		})
	}
	return nil, nil
}

func (e *Engine) finalizeVerifyFastPass(ctx context.Context, store *state.Store, st *state.RunState, mEnd *state.ManifestResult, newTier int) (*Response, error) {
	qaAllowed, nextStep := resolveQARouting(newTier, st.ConvergenceRound, st.NeedsQARerun)
	gateResults := copyMap(st.GateResults)
	gateResults["anti_cheat"] = "PASS"
	gitleaksStatus := "PASS"
	if len(mEnd.Entries) == 0 {
		gitleaksStatus = "SKIPPED"
	}
	gateResults["gitleaks"] = gitleaksStatus
	gateResults["verify_fast"] = "PASS"
	if err := SavePreQARecords(store, mEnd); err != nil {
		return nil, err
	}
	caps := gates.DetectRepoCapabilities(e.Git.RepoRoot, st.ServiceRelDir, &e.Loaded.Config)
	decisions := gates.EvaluateConditionalGates(caps, st.ServiceRelDir, mEnd.Entries, &e.Loaded.Config)
	active, skipped := gates.SplitActiveAndSkipped(decisions)
	for k, d := range decisions {
		if _, exists := gateResults[k]; !exists {
			if d.Status == "ACTIVE" {
				gateResults[k] = "PASS"
			} else {
				gateResults[k] = d.Status
			}
		}
	}
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_fast": "GREEN", "verify_full": "STALE", "audit": "STALE", "green_manifest": "",
		"detected_tier": st.DetectedTier, "tier": newTier, "pre_qa_manifest": mEnd.CanonicalHash,
		"qa_edits_allowed": qaAllowed, "gate_results": gateResults, "status": "RUNNING",
		"capabilities": caps.AsMap(),
	})
	if err != nil {
		return nil, err
	}
	nextHintStage := "qa"
	if nextStep == "rtam run full" {
		nextHintStage = "audit"
	}
	plan, perr := e.buildPlanForStore(ctx, store, st, newTier, mEnd.Entries, mEnd.Records)
	if perr != nil {
		return nil, perr
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-fast",
		Status: "PASS", Tier: st.Tier, Attempt: st.FastGateAttempts + 1, MaxAttempts: 3,
		NeedsQARerun: st.NeedsQARerun, NextStep: nextStep, TreeHash: mEnd.CanonicalHash,
		Capabilities: caps.AsMap(), ActiveGates: active, SkippedGates: skipped,
		ModelHint:     modelHintForState(nextHintStage, st, manifestEntryPaths(mEnd.Entries)),
		ExecutionPlan: plan,
	}, nil
}

func resolveQARouting(tier, convergenceRound int, needsQARerun bool) (bool, string) {
	if tier <= 0 {
		return false, "rtam run full"
	}
	if convergenceRound == 0 || needsQARerun {
		return true, "steps/03-qa.md"
	}
	return false, "rtam run full"
}

func (e *Engine) handleVerifyFastFailure(store *state.Store, st *state.RunState, tier int, treeHash, code string, errs []string) (*Response, error) {
	attempts := st.FastGateAttempts + 1
	// Allow bounded retries so accidental mistakes can be fixed, while preserving the exact
	// non-resumable security code in escalation_reason if retries are exhausted.
	preserveSecurityCode := isNonResumableEscalation(code)
	if attempts < 3 {
		st, err := store.AppendEvent("STATE_PATCH", map[string]any{
			"fast_gate_attempts": attempts,
			"verify_fast":        "FAILED",
			"tier":               tier,
		})
		if err != nil {
			return nil, err
		}
		resp := &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "verify-fast",
			Status:          "FAIL",
			Reason:          code,
			Tier:            tier,
			Attempt:         attempts,
			MaxAttempts:     3,
			NextStep:        "steps/02-developer.md",
			TreeHash:        treeHash,
			DistilledErrors: errs,
			ModelHint:       modelHintForState("implement", st, nil),
		}
		if strat := ComputeExecutionStrategy(st, false, 0); strat.Mode == "probe" {
			resp.ExecutionStrategy = &strat
		}
		return resp, nil
	}

	// Failure 3 (attempts >= 3): Round 0 escalates; Stage 5 fires Trigger A.
	if st.ConvergenceRound == 0 {
		escReason := "MAX_RETRIES_EXCEEDED"
		if preserveSecurityCode {
			escReason = code
		}
		appendEscalationLedger(store, "ESCALATED — verify-fast", escReason, errs, nil, []string{
			fmt.Sprintf("Attempts: %d/3", attempts),
			fmt.Sprintf("Resume eligible: %t", !isNonResumableEscalation(escReason)),
		})
		st, err := store.AppendEvent("STATE_PATCH", map[string]any{
			"fast_gate_attempts":       attempts,
			"verify_fast":              "FAILED",
			"tier":                     tier,
			"status":                   "ESCALATED",
			"escalation_reason":        escReason,
			"escalation_config_digest": ConfigDigest(&e.Loaded.Config),
			"escalation_waiver_count":  len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals),
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "verify-fast",
			Status:          "ESCALATED",
			Reason:          escReason,
			Tier:            tier,
			Attempt:         attempts,
			MaxAttempts:     3,
			NextStep:        escalationNextStep(store.RunDir, st.RunID, escReason),
			TreeHash:        treeHash,
			DistilledErrors: errs,
		}, nil
	}

	return e.triggerStage5Exhaustion(store, st, stage5ExhaustionInfo{Tier: tier, TreeHash: treeHash, Code: code, Detail: "fast-gate attempts exhausted: " + code, Errs: errs})
}

// VerifyFull executes Stage 3.8 full gates, ownership enforcement, post-QA re-verification, and bounded routing.
func (e *Engine) VerifyFull(ctx context.Context, runID string, minTierOverride *int) (resp *Response, err error) {
	rec := gates.NewTimingRecorder()
	ctx = gates.WithTimingRecorder(ctx, rec)
	defer func() {
		if resp != nil {
			resp.TimingsMS = rec.Snapshot()
		}
	}()
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() {
		snap := rec.Snapshot()
		persistGateTimings(store, st, snap)
		if resp != nil {
			outBytes := int64(0)
			if rawResp, merr := json.Marshal(resp); merr == nil {
				outBytes = int64(len(rawResp))
			}
			RecordStepTelemetry(ctx, e.Git.RepoRoot, StepRecord{
				RunID: st.RunID, Stage: "verify-full", Tier: st.Tier,
				DurationMS:      snap["full_gates"],
				OutputBytes:     outBytes,
				OutputTokensEst: EstimateTokens(int(outBytes)),
				HumanRequired:   resp.Status == "NEEDS_APPROVAL" || resp.Status == "NEEDS_BREAKING_APPROVAL" || resp.Status == "ESCALATED",
				Outcome:         resp.Status,
			})
		}
	}()
	if err := assertArchitectAndIntent(store, st); err != nil {
		return nil, err
	}
	if e.CIMode {
		if rem := config.FormatCITuningReminder(ctx, e.Git.RepoRoot); rem != "" {
			defer func() {
				if resp != nil {
					resp.Warnings = append(resp.Warnings, rem)
				}
			}()
		}
	} else {
		origCfg := e.Loaded.Config
		if applied := config.ApplyLocalTuning(ctx, &e.Loaded.Config, e.Git.RepoRoot, e.CIMode); len(applied) > 0 {
			defer func() { e.Loaded.Config = origCfg }()
			joined := strings.Join(applied, ", ")
			metrics := map[string]any{}
			for k, v := range st.QualityMetrics {
				metrics[k] = v
			}
			metrics["local_tuning"] = joined
			st.QualityMetrics = metrics
			if _, perr := store.AppendEvent("STATE_PATCH", map[string]any{"quality_metrics": metrics}); perr != nil {
				fmt.Fprintf(os.Stderr, "warning: persist local_tuning metric: %v\n", perr)
			}
			defer func() {
				if resp != nil {
					resp.Warnings = append(resp.Warnings, "local tuning applied: "+joined)
				}
			}()
		}
	}
	if st.VerifyFast != "GREEN" {
		return nil, errors.New("FAST_GATE_STALE: verify-fast must be GREEN before running verify-full")
	}
	tier := effectiveVerifyFullTier(st, minTierOverride)
	mQA, err := e.checkInvariance(ctx, st, "")
	if err != nil {
		return nil, err
	}
	if resp, err := e.verifyPostQAChanges(ctx, store, st, mQA, tier); err != nil || resp != nil {
		return resp, err
	}
	gateResults, resp, err := e.runFullGateStep(ctx, store, st, mQA, tier)
	if err != nil || resp != nil {
		return resp, err
	}
	mEnd, err := e.checkInvariance(ctx, st, mQA.CanonicalHash)
	if err != nil {
		return nil, err
	}
	return e.finalizeVerifyFullPass(ctx, store, mEnd, tier, gateResults)
}

func effectiveVerifyFullTier(st *state.RunState, minTierOverride *int) int {
	tier := st.Tier
	if minTierOverride != nil && *minTierOverride > tier {
		tier = classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, *minTierOverride, st.AITier)
	}
	return tier
}

func (e *Engine) verifyPostQAChanges(ctx context.Context, store *state.Store, st *state.RunState, mQA *state.ManifestResult, tier int) (*Response, error) {
	if !st.QAEditsAllowed {
		if mQA.CanonicalHash != st.PreQAManifest {
			if st.VerifyFull == "FAILED" {
				return nil, errors.New("FAST_GATE_STALE: code changed after verify-full failure; run `rtam run fast` first")
			}
			return e.handleVerifyFullFailure(store, st, fullFailInfo{
				Tier: tier, TreeHash: mQA.CanonicalHash, Step: "ownership", Kind: "UNAUTHORIZED_EDIT",
				Errs: []string{fmt.Sprintf("UNAUTHORIZED_EDIT: repository changed after verify-fast while qa_edits_allowed=false (want %s, got %s)", st.PreQAManifest, mQA.CanonicalHash)},
			})
		}
		return nil, nil
	}
	if mQA.CanonicalHash == st.PreQAManifest {
		return nil, nil
	}
	preRecords, err := e.loadPreQARecords(store)
	if err != nil || preRecords == nil {
		return e.handleVerifyFullFailure(store, st, fullFailInfo{
			Tier: tier, TreeHash: mQA.CanonicalHash, Step: "ownership", Kind: "OWNERSHIP_VIOLATION",
			Offending: mQA.VerifiedFiles, Errs: []string{"OWNERSHIP_VIOLATION: pre-qa manifest records missing or unreadable while qa_edits_allowed=true"},
		})
	}
	if viol, oerr := CheckQAOwnership(st.ServiceRelDir, preRecords, mQA, e.Loaded.Config.TestPaths); oerr != nil {
		return e.handleVerifyFullFailure(store, st, fullFailInfo{
			Tier: tier, TreeHash: mQA.CanonicalHash, Step: "ownership", Kind: "OWNERSHIP_VIOLATION",
			Offending: viol, Errs: []string{oerr.Error()},
		})
	}
	return e.reverifyPostQAFastGates(ctx, store, st, mQA, tier)
}

func (e *Engine) reverifyPostQAFastGates(ctx context.Context, store *state.Store, st *state.RunState, mQA *state.ManifestResult, tier int) (*Response, error) {
	antiStart := time.Now()
	if err := gates.CheckPolicyTamper(ctx, e.Git, st.ServiceRelDir, st.PolicyManifestDigest, mQA.Entries, st.AllowPolicyChange); err != nil {
		baseCfg := e.loadBaseRepoConfig(ctx, st)
		if card := BuildPolicyApprovalRequestWithDiff(e.Git.RepoRoot, st.ServiceRelDir, mQA.Entries, err, baseCfg, &e.Loaded.Config); card != nil && IsApprovalCovered(st.ApprovedApprovals, card.Scope, card.Digest) {
			// Approved config/pipeline digest remains valid across post-QA re-verification.
		} else {
			gates.RecordTiming(ctx, "qa_anti_cheat", antiStart)
			return e.handleVerifyFullFailure(store, st, fullFailInfo{Tier: tier, TreeHash: mQA.CanonicalHash, Step: "anticheat", Kind: "POLICY_TAMPER_DETECTED", Offending: mQA.VerifiedFiles, Errs: []string{err.Error()}})
		}
	}
	if err := gates.CheckSuppressionTokens(ctx, e.Git, st.BaseSHA, mQA.Entries, e.Loaded.Config.AntiCheat.ExtraSuppressionPatterns); err != nil {
		gates.RecordTiming(ctx, "qa_anti_cheat", antiStart)
		return e.handleVerifyFullFailure(store, st, fullFailInfo{Tier: tier, TreeHash: mQA.CanonicalHash, Step: "anticheat", Kind: "SUPPRESSION_TOKEN_DETECTED", Offending: mQA.VerifiedFiles, Errs: []string{err.Error()}})
	}
	gates.RecordTiming(ctx, "qa_anti_cheat", antiStart)
	glStart := time.Now()
	err := e.runScopedSecretCheck(ctx, store, mQA.Entries)
	gates.RecordTiming(ctx, "qa_gitleaks", glStart)
	if err != nil {
		var mErr *gates.MissingToolError
		if errors.As(err, &mErr) || strings.Contains(err.Error(), "CONTAINER_RUNTIME_UNAVAILABLE") {
			return nil, err
		}
		if IsInfraError(err) {
			return &Response{
				OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-full",
				Status: "FAIL", Reason: "INFRA_ERROR", Tier: tier,
				Attempt: st.FullGateAttempts, MaxAttempts: 3,
				NextStep: "rtam run full --run-id " + st.RunID,
				TreeHash: mQA.CanonicalHash, DistilledErrors: DistillLogs(err.Error(), nil),
			}, nil
		}
		return e.handleVerifyFullFailure(store, st, fullFailInfo{Tier: tier, TreeHash: mQA.CanonicalHash, Step: "qa_secret_or_lint", Kind: "SECRET_DETECTED", Offending: mQA.VerifiedFiles, Errs: DistillLogs(err.Error(), nil)})
	}
	if e.Hooks.RunFastStackGates != nil {
		qaStart := time.Now()
		executedTests, gerr := e.Hooks.RunFastStackGates(gates.WithPostQATestOnly(ctx), e.Loaded.ServiceDir, store.ReportsDir(), &e.Loaded.Config)
		gates.RecordTiming(ctx, "qa_fast_gates", qaStart)
		if gerr != nil {
			return e.handleVerifyFullFailure(store, st, fullFailInfo{Tier: tier, TreeHash: mQA.CanonicalHash, Step: "qa_compile_or_fixture", Kind: "POST_QA_FAST_GATE_FAILED", Offending: mQA.VerifiedFiles, Errs: DistillLogs(gerr.Error(), nil)})
		}
		if st.BaselineUnitTests > 0 && executedTests < st.BaselineUnitTests {
			return e.handleVerifyFullFailure(store, st, fullFailInfo{
				Tier: tier, TreeHash: mQA.CanonicalHash, Step: "qa_compile_or_fixture", Kind: "TEST_COUNT_FLOOR_VIOLATED",
				Offending: mQA.VerifiedFiles, Errs: []string{fmt.Sprintf("post-QA executed unit tests (%d) dropped below baseline (%d)", executedTests, st.BaselineUnitTests)},
			})
		}
	}
	return nil, nil
}

// IsInfraError reports whether err reflects a transient container/network/OOM/toolchain failure
// rather than a deterministic code, security, or contract defect.
// Prefers typed errors (gates.InfraError / gates.MissingToolError) and explicit RTAM prefixes
// so arbitrary test output cannot spoof INFRA_ERROR.
func IsInfraError(err error) bool {
	if err == nil {
		return false
	}
	var infraErr *gates.InfraError
	if errors.As(err, &infraErr) {
		return true
	}
	var missErr *gates.MissingToolError
	if errors.As(err, &missErr) {
		return true
	}
	msg := err.Error()
	return strings.HasPrefix(msg, "DAST_INFRA_ERROR") ||
		strings.Contains(msg, ": DAST_INFRA_ERROR") ||
		strings.Contains(msg, "CONTAINER_RUNTIME_UNAVAILABLE") ||
		strings.HasPrefix(msg, "MISSING_TOOL")
}

func (e *Engine) maybeAutoBumpTimeout(ctx context.Context, store *state.Store, ferr error) {
	if ferr == nil {
		return
	}
	msg := ferr.Error()
	kind := ""
	switch {
	case strings.Contains(msg, "MUTATION_TIMEOUT"):
		kind = "mutation"
	case strings.Contains(msg, "DAST_INFRA_ERROR") && strings.Contains(msg, "timed_out=true") &&
		strings.Contains(msg, "oom_killed=false") && !strings.Contains(msg, "oom_killed=true"):
		kind = "dast"
	default:
		return
	}
	if bumped, ok := config.AutoBumpTimeout(ctx, e.Git.RepoRoot, kind, &e.Loaded.Config); ok {
		if store != nil {
			if _, err := store.AppendEvent("AUTO_TUNING_BUMPED", map[string]any{"kind": kind, "setting": bumped}); err != nil {
				fmt.Fprintf(os.Stderr, "warning: record AUTO_TUNING_BUMPED event: %v\n", err)
			}
		}
		fmt.Fprintf(os.Stderr, "[rtam] auto-tuned local tuning.yaml (%s) after clean timeout; re-run `rtam run full`\n", bumped)
	}
}

func (e *Engine) runFullGateStep(ctx context.Context, store *state.Store, st *state.RunState, mQA *state.ManifestResult, tier int) (map[string]string, *Response, error) {
	gateResults := copyMap(st.GateResults)
	if e.isLocalDocsOnly(st.ServiceRelDir, tier, mQA.Entries, mQA.Records) {
		for _, k := range []string{"integration", "mutation", "dast", "native_sca", "sca_licenses", "contracts"} {
			gateResults[k] = "SKIPPED"
		}
		return gateResults, nil, nil
	}
	plan, perr := e.buildPlanForStore(ctx, store, st, tier, mQA.Entries, mQA.Records)
	if perr != nil {
		return nil, nil, perr
	}
	persistAutoLaneSkips(store, st, "verify-full", plan)
	if !planNeedsFullRunner(plan) {
		for _, k := range []string{"integration", "mutation", "dast", "native_sca", "sca_licenses", "contracts"} {
			gateResults[k] = "SKIPPED"
		}
		return gateResults, nil, nil
	}
	if e.Hooks.RunFullStackGates != nil {
		fgCtx := WithApprovedBreakingWaivers(ctx, st.ApprovedBreakingWaivers)
		fgCtx = gates.WithMutationLane(fgCtx, plan.HasActiveLane("mutation"))
		cacheRec := e.newFullGateCacheRecorder(st, mQA.CanonicalHash, tier)
		if cacheRec != nil {
			fgCtx = gates.WithFullGateCache(fgCtx, cacheRec)
		}
		fgStart := time.Now()
		runCfg := applyPlanPerfConfig(plan, &e.Loaded.Config)
		fullRes, ferr := e.Hooks.RunFullStackGates(fgCtx, e.Loaded.ServiceDir, store.ReportsDir(), tier, runCfg)
		gates.RecordTiming(ctx, "full_gates", fgStart)
		if ferr != nil {
			if !e.CIMode {
				e.maybeAutoBumpTimeout(ctx, store, ferr)
			}
			resp, rerr := e.handleFullGateError(ctx, fullGateErrReq{
				Store: store, State: st, Manifest: mQA, Tier: tier, Err: ferr, Cache: fullCacheSnapshot(cacheRec),
			})
			return nil, resp, rerr
		}
		for k, v := range fullRes {
			gateResults[k] = v
		}
		return gateResults, nil, nil
	}
	if tier == 0 {
		gateResults["integration"] = "SKIPPED"
		gateResults["dast"] = "SKIPPED"
	} else if !hasHTTPSurface(e.Loaded.Config.Service.ExposedSurfaces) {
		gateResults["dast"] = "NOT_APPLICABLE"
	} else if tier == 1 && !e.CIMode {
		gateResults["dast"] = "SKIPPED"
	}
	return gateResults, nil, nil
}

type fullGateErrReq struct {
	Store    *state.Store
	State    *state.RunState
	Manifest *state.ManifestResult
	Tier     int
	Err      error
	Cache    *state.FullGateCache
}

func (e *Engine) handleFullGateError(ctx context.Context, req fullGateErrReq) (*Response, error) {
	if _, invErr := e.checkInvariance(ctx, req.State, req.Manifest.CanonicalHash); invErr != nil {
		return nil, invErr
	}
	if bResp, bErr := e.handleBreakingPolicyCheck(req.Store, req.State, req.Manifest, req.Tier, req.Err, req.Cache); bErr != nil || bResp != nil {
		return bResp, bErr
	}
	if IsInfraError(req.Err) {
		// Preserve verify_fast GREEN and do NOT burn retry budgets on Docker/OOM/network failures.
		patch := map[string]any{"verify_full": "FAILED"}
		if req.Cache != nil {
			patch["full_gate_cache"] = req.Cache
		}
		updated, uerr := req.Store.AppendEvent("STATE_PATCH", patch)
		if uerr != nil {
			return nil, uerr
		}
		return &Response{
			OK: false, RunID: updated.RunID, RunDir: req.Store.RunDir, Stage: "verify-full",
			Status: "FAIL", Reason: "INFRA_ERROR", Tier: req.Tier,
			Attempt: updated.FullGateAttempts, MaxAttempts: 3,
			NextStep: "rtam run full --run-id " + updated.RunID,
			TreeHash: req.Manifest.CanonicalHash, DistilledErrors: DistillLogs(req.Err.Error(), nil),
		}, nil
	}
	errs := DistillLogs(req.Err.Error(), nil)
	if hint := e.breakingPolicyDenyHint(req.Err); hint != "" {
		errs = append(errs, hint)
	}
	return e.handleVerifyFullFailure(req.Store, req.State, fullFailInfo{
		Tier: req.Tier, TreeHash: req.Manifest.CanonicalHash, Step: "runtime_assertion", Kind: "FULL_GATE_FAILED",
		Errs: errs, FullCache: req.Cache,
	})
}

func (e *Engine) finalizeVerifyFullPass(ctx context.Context, store *state.Store, mEnd *state.ManifestResult, tier int, gateResults map[string]string) (*Response, error) {
	gateResults["verify_full"] = "PASS"
	caps := gates.DetectRepoCapabilities(e.Git.RepoRoot, e.Loaded.ServiceRelDir, &e.Loaded.Config)
	decisions := gates.EvaluateConditionalGates(caps, e.Loaded.ServiceRelDir, mEnd.Entries, &e.Loaded.Config)
	active, skipped := gates.SplitActiveAndSkipped(decisions)
	for k, d := range decisions {
		if _, exists := gateResults[k]; !exists {
			if d.Status == "ACTIVE" {
				gateResults[k] = "PASS"
			} else {
				gateResults[k] = d.Status
			}
		}
	}
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_full": "GREEN", "qa_edits_allowed": false, "stage5_full_repairs": 0,
		"green_manifest": mEnd.CanonicalHash, "candidate_manifest": mEnd.CanonicalHash,
		"verified_files": mEnd.VerifiedFiles, "tier": tier, "gate_results": gateResults, "status": "RUNNING",
		"capabilities": caps.AsMap(),
	})
	if err != nil {
		return nil, err
	}
	plan, perr := e.buildPlanForStore(ctx, store, st, tier, mEnd.Entries, mEnd.Records)
	if perr != nil {
		return nil, perr
	}
	nextStep := resolveAuditNextStep(st.RunID, plan)
	attempt, maxAttempts := st.FullGateAttempts+1, 3
	if st.ConvergenceRound > 0 {
		attempt, maxAttempts = st.Stage5FullRepairs+1, 1
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-full", Status: "PASS",
		Tier: st.Tier, Attempt: attempt, MaxAttempts: maxAttempts, NextStep: nextStep,
		TreeHash: mEnd.CanonicalHash, VerifiedFiles: mEnd.VerifiedFiles,
		Capabilities: caps.AsMap(), ActiveGates: active, SkippedGates: skipped,
		ModelHint:     modelHintForState("audit", st, manifestEntryPaths(mEnd.Entries)),
		ExecutionPlan: plan,
	}, nil
}

func planNeedsFullRunner(plan *ExecutionPlan) bool {
	return plan.HasActiveLane("runtime_checks") || plan.HasActiveLane("mutation") || plan.HasActiveLane("perf")
}

func applyPlanPerfConfig(plan *ExecutionPlan, cfg *config.RepoConfig) *config.RepoConfig {
	if plan == nil || cfg == nil || !plan.HasActiveLane("perf") {
		return cfg
	}
	if strings.TrimSpace(cfg.Perf.TargetURL) == "" || cfg.Perf.LoadEnabled {
		return cfg
	}
	cfgCopy := *cfg
	cfgCopy.Perf.LoadEnabled = true
	return &cfgCopy
}

func resolveAuditNextStep(runID string, plan *ExecutionPlan) string {
	specOn := plan == nil || plan.HasActiveLane("spec_audit")
	secOn := plan != nil && plan.HasActiveLane("security_audit")
	switch {
	case specOn && secOn:
		return "steps/04-spec-audit.md + steps/05-security-audit.md"
	case !specOn && secOn:
		return "steps/05-security-audit.md"
	case !specOn && !secOn:
		return "rtam run audit --run-id " + runID
	default:
		return "steps/04-spec-audit.md"
	}
}

type fullFailInfo struct {
	Tier      int
	TreeHash  string
	Step      string
	Kind      string
	Offending []string
	Errs      []string
	FullCache *state.FullGateCache
}

func (e *Engine) newFullGateCacheRecorder(st *state.RunState, treeHash string, tier int) *gates.FullGateCacheRecorder {
	if e.CIMode || treeHash == "" {
		return nil
	}
	cfgDigest := ConfigDigest(&e.Loaded.Config)
	var seed map[string]string
	if c := st.FullGateCache; c != nil && c.TreeHash == treeHash && c.ConfigDigest == cfgDigest && c.Tier == tier {
		seed = c.Passed
	}
	return gates.NewFullGateCacheRecorder(treeHash, cfgDigest, tier, seed)
}

func fullCacheSnapshot(rec *gates.FullGateCacheRecorder) *state.FullGateCache {
	if rec == nil {
		return nil
	}
	passed := rec.Snapshot()
	if len(passed) == 0 {
		return nil
	}
	return &state.FullGateCache{
		TreeHash: rec.TreeHash, ConfigDigest: rec.ConfigDigest, Tier: rec.Tier, Passed: passed,
	}
}

func (e *Engine) handleVerifyFullFailure(store *state.Store, st *state.RunState, info fullFailInfo) (*Response, error) {
	decision := AttributeVerifyFullFailure(AttributionReq{
		Step: info.Step, FailureKind: info.Kind, OffendingFiles: info.Offending,
		QAEditsAllowed: st.QAEditsAllowed, QARetries: st.QARetries,
		ServiceRelDir: st.ServiceRelDir, TestPaths: e.Loaded.Config.TestPaths,
	})
	if decision.Abort {
		extra := []string{fmt.Sprintf("Resume eligible: %t", !isNonResumableEscalation(decision.Reason))}
		if len(info.Offending) > 0 {
			extra = append(extra, "Offending files: "+strings.Join(info.Offending, ", "))
		}
		appendEscalationLedger(store, "ESCALATED — verify-full abort", decision.Reason, info.Errs, nil, extra)
		patch := map[string]any{
			"verify_full": "FAILED", "status": "ESCALATED", "escalation_reason": decision.Reason,
			"escalation_config_digest": ConfigDigest(&e.Loaded.Config),
			"escalation_waiver_count":  len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals),
		}
		if info.FullCache != nil {
			patch["full_gate_cache"] = info.FullCache
		}
		updated, err := store.AppendEvent("STATE_PATCH", patch)
		if err != nil {
			return nil, err
		}
		return &Response{
			OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-full",
			Status: "ESCALATED", Reason: info.Kind, Tier: info.Tier,
			NextStep: escalationNextStep(store.RunDir, updated.RunID, decision.Reason),
			TreeHash: info.TreeHash, DistilledErrors: info.Errs,
		}, nil
	}
	if st.ConvergenceRound == 0 {
		return e.recordRound0FullFailure(store, st, decision, info)
	}
	return e.recordStage5FullFailure(store, st, decision, info)
}

func (e *Engine) recordRound0FullFailure(store *state.Store, st *state.RunState, decision RouteDecision, info fullFailInfo) (*Response, error) {
	attempts := st.FullGateAttempts + 1
	if attempts >= 3 {
		appendEscalationLedger(store, "ESCALATED — verify-full", "MAX_FULL_GATE_RETRIES_EXCEEDED", info.Errs, nil, []string{
			fmt.Sprintf("Attempts: %d/3", attempts),
			"Resume eligible: yes",
		})
		patch := map[string]any{
			"full_gate_attempts": attempts, "verify_full": "FAILED",
			"status": "ESCALATED", "escalation_reason": "MAX_FULL_GATE_RETRIES_EXCEEDED",
			"escalation_config_digest": ConfigDigest(&e.Loaded.Config),
			"escalation_waiver_count":  len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals),
		}
		if info.FullCache != nil {
			patch["full_gate_cache"] = info.FullCache
		}
		updated, err := store.AppendEvent("STATE_PATCH", patch)
		if err != nil {
			return nil, err
		}
		return &Response{
			OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-full",
			Status: "ESCALATED", Reason: "MAX_FULL_GATE_RETRIES_EXCEEDED", Tier: info.Tier,
			Attempt: attempts, MaxAttempts: 3,
			NextStep: escalationNextStep(store.RunDir, updated.RunID, "MAX_FULL_GATE_RETRIES_EXCEEDED"),
			TreeHash: info.TreeHash, DistilledErrors: info.Errs,
		}, nil
	}
	base := map[string]any{"full_gate_attempts": attempts, "verify_full": "FAILED"}
	if info.FullCache != nil {
		base["full_gate_cache"] = info.FullCache
	}
	patch := buildFullFailPatch(st, decision, info.TreeHash, base)
	updated, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-full",
		Status: "FAIL", Reason: decision.Reason, Tier: info.Tier, Attempt: attempts, MaxAttempts: 3,
		NextStep: string(decision.Target), TreeHash: info.TreeHash, DistilledErrors: info.Errs,
	}, nil
}

func (e *Engine) recordStage5FullFailure(store *state.Store, st *state.RunState, decision RouteDecision, info fullFailInfo) (*Response, error) {
	if st.Stage5FullRepairs >= 1 {
		return e.triggerStage5Exhaustion(store, st, stage5ExhaustionInfo{Tier: info.Tier, TreeHash: info.TreeHash, Code: decision.Reason, Detail: "stage-5 verify-full repair exhausted: " + decision.Reason, Errs: info.Errs})
	}
	base := map[string]any{"stage5_full_repairs": st.Stage5FullRepairs + 1, "verify_full": "FAILED"}
	if info.FullCache != nil {
		base["full_gate_cache"] = info.FullCache
	}
	patch := buildFullFailPatch(st, decision, info.TreeHash, base)
	updated, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: updated.RunID, RunDir: store.RunDir, Stage: "verify-full",
		Status: "FAIL", Reason: decision.Reason, Tier: info.Tier, Attempt: 1, MaxAttempts: 1,
		NextStep: string(decision.Target), TreeHash: info.TreeHash, DistilledErrors: info.Errs,
	}, nil
}

func buildFullFailPatch(st *state.RunState, decision RouteDecision, treeHash string, base map[string]any) map[string]any {
	if decision.Target == RouteQA {
		base["qa_edits_allowed"] = true
		base["qa_retries"] = st.QARetries + 1
	} else {
		// Preserve verify_fast GREEN while the tree hash is unchanged; verifyPostQAChanges
		// still forces FAST_GATE_STALE if any code file changes before the next verify-full.
		if st.VerifyFast != "GREEN" || treeHash == "" || treeHash != st.PreQAManifest {
			base["verify_fast"] = "STALE"
		}
		base["qa_edits_allowed"] = false
		base["fast_gate_attempts"] = 0
	}
	return base
}

// CheckAudit executes Stage 4–5 validation, fingerprinting, Trigger B regression check, and verified_files emission.
func (e *Engine) CheckAudit(ctx context.Context, runID string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := assertArchitectAndIntent(store, st); err != nil {
		return nil, err
	}
	if st.VerifyFull != "GREEN" || st.GreenManifest == "" {
		return nil, errors.New("FULL_GATE_STALE: verify-full must be GREEN before check-audit")
	}
	cur, err := e.buildCurrentManifest(ctx, st)
	if err != nil {
		return nil, err
	}
	if err := CheckReadOnlyStage("audit", cur.CanonicalHash, st.GreenManifest, cur.Entries); err != nil {
		return nil, err
	}
	allFindings, schemaResp, err := e.loadAndValidateVerdicts(ctx, store, st, cur.Entries, cur.Records)
	if err != nil || schemaResp != nil {
		return schemaResp, err
	}
	blockers, nits := SplitAndSortFindings(allFindings)
	if len(blockers) == 0 {
		return e.recordAuditGreen(store, st, cur, nits)
	}
	return e.handleAuditBlockers(store, st, cur, blockers, nits)
}

func (e *Engine) loadAndValidateVerdicts(ctx context.Context, store *state.Store, st *state.RunState, entries []state.ChangedEntry, records []state.FileRecord) ([]state.FingerprintedFinding, *Response, error) {
	if e.isLocalDocsOnly(st.ServiceRelDir, st.Tier, entries, records) && !classifier.HasSkillTemplateEntries(st.ServiceRelDir, entries) {
		return nil, nil, nil
	}
	plan, perr := e.buildPlanForStore(ctx, store, st, st.Tier, entries, records)
	if perr != nil {
		return nil, nil, perr
	}
	persistAutoLaneSkips(store, st, "check-audit", plan)
	var verdictFiles []string
	if plan.HasActiveLane("spec_audit") || runFileExists(store, "spec-verdict.json") {
		verdictFiles = append(verdictFiles, "spec-verdict.json")
	}
	if plan.HasActiveLane("security_audit") || runFileExists(store, "security-verdict.json") {
		verdictFiles = append(verdictFiles, "security-verdict.json")
	}
	if len(verdictFiles) == 0 {
		return nil, nil, nil
	}
	var allFindings []state.FingerprintedFinding
	for _, vf := range verdictFiles {
		raw, rerr := store.ReadRunFile(vf)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read %s: %w", vf, rerr)
		}
		if verr := config.ValidateJSON("verdict.schema.json", raw); verr != nil {
			resp, err := e.recordSchemaRetry(store, st, "check-audit", "", verr)
			return nil, resp, err
		}
		findings, err := parseVerdictFindings(vf, raw)
		if err != nil {
			return nil, nil, err
		}
		allFindings = append(allFindings, findings...)
	}
	return allFindings, nil, nil
}

func runFileExists(store *state.Store, name string) bool {
	if store == nil {
		return false
	}
	_, err := os.Stat(filepath.Join(store.RunDir, name))
	return err == nil
}

func parseVerdictFindings(vf string, raw []byte) ([]state.FingerprintedFinding, error) {
	var doc struct {
		Status   string                       `json:"status"`
		Findings []state.FingerprintedFinding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	findings := doc.Findings
	if doc.Status != "APPROVED" && !hasBlockerSeverity(findings) {
		findings = append(findings, state.FingerprintedFinding{
			Category: "AUDIT_VERDICT", Severity: "BLOCKER", File: vf,
			InvariantOrExploit: fmt.Sprintf("%s returned status %q with no BLOCKER findings", vf, doc.Status),
		})
	}
	return findings, nil
}

func hasBlockerSeverity(findings []state.FingerprintedFinding) bool {
	for _, f := range findings {
		if f.Severity == "BLOCKER" {
			return true
		}
	}
	return false
}

func (e *Engine) recordAuditGreen(store *state.Store, st *state.RunState, cur *state.ManifestResult, nits []state.FingerprintedFinding) (*Response, error) {
	gateResults := copyMap(st.GateResults)
	gateResults["audit"] = "PASS"
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"audit": "GREEN", "schema_retries": 0, "logged_nits": nits,
		"verified_files": cur.VerifiedFiles, "gate_results": gateResults, "status": "GREEN",
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "check-audit", Status: "PASS",
		Tier: st.Tier, TreeHash: st.GreenManifest, VerifiedFiles: st.VerifiedFiles,
		NITs: nits, NextStep: "git add -- <verified_files> && git commit && rtam run commit",
		ModelHint: modelHintForState("commit", st, st.VerifiedFiles),
	}, nil
}

func (e *Engine) handleAuditBlockers(store *state.Store, st *state.RunState, cur *state.ManifestResult, blockers, nits []state.FingerprintedFinding) (*Response, error) {
	if st.ConvergenceRound > 0 {
		if regressed, regReason := EvaluateAuditRegression(st.AcceptedFindings, blockers); regressed {
			return e.recordAuditRegression(store, st, cur, blockers, nits, regReason)
		}
	}
	if st.ConvergenceRound >= 3 {
		return e.recordAuditRoundExhausted(store, st, blockers, nits)
	}
	nextRound := st.ConvergenceRound + 1
	needsQA := NeedsQARerun(blockers, cur.Entries)
	snapPath, err := store.SaveSnapshot(nextRound, e.Git.RepoRoot, st.ServiceRelDir, cur.Entries, st.ProtectedPaths)
	if err != nil {
		return nil, err
	}
	appendEscalationLedger(store, fmt.Sprintf("Round %d — Blockers (%d)", nextRound, len(blockers)), "", nil, blockers, []string{
		fmt.Sprintf("Checkpoint manifest: `%s`", st.CandidateManifest),
		fmt.Sprintf("Reference snapshot: `%s`", snapPath),
	})
	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_fast": "STALE", "verify_full": "STALE", "audit": "FAILED", "green_manifest": "",
		"recovery_checkpoint_manifest": st.CandidateManifest, "accepted_findings": blockers,
		"logged_nits": nits, "convergence_round": nextRound, "fast_gate_attempts": 0,
		"stage5_full_repairs": 0, "qa_retries": 0, "schema_retries": 0,
		"needs_qa_rerun": needsQA, "status": "RUNNING",
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "check-audit",
		Status: "CHANGES_REQUESTED", Tier: st.Tier, Attempt: nextRound, MaxAttempts: 3,
		NeedsQARerun: needsQA, NextStep: "steps/02-developer.md", Blockers: blockers, NITs: nits,
		ModelHint: modelHintForState("implement", st, manifestEntryPaths(cur.Entries)),
	}, nil
}

func (e *Engine) recordAuditRegression(store *state.Store, st *state.RunState, cur *state.ManifestResult, blockers, nits []state.FingerprintedFinding, regReason string) (*Response, error) {
	nextRound := st.ConvergenceRound + 1
	needsQA := NeedsQARerun(blockers, cur.Entries)
	status, runStatus, reason := "REGRESSION_ROLLED_BACK", "RUNNING", "AUDIT_REGRESSION"
	escReason := ""
	if st.ConvergenceRound >= 3 {
		status, runStatus, reason = "ESCALATED", "ESCALATED", "MAX_CONVERGENCE_ROUNDS_EXCEEDED"
		escReason = reason
		nextRound = st.ConvergenceRound
	}
	snapPath := filepath.Join(store.RunDir, "snapshots", fmt.Sprintf("round-%d", st.ConvergenceRound))
	extra := []string{fmt.Sprintf("Reference snapshot: `%s`", snapPath)}
	nextStep := "steps/02-developer.md"
	if runStatus == "ESCALATED" {
		extra = append(extra, "Resume eligible: yes")
		nextStep = escalationNextStep(store.RunDir, st.RunID, escReason)
	}
	appendEscalationLedger(store, fmt.Sprintf("Round %d — AUDIT_REGRESSION", st.ConvergenceRound), regReason, nil, blockers, extra)
	patch := map[string]any{
		"verify_fast": "STALE", "verify_full": "STALE", "audit": "FAILED", "green_manifest": "",
		"convergence_round": nextRound, "fast_gate_attempts": 0, "stage5_full_repairs": 0,
		"qa_retries": 0, "schema_retries": 0, "needs_qa_rerun": needsQA,
		"status": runStatus, "escalation_reason": escReason,
	}
	if runStatus == "ESCALATED" {
		patch["escalation_config_digest"] = ConfigDigest(&e.Loaded.Config)
		patch["escalation_waiver_count"] = len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals)
	}
	st, err := store.AppendEvent("AUDIT_REGRESSION", map[string]any{
		"reason":      regReason,
		"state_patch": patch,
	})
	if err != nil {
		return nil, err
	}
	resp := &Response{
		OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "check-audit",
		Status: status, Reason: reason, Tier: st.Tier, Attempt: st.ConvergenceRound, MaxAttempts: 3,
		NextStep: nextStep, Blockers: blockers, NITs: nits,
		DistilledErrors: []string{regReason + " (reference snapshot: " + snapPath + ")"},
	}
	if runStatus != "ESCALATED" {
		resp.ModelHint = modelHintForState("implement", st, manifestEntryPaths(cur.Entries))
		probeView := *st
		probeView.Status = "REGRESSION_ROLLED_BACK"
		if strat := ComputeExecutionStrategy(&probeView, false, 0); strat.Mode == "probe" {
			resp.ExecutionStrategy = &strat
		}
	}
	return resp, nil
}

func (e *Engine) recordAuditRoundExhausted(store *state.Store, stCur *state.RunState, blockers, nits []state.FingerprintedFinding) (*Response, error) {
	waiverCnt := 0
	if stCur != nil {
		waiverCnt = len(stCur.ApprovedBreakingWaivers) + len(stCur.ApprovedApprovals)
	}
	appendEscalationLedger(store, "ESCALATED — audit convergence exhausted", "MAX_CONVERGENCE_ROUNDS_EXCEEDED", nil, blockers, []string{
		"Convergence rounds: 3/3",
		"Resume eligible: yes",
	})
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_fast": "STALE", "verify_full": "STALE", "audit": "FAILED", "green_manifest": "",
		"status": "ESCALATED", "escalation_reason": "MAX_CONVERGENCE_ROUNDS_EXCEEDED",
		"escalation_config_digest": ConfigDigest(&e.Loaded.Config),
		"escalation_waiver_count":  waiverCnt,
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK: false, RunID: st.RunID, RunDir: store.RunDir, Stage: "check-audit",
		Status: "ESCALATED", Reason: "MAX_CONVERGENCE_ROUNDS_EXCEEDED",
		Tier: st.Tier, Attempt: 3, MaxAttempts: 3,
		NextStep: escalationNextStep(store.RunDir, st.RunID, "MAX_CONVERGENCE_ROUNDS_EXCEEDED"),
		Blockers: blockers, NITs: nits,
	}, nil
}

// VerifyCommit performs idempotent, read-only post-commit verification against green_manifest.
func (e *Engine) VerifyCommit(ctx context.Context, runID, commitRef string) (*Response, error) {
	store, st, unlock, err := e.openRunWithMode(ctx, runID, true)
	if err != nil {
		return nil, err
	}
	defer unlock()
	commitSHA, err := e.validateCommitPreconditions(ctx, store, st, commitRef)
	if err != nil {
		return nil, err
	}
	anc, err := e.Git.IsAncestor(ctx, st.BaseSHA, commitSHA)
	if err != nil {
		return nil, err
	}
	if !anc {
		return e.invalidateCommit(store, commitSHA, "BASE_SHA_ANCESTRY_BROKEN: base_sha is not an ancestor of commit")
	}
	net, err := state.BuildCommittedNetManifest(ctx, state.ManifestReq{
		Git: e.Git, ServiceRelDir: st.ServiceRelDir, BaseSHA: st.BaseSHA,
		CommitSHA: commitSHA, AllowedRepoGlobs: st.AllowedPaths, ProtectedPaths: st.ProtectedPaths,
	})
	if err != nil {
		return e.invalidateCommit(store, commitSHA, "COMMIT_MANIFEST_MISMATCH: "+err.Error())
	}
	if net.CanonicalHash != st.GreenManifest {
		return e.invalidateCommit(store, commitSHA, fmt.Sprintf("COMMIT_MANIFEST_MISMATCH: committed net diff (%s) != green_manifest (%s)", net.CanonicalHash, st.GreenManifest))
	}
	if err := e.persistCommitEvidence(store, st, commitSHA); err != nil {
		return nil, err
	}
	metrics := e.buildCommitMetrics(ctx, st, commitSHA, net.VerifiedFiles)
	st, err = store.AppendEvent("STATE_PATCH", map[string]any{"status": "COMPLETED", "commit_sha": commitSHA, "quality_metrics": metrics})
	if err != nil {
		return nil, err
	}
	telemetryDir := filepath.Join(filepath.Dir(filepath.Dir(store.RunDir)), "telemetry")
	_ = state.EmitTelemetry(telemetryDir, state.TelemetryRecord{
		RunID: st.RunID, RepoID: st.RepoID, CommitSHA: commitSHA, Tier: st.Tier,
		FastGateAttempts: st.FastGateAttempts, FullGateAttempts: st.FullGateAttempts,
		ConvergenceRounds: st.ConvergenceRound, BlockersCount: len(st.AcceptedFindings),
		NITsCount: len(st.LoggedNITs), Outcome: "COMPLETED", QualityMetrics: st.QualityMetrics,
	})
	wikiSuggestion := buildWikiSuggestion(st)
	var commitHint *ModelHint
	if wikiSuggestion != "" {
		commitHint = modelHintForState("wiki", st, net.VerifiedFiles)
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "verify-commit",
		Status: "COMPLETED", Tier: st.Tier, TreeHash: net.CanonicalHash,
		EvidenceFile:  filepath.Join(store.RunDir, "pr-evidence.md"),
		VerifiedFiles: net.VerifiedFiles, NITs: st.LoggedNITs,
		WikiSuggestion: wikiSuggestion,
		ModelHint:      commitHint,
	}, nil
}

func (e *Engine) buildCommitMetrics(ctx context.Context, st *state.RunState, commitSHA string, verifiedFiles []string) map[string]any {
	metrics := copyQualityMetrics(st.QualityMetrics)
	if added, deleted, derr := e.Git.DiffNumStat(ctx, st.BaseSHA, commitSHA); derr == nil {
		metrics["net_loc"] = added - deleted
	}
	metrics["lockfiles_changed"] = countMatchingLockfiles(verifiedFiles, e.Loaded.Config.RiskTriggers.Lockfiles)
	return metrics
}

func (e *Engine) validateCommitPreconditions(ctx context.Context, store *state.Store, st *state.RunState, commitRef string) (string, error) {
	if err := assertArchitectAndIntent(store, st); err != nil {
		return "", err
	}
	if st.VerifyFast != "GREEN" || st.VerifyFull != "GREEN" || st.Audit != "GREEN" || st.GreenManifest == "" {
		return "", errors.New("GATES_NOT_GREEN: all gates must be GREEN before verify-commit")
	}
	if commitRef == "" {
		commitRef = "HEAD"
	}
	commitSHA, err := e.Git.RevParse(ctx, commitRef)
	if err != nil {
		return "", err
	}
	if st.Status == "COMPLETED" && st.CommitSHA != "" && st.CommitSHA != commitSHA {
		return "", fmt.Errorf("RUN_ALREADY_COMPLETED: run %s already completed for commit %s (cannot re-verify %s)", st.RunID, st.CommitSHA, commitSHA)
	}
	return commitSHA, nil
}

func (e *Engine) persistCommitEvidence(store *state.Store, st *state.RunState, commitSHA string) error {
	evDoc, err := BuildEvidence(EvidenceInput{
		State: st, Authority: "LOCAL_INFORMATIVE", CommitSHA: commitSHA,
		RTAMVersion: RTAMVersion, GateImageDigest: e.Loaded.Config.CoreImage(),
		RunDir: store.RunDir,
	})
	if err != nil {
		return err
	}
	evJSON, err := json.MarshalIndent(evDoc, "", "  ")
	if err != nil {
		return err
	}
	if err := store.WriteRunFile("evidence.json", append(evJSON, '\n')); err != nil {
		return err
	}
	var imRaw []byte
	if rawIM, rerr := store.ReadRunFile("impact-map.json"); rerr == nil {
		imRaw = rawIM
	}
	return store.WriteRunFile("pr-evidence.md", []byte(RenderPREvidenceMarkdown(evDoc, imRaw)))
}

func (e *Engine) invalidateCommit(store *state.Store, commitSHA, reason string) (*Response, error) {
	st, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"status":            "INVALIDATED",
		"escalation_reason": reason,
		"commit_sha":        commitSHA,
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK:              false,
		RunID:           st.RunID,
		RunDir:          store.RunDir,
		Stage:           "verify-commit",
		Status:          "INVALIDATED",
		Reason:          "COMMIT_MANIFEST_MISMATCH",
		Tier:            st.Tier,
		DistilledErrors: []string{reason},
	}, nil
}

type stage5ExhaustionInfo struct {
	Tier     int
	TreeHash string
	Code     string
	Detail   string
	Errs     []string
}

func (e *Engine) triggerStage5Exhaustion(store *state.Store, st *state.RunState, info stage5ExhaustionInfo) (*Response, error) {
	nextRound := st.ConvergenceRound + 1
	status := "STAGE5_GATE_EXHAUSTED"
	runStatus := "RUNNING"
	escReason := ""
	if st.ConvergenceRound >= 3 {
		status = "ESCALATED"
		runStatus = "ESCALATED"
		escReason = "STAGE5_GATE_EXHAUSTED"
		if isNonResumableEscalation(info.Code) {
			escReason = info.Code
		}
	}
	snapPath := filepath.Join(store.RunDir, "snapshots", fmt.Sprintf("round-%d", st.ConvergenceRound))
	extra := []string{fmt.Sprintf("Reference snapshot: `%s`", snapPath)}
	nextStep := "steps/02-developer.md"
	if runStatus == "ESCALATED" {
		extra = append(extra, fmt.Sprintf("Resume eligible: %t", !isNonResumableEscalation(escReason)))
		nextStep = escalationNextStep(store.RunDir, st.RunID, escReason)
	}
	appendEscalationLedger(store, fmt.Sprintf("Round %d — %s", st.ConvergenceRound, status), info.Detail, info.Errs, nil, extra)

	patch := map[string]any{
		"verify_fast":         "STALE",
		"verify_full":         "STALE",
		"audit":               "FAILED",
		"green_manifest":      "",
		"tier":                info.Tier,
		"convergence_round":   nextRound,
		"fast_gate_attempts":  0,
		"stage5_full_repairs": 0,
		"qa_retries":          0,
		"status":              runStatus,
		"escalation_reason":   escReason,
	}
	if runStatus == "ESCALATED" {
		patch["escalation_config_digest"] = ConfigDigest(&e.Loaded.Config)
		patch["escalation_waiver_count"] = len(st.ApprovedBreakingWaivers) + len(st.ApprovedApprovals)
	}
	st, err := store.AppendEvent("STAGE5_GATE_EXHAUSTED", map[string]any{
		"detail":      info.Detail,
		"state_patch": patch,
	})
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:              false,
		RunID:           st.RunID,
		RunDir:          store.RunDir,
		Stage:           "stage-5",
		Status:          status,
		Reason:          map[bool]string{true: escReason, false: "STAGE5_GATE_EXHAUSTED"}[runStatus == "ESCALATED"],
		Tier:            info.Tier,
		Attempt:         st.ConvergenceRound,
		MaxAttempts:     3,
		NextStep:        nextStep,
		TreeHash:        info.TreeHash,
		DistilledErrors: append(info.Errs, "reference snapshot: "+snapPath),
	}, nil
}

func (e *Engine) openLockedRun(ctx context.Context, runID string) (*state.Store, *state.RunState, func(), error) {
	return e.openRunWithMode(ctx, runID, false)
}

func (e *Engine) openRunWithMode(ctx context.Context, runID string, allowCompleted bool) (*state.Store, *state.RunState, func(), error) {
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
	if st.Status == "ESCALATED" || st.Status == "INVALIDATED" || (!allowCompleted && st.Status == "COMPLETED") {
		unlock()
		return nil, nil, nil, fmt.Errorf("RUN_TERMINAL (%s): run %s cannot be resumed in terminal state %s", st.Status, runID, st.Status)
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

func (e *Engine) buildCurrentManifest(ctx context.Context, st *state.RunState) (*state.ManifestResult, error) {
	return state.BuildSourceManifest(ctx, state.ManifestReq{
		Git: e.Git, ServiceRelDir: st.ServiceRelDir, BaseSHA: st.BaseSHA,
		AllowedRepoGlobs: st.AllowedPaths, ProtectedPaths: st.ProtectedPaths,
		ExcludedBuildDirs: e.Loaded.Config.Manifest.ExcludedBuildDirs,
	})
}

// SavePreQARecords persists pre-QA manifest records to support Stage 3.8 test_paths delta checks.
func SavePreQARecords(store *state.Store, m *state.ManifestResult) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return store.WriteRunFile("pre-qa-manifest.json", raw)
}

func (e *Engine) loadPreQARecords(store *state.Store) (*state.ManifestResult, error) {
	raw, err := store.ReadRunFile("pre-qa-manifest.json")
	if err != nil {
		return nil, err
	}
	var m state.ManifestResult
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func assertArchitectReady(st *state.RunState) error {
	switch st.Architect {
	case "GREEN":
		return nil
	case "NEEDS_CLARIFICATION":
		return errors.New("CLARIFICATION_PENDING: run `rtam run answers` before proceeding")
	case "NEEDS_INTENT_CONFIRMATION":
		return errors.New("INTENT_CONFIRMATION_PENDING: show intent_echo to the user and run `rtam run confirm` before proceeding")
	default:
		return errors.New("ARCHITECT_PENDING: run `rtam run architect` before proceeding")
	}
}

func hasHTTPSurface(surfaces []string) bool {
	for _, s := range surfaces {
		if s == "http" {
			return true
		}
	}
	return false
}

func copyMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func newRunID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return time.Now().UTC().Format("20060102") + "-" + hex.EncodeToString(b[:])
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if len(res) > 40 {
		res = strings.Trim(res[:40], "-")
	}
	if res == "" {
		return "change"
	}
	return res
}
