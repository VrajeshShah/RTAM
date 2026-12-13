package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

const RTAMVersion = "1.3.2"

// Response is the uniform --json envelope returned by all RTAM workflow commands.
type Response struct {
	OK               bool                         `json:"ok"`
	RunID            string                       `json:"run_id"`
	RunDir           string                       `json:"run_dir,omitempty"`
	Stage            string                       `json:"stage"`
	Status           string                       `json:"status"`
	Reason           string                       `json:"reason,omitempty"`
	Tier             int                          `json:"tier"`
	Attempt          int                          `json:"attempt"`
	MaxAttempts      int                          `json:"max_attempts"`
	NeedsQARerun     bool                         `json:"needs_qa_rerun"`
	NextStep         string                       `json:"next_step,omitempty"`
	TreeHash         string                       `json:"tree_hash,omitempty"`
	EvidenceFile     string                       `json:"evidence_file,omitempty"`
	VerifiedFiles    []string                     `json:"verified_files,omitempty"`
	DistilledErrors  []string                     `json:"distilled_errors,omitempty"`
	Blockers         []state.FingerprintedFinding `json:"blockers,omitempty"`
	NITs             []state.FingerprintedFinding `json:"nits,omitempty"`
	PendingInputFile string                       `json:"pending_input_file,omitempty"`
	LockfileDigest   string                       `json:"lockfile_digest,omitempty"`
}

// StartOptions configures Stage 0 `rtam start`.
type StartOptions struct {
	Slug               string
	RequestedTier      int
	HasRequestedTier   bool
	Keywords           []string
	AllowPaths         []string
	AllowPolicyChange  bool
	AllowDirtyBaseline bool
	BaselineUnitTests  int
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

	statusEntries, err := e.Git.StatusPorcelain(ctx)
	if err != nil {
		return nil, err
	}
	allowedRepoGlobs := config.ResolveAllowedRepoGlobs(e.Loaded.ServiceRelDir, e.Loaded.Config.AllowedPaths, opts.AllowPaths)

	if len(statusEntries) > 0 && !opts.AllowDirtyBaseline {
		return nil, errors.New("DIRTY_BASELINE: working tree has uncommitted changes (commit/stash or pass --allow-dirty-baseline)")
	}

	var dirtyManifest string
	if len(statusEntries) > 0 && opts.AllowDirtyBaseline {
		m, err := state.BuildSourceManifest(
			ctx, e.Git, e.Loaded.ServiceRelDir, baseSHA,
			allowedRepoGlobs, e.Loaded.Config.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		)
		if err != nil {
			return nil, err
		}
		dirtyManifest = m.CanonicalHash
	}

	baselineTests := opts.BaselineUnitTests
	if baselineTests <= 0 && e.Hooks.RunFastStackGates != nil {
		runIDTmp := newRunID()
		tmpStore, err := state.OpenRunStore(e.Git.RepoRoot, runIDTmp)
		if err == nil {
			defer os.RemoveAll(tmpStore.RunDir)
			n, gerr := e.Hooks.RunFastStackGates(ctx, e.Loaded.ServiceDir, tmpStore.ReportsDir(), &e.Loaded.Config)
			if gerr != nil {
				return nil, fmt.Errorf("BASE_BRANCH_BROKEN: %w", gerr)
			}
			baselineTests = n
		}
	}
	if baselineTests <= 0 {
		return nil, errors.New("BASELINE_PARSE_ZERO: baseline unit test count must be > 0")
	}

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

	initState := map[string]any{
		"schema_version":            1,
		"run_id":                    runID,
		"repo_id":                   store.RepoID,
		"base_sha":                  baseSHA,
		"service_rel_dir":           e.Loaded.ServiceRelDir,
		"slug":                      sanitizeSlug(opts.Slug),
		"status":                    "RUNNING",
		"tier":                      effectiveTier,
		"requested_tier":            reqTier,
		"detected_tier":             provTier,
		"configured_tier":           0,
		"ai_tier":                   0,
		"architect":                 "PENDING",
		"verify_fast":               "PENDING",
		"verify_full":               "PENDING",
		"audit":                     "PENDING",
		"qa_edits_allowed":          false,
		"needs_qa_rerun":            false,
		"allow_policy_change":       opts.AllowPolicyChange,
		"allow_dirty_baseline":      opts.AllowDirtyBaseline,
		"baseline_unit_tests":       baselineTests,
		"allowed_paths":             allowedRepoGlobs,
		"protected_paths":           e.Loaded.Config.ProtectedPaths,
		"policy_manifest_digest":    policyDigest,
		"protected_inputs_manifest": protDigest,
		"dirty_baseline_manifest":   dirtyManifest,
		"gate_results":              map[string]string{},
		"quality_metrics":           map[string]any{},
	}
	st, err := store.AppendEvent("RUN_STARTED", initState)
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:          true,
		RunID:       st.RunID,
		RunDir:      store.RunDir,
		Stage:       "start",
		Status:      "READY",
		Tier:        st.Tier,
		Attempt:     1,
		MaxAttempts: 1,
		NextStep:    "steps/01-architect.md",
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
	if err := config.ValidateJSON("impact-map.schema.json", raw); err != nil {
		retries := st.SchemaRetries + 1
		patch := map[string]any{"schema_retries": retries}
		status := "FAIL"
		if retries >= 3 {
			patch["status"] = "ESCALATED"
			patch["escalation_reason"] = "MAX_SCHEMA_RETRIES_EXCEEDED"
			status = "ESCALATED"
		}
		st, _ = store.AppendEvent("STATE_PATCH", patch)
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "check-architect",
			Status:          status,
			Reason:          "SCHEMA_VALIDATION_FAILED",
			Tier:            st.Tier,
			Attempt:         retries,
			MaxAttempts:     3,
			NextStep:        "steps/01-architect.md",
			DistilledErrors: []string{err.Error()},
		}, nil
	}

	var im struct {
		ProposedTier        int      `json:"proposed_tier"`
		TargetFiles         []string `json:"target_files"`
		BlockingAmbiguities []any    `json:"blocking_ambiguities"`
		RequiresADRSignoff  bool     `json:"requires_adr_signoff"`
	}
	_ = json.Unmarshal(raw, &im)

	aiTier := classifier.ClassifyTargetPaths(st.ServiceRelDir, im.TargetFiles, im.ProposedTier, &e.Loaded.Config)
	if aiTier > st.AITier {
		st.AITier = aiTier
	}
	newTier := classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, st.RequestedTier, st.AITier)

	archState := "GREEN"
	respStatus := "READY"
	nextStep := "steps/02-developer.md"
	pendingFile := ""
	if len(im.BlockingAmbiguities) > 0 || (newTier == 2 && im.RequiresADRSignoff) {
		archState = "NEEDS_CLARIFICATION"
		respStatus = "NEEDS_CLARIFICATION"
		nextStep = "stage-1.5-clarify"
		pendingFile = filepath.Join(store.RunDir, "impact-map.json")
	}

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"architect":      archState,
		"ai_tier":        st.AITier,
		"tier":           newTier,
		"schema_retries": 0,
		"status":         map[bool]string{true: "NEEDS_CLARIFICATION", false: "RUNNING"}[archState == "NEEDS_CLARIFICATION"],
	})
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:               true,
		RunID:            st.RunID,
		RunDir:           store.RunDir,
		Stage:            "check-architect",
		Status:           respStatus,
		Tier:             st.Tier,
		Attempt:          1,
		MaxAttempts:      3,
		NextStep:         nextStep,
		PendingInputFile: pendingFile,
	}, nil
}

// SaveAnswers executes Stage 1.5, validating answers.json, merging into impact-map.json, and unlocking Stage 2.
func (e *Engine) SaveAnswers(ctx context.Context, runID, answersPath string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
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
	_ = json.Unmarshal(ansRaw, &ans)
	im["resolved_answers"] = ans.Answers
	mergedIM, _ := json.MarshalIndent(im, "", "  ")
	if err := config.ValidateJSON("impact-map.schema.json", mergedIM); err != nil {
		return nil, err
	}
	if err := store.WriteRunFile("impact-map.json", mergedIM); err != nil {
		return nil, err
	}

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"architect": "GREEN",
		"status":    "RUNNING",
	})
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:          true,
		RunID:       st.RunID,
		RunDir:      store.RunDir,
		Stage:       "save-answers",
		Status:      "READY",
		Tier:        st.Tier,
		Attempt:     1,
		MaxAttempts: 1,
		NextStep:    "steps/02-developer.md",
	}, nil
}

// ApproveDeps records the developer's interactive confirmation of the changed lockfile SHA-256 digest.
func (e *Engine) ApproveDeps(ctx context.Context, runID, digest string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"approved_lockfile_digest": digest,
		"status":                   "RUNNING",
	})
	if err != nil {
		return nil, err
	}
	return &Response{
		OK:             true,
		RunID:          st.RunID,
		RunDir:         store.RunDir,
		Stage:          "approve-deps",
		Status:         "APPROVED",
		Tier:           st.Tier,
		LockfileDigest: digest,
		NextStep:       "rtam verify-fast",
	}, nil
}

// VerifyFast executes Stage 3 fast deterministic gates with canonical manifest invariance.
func (e *Engine) VerifyFast(ctx context.Context, runID string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := assertArchitectReady(st); err != nil {
		return nil, err
	}

	mStart, err := gates.VerifyManifestInvariance(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		"", st.ProtectedInputsManifest,
	)
	if err != nil {
		return nil, err
	}

	// Update binding tier monotonically from real diff.
	detectedTier, err := classifier.ClassifyDiff(ctx, e.Git, st.BaseSHA, st.ServiceRelDir, mStart.Entries, &e.Loaded.Config)
	if err != nil {
		return nil, err
	}
	if detectedTier > st.DetectedTier {
		st.DetectedTier = detectedTier
	}
	newTier := classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, st.RequestedTier, st.AITier)

	// Gate 1: Two-Pass Anti-Cheat.
	if err := gates.CheckPolicyTamper(ctx, e.Git, st.ServiceRelDir, st.PolicyManifestDigest, mStart.Entries, st.AllowPolicyChange); err != nil {
		return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "POLICY_TAMPER_DETECTED", []string{err.Error()})
	}
	if err := gates.CheckSuppressionTokens(ctx, e.Git, st.BaseSHA, mStart.Entries, e.Loaded.Config.AntiCheat.ExtraSuppressionPatterns); err != nil {
		return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "SUPPRESSION_TOKEN_DETECTED", []string{err.Error()})
	}

	// Assert manifest unchanged after Anti-Cheat.
	if _, err := gates.VerifyManifestInvariance(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		mStart.CanonicalHash, st.ProtectedInputsManifest,
	); err != nil {
		return nil, err
	}

	// Gate 2: Scoped gitleaks dir --no-git.
	if e.Hooks.RunSecretScan != nil {
		if err := e.Hooks.RunSecretScan(ctx, store.TempGitleaksDir()); err != nil {
			return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "SECRET_DETECTED", DistillLogs(err.Error(), nil))
		}
	} else if len(mStart.Entries) > 0 {
		if err := gates.RunScopedGitleaks(ctx, e.Git.RepoRoot, store.TempGitleaksDir(), e.Loaded.Config.GateImage, e.CIMode, mStart.Entries); err != nil {
			var mErr *gates.MissingToolError
			if errors.As(err, &mErr) {
				return nil, err
			}
			return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "SECRET_DETECTED", DistillLogs(err.Error(), nil))
		}
	}

	// Gate 3: Immediate Lockfile Digest Check.
	lockDigest, changed, err := gates.ComputeLockfileDigest(e.Git.RepoRoot, st.ServiceRelDir, mStart.Entries, e.Loaded.Config.RiskTriggers.Lockfiles)
	if err != nil {
		return nil, err
	}
	if changed && lockDigest != st.ApprovedLockfileDigest {
		var depNotes []string
		if e.Hooks.RunDependencyScan != nil {
			if summary, derr := e.Hooks.RunDependencyScan(ctx, mStart.Entries); derr != nil {
				depNotes = append(depNotes, derr.Error())
			} else if summary != "" {
				depNotes = append(depNotes, summary)
			}
		}
		st, err = store.AppendEvent("STATE_PATCH", map[string]any{
			"status": "NEEDS_DEPENDENCY_APPROVAL",
			"tier":   newTier,
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "verify-fast",
			Status:          "NEEDS_DEPENDENCY_APPROVAL",
			Reason:          "LOCKFILE_CHANGED",
			Tier:            newTier,
			Attempt:         st.FastGateAttempts,
			MaxAttempts:     3,
			NextStep:        "rtam approve-deps --run-id " + st.RunID,
			TreeHash:        mStart.CanonicalHash,
			LockfileDigest:  lockDigest,
			DistilledErrors: depNotes,
		}, nil
	}

	// Gate 4: Stack fast gates (with RTAM_REPORTS_DIR exported).
	if e.Hooks.RunFastStackGates != nil {
		executedTests, gerr := e.Hooks.RunFastStackGates(ctx, e.Loaded.ServiceDir, store.ReportsDir(), &e.Loaded.Config)
		if gerr != nil {
			// Still verify manifest wasn't mutated mid-gate before returning failure.
			if _, invErr := gates.VerifyManifestInvariance(
				ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
				st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
				mStart.CanonicalHash, st.ProtectedInputsManifest,
			); invErr != nil {
				return nil, invErr
			}
			return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "FAST_GATE_FAILED", DistillLogs(gerr.Error(), nil))
		}
		if executedTests > 0 && executedTests < st.BaselineUnitTests {
			return e.handleVerifyFastFailure(store, st, newTier, mStart.CanonicalHash, "TEST_COUNT_FLOOR_VIOLATED", []string{
				fmt.Sprintf("executed unit tests (%d) dropped below Stage 0 baseline (%d)", executedTests, st.BaselineUnitTests),
			})
		}
	}

	// Final M_start == M_after invariance check before marking verify_fast GREEN.
	mEnd, err := gates.VerifyManifestInvariance(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		mStart.CanonicalHash, st.ProtectedInputsManifest,
	)
	if err != nil {
		return nil, err
	}

	qaAllowed := false
	nextStep := "rtam verify-full"
	if newTier > 0 {
		if st.ConvergenceRound == 0 {
			qaAllowed = true
			nextStep = "steps/03-qa.md"
		} else {
			qaAllowed = st.NeedsQARerun
			if qaAllowed {
				nextStep = "steps/03-qa.md"
			}
		}
	}

	gateResults := copyMap(st.GateResults)
	gateResults["anti_cheat"] = "PASS"
	gateResults["gitleaks"] = "PASS"
	gateResults["verify_fast"] = "PASS"

	if err := SavePreQARecords(store, mEnd); err != nil {
		return nil, err
	}

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_fast":      "GREEN",
		"verify_full":      "STALE",
		"audit":            "STALE",
		"green_manifest":   "",
		"detected_tier":    st.DetectedTier,
		"tier":             newTier,
		"pre_qa_manifest":  mEnd.CanonicalHash,
		"qa_edits_allowed": qaAllowed,
		"gate_results":     gateResults,
		"status":           "RUNNING",
	})
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:           true,
		RunID:        st.RunID,
		RunDir:       store.RunDir,
		Stage:        "verify-fast",
		Status:       "PASS",
		Tier:         st.Tier,
		Attempt:      st.FastGateAttempts + 1,
		MaxAttempts:  3,
		NeedsQARerun: st.NeedsQARerun,
		NextStep:     nextStep,
		TreeHash:     mEnd.CanonicalHash,
	}, nil
}

func (e *Engine) handleVerifyFastFailure(store *state.Store, st *state.RunState, tier int, treeHash, code string, errs []string) (*Response, error) {
	attempts := st.FastGateAttempts + 1
	if attempts < 3 {
		st, err := store.AppendEvent("STATE_PATCH", map[string]any{
			"fast_gate_attempts": attempts,
			"verify_fast":        "FAILED",
			"tier":               tier,
		})
		if err != nil {
			return nil, err
		}
		return &Response{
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
		}, nil
	}

	// Failure 3 (attempts >= 3): Round 0 escalates; Stage 5 fires Trigger A.
	if st.ConvergenceRound == 0 {
		st, err := store.AppendEvent("STATE_PATCH", map[string]any{
			"fast_gate_attempts": attempts,
			"verify_fast":        "FAILED",
			"tier":               tier,
			"status":             "ESCALATED",
			"escalation_reason":  "MAX_RETRIES_EXCEEDED",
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
			Reason:          "MAX_RETRIES_EXCEEDED",
			Tier:            tier,
			Attempt:         attempts,
			MaxAttempts:     3,
			TreeHash:        treeHash,
			DistilledErrors: errs,
		}, nil
	}

	return e.triggerStage5Exhaustion(store, st, tier, treeHash, "fast-gate attempts exhausted: "+code, errs)
}

// VerifyFull executes Stage 3.8 full gates, ownership enforcement, post-QA re-verification, and bounded routing.
func (e *Engine) VerifyFull(ctx context.Context, runID string, minTierOverride *int) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := assertArchitectReady(st); err != nil {
		return nil, err
	}
	if st.VerifyFast != "GREEN" {
		return nil, errors.New("FAST_GATE_STALE: verify-fast must be GREEN before running verify-full")
	}

	tier := st.Tier
	if minTierOverride != nil && *minTierOverride > tier {
		tier = classifier.EffectiveTier(st.DetectedTier, st.ConfiguredTier, *minTierOverride, st.AITier)
	}

	mQA, err := gates.VerifyManifestInvariance(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		"", st.ProtectedInputsManifest,
	)
	if err != nil {
		return nil, err
	}

	// Step 1: Ownership check against pre_qa_manifest using explicit qa_edits_allowed flag.
	if !st.QAEditsAllowed {
		if mQA.CanonicalHash != st.PreQAManifest {
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "ownership", "UNAUTHORIZED_EDIT", nil, []string{
				fmt.Sprintf("UNAUTHORIZED_EDIT: repository changed after verify-fast while qa_edits_allowed=false (want %s, got %s)", st.PreQAManifest, mQA.CanonicalHash),
			})
		}
	} else if mQA.CanonicalHash != st.PreQAManifest {
		// Compare against a reconstructed preQA manifest using base entries? We stored only pre_qa_manifest hash unless we check paths;
		// verify every changed path vs baseSHA outside preQA if we saved preQA records, or check non-test paths in delta.
		preRecords, err := e.loadPreQARecords(store)
		if err != nil || preRecords == nil {
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "ownership", "OWNERSHIP_VIOLATION", mQA.VerifiedFiles, []string{
				"OWNERSHIP_VIOLATION: pre-qa manifest records missing or unreadable while qa_edits_allowed=true",
			})
		}
		viol, oerr := CheckQAOwnership(st.ServiceRelDir, preRecords, mQA, e.Loaded.Config.TestPaths)
		if oerr != nil {
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "ownership", "OWNERSHIP_VIOLATION", viol, []string{oerr.Error()})
		}

		// Mandatory Post-QA Fast-Gate Re-Verification when M_qa != M_start.
		if err := gates.CheckPolicyTamper(ctx, e.Git, st.ServiceRelDir, st.PolicyManifestDigest, mQA.Entries, st.AllowPolicyChange); err != nil {
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "anticheat", "POLICY_TAMPER_DETECTED", mQA.VerifiedFiles, []string{err.Error()})
		}
		if err := gates.CheckSuppressionTokens(ctx, e.Git, st.BaseSHA, mQA.Entries, e.Loaded.Config.AntiCheat.ExtraSuppressionPatterns); err != nil {
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "anticheat", "SUPPRESSION_TOKEN_DETECTED", mQA.VerifiedFiles, []string{err.Error()})
		}
		if e.Hooks.RunSecretScan != nil {
			if err := e.Hooks.RunSecretScan(ctx, store.TempGitleaksDir()); err != nil {
				return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "qa_secret_or_lint", "SECRET_DETECTED", mQA.VerifiedFiles, DistillLogs(err.Error(), nil))
			}
		} else if len(mQA.Entries) > 0 {
			if err := gates.RunScopedGitleaks(ctx, e.Git.RepoRoot, store.TempGitleaksDir(), e.Loaded.Config.GateImage, e.CIMode, mQA.Entries); err != nil {
				var mErr *gates.MissingToolError
				if errors.As(err, &mErr) {
					return nil, err
				}
				return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "qa_secret_or_lint", "SECRET_DETECTED", mQA.VerifiedFiles, DistillLogs(err.Error(), nil))
			}
		}
		if e.Hooks.RunFastStackGates != nil {
			executedTests, gerr := e.Hooks.RunFastStackGates(ctx, e.Loaded.ServiceDir, store.ReportsDir(), &e.Loaded.Config)
			if gerr != nil {
				return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "qa_compile_or_fixture", "POST_QA_FAST_GATE_FAILED", mQA.VerifiedFiles, DistillLogs(gerr.Error(), nil))
			}
			if executedTests > 0 && executedTests < st.BaselineUnitTests {
				return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "qa_compile_or_fixture", "TEST_COUNT_FLOOR_VIOLATED", mQA.VerifiedFiles, []string{
					fmt.Sprintf("post-QA executed unit tests (%d) dropped below baseline (%d)", executedTests, st.BaselineUnitTests),
				})
			}
		}
	}

	// Step 2+: Full gates (SCA, Contracts, ArchFitness, Mutation, Integration, DAST).
	gateResults := copyMap(st.GateResults)
	if e.Hooks.RunFullStackGates != nil {
		fullRes, ferr := e.Hooks.RunFullStackGates(ctx, e.Loaded.ServiceDir, store.ReportsDir(), tier, &e.Loaded.Config)
		if ferr != nil {
			if _, invErr := gates.VerifyManifestInvariance(
				ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
				st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
				mQA.CanonicalHash, st.ProtectedInputsManifest,
			); invErr != nil {
				return nil, invErr
			}
			return e.handleVerifyFullFailure(store, st, tier, mQA.CanonicalHash, "runtime_assertion", "FULL_GATE_FAILED", nil, DistillLogs(ferr.Error(), nil))
		}
		for k, v := range fullRes {
			gateResults[k] = v
		}
	} else {
		// Record explicit SKIPPED / NOT_APPLICABLE statuses (never PASS for unrun optional gates).
		if tier == 0 {
			gateResults["integration"] = "SKIPPED"
			gateResults["dast"] = "SKIPPED"
		} else {
			if hasHTTPSurface(e.Loaded.Config.Service.ExposedSurfaces) {
				if tier == 1 && !e.CIMode {
					gateResults["dast"] = "SKIPPED"
				}
			} else {
				gateResults["dast"] = "NOT_APPLICABLE"
			}
		}
	}

	// Final M_qa == M_after invariance check before sealing green_manifest.
	mEnd, err := gates.VerifyManifestInvariance(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
		mQA.CanonicalHash, st.ProtectedInputsManifest,
	)
	if err != nil {
		return nil, err
	}

	gateResults["verify_full"] = "PASS"
	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_full":         "GREEN",
		"qa_edits_allowed":    false,
		"stage5_full_repairs": 0,
		"green_manifest":      mEnd.CanonicalHash,
		"candidate_manifest":  mEnd.CanonicalHash,
		"verified_files":      mEnd.VerifiedFiles,
		"tier":                tier,
		"gate_results":        gateResults,
		"status":              "RUNNING",
	})
	if err != nil {
		return nil, err
	}

	nextStep := "steps/04-spec-audit.md"
	if tier > 0 {
		nextStep = "steps/04-spec-audit.md + steps/05-security-audit.md"
	}
	attempt, maxAttempts := st.FullGateAttempts+1, 3
	if st.ConvergenceRound > 0 {
		attempt, maxAttempts = st.Stage5FullRepairs+1, 1
	}
	return &Response{
		OK:            true,
		RunID:         st.RunID,
		RunDir:        store.RunDir,
		Stage:         "verify-full",
		Status:        "PASS",
		Tier:          st.Tier,
		Attempt:       attempt,
		MaxAttempts:   maxAttempts,
		NextStep:      nextStep,
		TreeHash:      mEnd.CanonicalHash,
		VerifiedFiles: mEnd.VerifiedFiles,
	}, nil
}

func (e *Engine) handleVerifyFullFailure(
	store *state.Store,
	st *state.RunState,
	tier int,
	treeHash string,
	step string,
	failureKind string,
	offendingFiles []string,
	errs []string,
) (*Response, error) {
	decision := AttributeVerifyFullFailure(step, failureKind, offendingFiles, st.QAEditsAllowed, st.QARetries, st.ServiceRelDir, e.Loaded.Config.TestPaths)
	if decision.Abort {
		st, err := store.AppendEvent("STATE_PATCH", map[string]any{
			"verify_full":       "FAILED",
			"status":            "ESCALATED",
			"escalation_reason": decision.Reason,
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "verify-full",
			Status:          "ESCALATED",
			Reason:          failureKind,
			Tier:            tier,
			TreeHash:        treeHash,
			DistilledErrors: errs,
		}, nil
	}

	// Budget checks: round 0 uses full_gate_attempts (max 3); Stage 5 uses stage5_full_repairs (max 1).
	if st.ConvergenceRound == 0 {
		attempts := st.FullGateAttempts + 1
		if attempts >= 3 {
			st, err := store.AppendEvent("STATE_PATCH", map[string]any{
				"full_gate_attempts": attempts,
				"verify_full":        "FAILED",
				"status":             "ESCALATED",
				"escalation_reason":  "MAX_FULL_GATE_RETRIES_EXCEEDED",
			})
			if err != nil {
				return nil, err
			}
			return &Response{
				OK:              false,
				RunID:           st.RunID,
				RunDir:          store.RunDir,
				Stage:           "verify-full",
				Status:          "ESCALATED",
				Reason:          "MAX_FULL_GATE_RETRIES_EXCEEDED",
				Tier:            tier,
				Attempt:         attempts,
				MaxAttempts:     3,
				TreeHash:        treeHash,
				DistilledErrors: errs,
			}, nil
		}

		patch := map[string]any{
			"full_gate_attempts": attempts,
			"verify_full":        "FAILED",
		}
		if decision.Target == RouteQA {
			patch["qa_edits_allowed"] = true
			patch["qa_retries"] = st.QARetries + 1
		} else {
			patch["verify_fast"] = "STALE"
			patch["qa_edits_allowed"] = false
			patch["fast_gate_attempts"] = 0
		}
		st, err := store.AppendEvent("STATE_PATCH", patch)
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "verify-full",
			Status:          "FAIL",
			Reason:          decision.Reason,
			Tier:            tier,
			Attempt:         attempts,
			MaxAttempts:     3,
			NextStep:        string(decision.Target),
			TreeHash:        treeHash,
			DistilledErrors: errs,
		}, nil
	}

	// Stage 5 (convergence_round > 0): 1 local repair allowed; 2nd failure triggers Trigger A.
	if st.Stage5FullRepairs >= 1 {
		return e.triggerStage5Exhaustion(store, st, tier, treeHash, "stage-5 verify-full repair exhausted: "+decision.Reason, errs)
	}

	patch := map[string]any{
		"stage5_full_repairs": st.Stage5FullRepairs + 1,
		"verify_full":         "FAILED",
	}
	if decision.Target == RouteQA {
		patch["qa_edits_allowed"] = true
		patch["qa_retries"] = st.QARetries + 1
	} else {
		patch["verify_fast"] = "STALE"
		patch["qa_edits_allowed"] = false
		patch["fast_gate_attempts"] = 0
	}
	st, err := store.AppendEvent("STATE_PATCH", patch)
	if err != nil {
		return nil, err
	}
	return &Response{
		OK:              false,
		RunID:           st.RunID,
		RunDir:          store.RunDir,
		Stage:           "verify-full",
		Status:          "FAIL",
		Reason:          decision.Reason,
		Tier:            tier,
		Attempt:         1,
		MaxAttempts:     1,
		NextStep:        string(decision.Target),
		TreeHash:        treeHash,
		DistilledErrors: errs,
	}, nil
}

// CheckAudit executes Stage 4–5 validation, fingerprinting, Trigger B regression check, and verified_files emission.
func (e *Engine) CheckAudit(ctx context.Context, runID string) (*Response, error) {
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := assertArchitectReady(st); err != nil {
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

	var allFindings []state.FingerprintedFinding
	verdictFiles := []string{"spec-verdict.json"}
	if st.Tier > 0 {
		verdictFiles = append(verdictFiles, "security-verdict.json")
	}
	for _, vf := range verdictFiles {
		raw, rerr := store.ReadRunFile(vf)
		if rerr != nil {
			return nil, fmt.Errorf("read %s: %w", vf, rerr)
		}
		if verr := config.ValidateJSON("verdict.schema.json", raw); verr != nil {
			retries := st.SchemaRetries + 1
			patch := map[string]any{"schema_retries": retries}
			status := "FAIL"
			if retries >= 3 {
				patch["status"] = "ESCALATED"
				patch["escalation_reason"] = "MAX_SCHEMA_RETRIES_EXCEEDED"
				status = "ESCALATED"
			}
			st, _ = store.AppendEvent("STATE_PATCH", patch)
			return &Response{
				OK:              false,
				RunID:           st.RunID,
				RunDir:          store.RunDir,
				Stage:           "check-audit",
				Status:          status,
				Reason:          "SCHEMA_VALIDATION_FAILED",
				Tier:            st.Tier,
				Attempt:         retries,
				MaxAttempts:     3,
				DistilledErrors: []string{verr.Error()},
			}, nil
		}
		var doc struct {
			Status   string                       `json:"status"`
			Findings []state.FingerprintedFinding `json:"findings"`
		}
		_ = json.Unmarshal(raw, &doc)
		if doc.Status != "APPROVED" {
			hasBlocker := false
			for _, f := range doc.Findings {
				if f.Severity == "BLOCKER" {
					hasBlocker = true
					break
				}
			}
			if !hasBlocker {
				allFindings = append(allFindings, state.FingerprintedFinding{
					Category:           "AUDIT_VERDICT",
					Severity:           "BLOCKER",
					File:               vf,
					InvariantOrExploit: fmt.Sprintf("%s returned status %q with no BLOCKER findings", vf, doc.Status),
				})
			}
		}
		allFindings = append(allFindings, doc.Findings...)
	}

	blockers, nits := SplitAndSortFindings(allFindings)
	if len(blockers) == 0 {
		gateResults := copyMap(st.GateResults)
		gateResults["audit"] = "PASS"
		st, err = store.AppendEvent("STATE_PATCH", map[string]any{
			"audit":          "GREEN",
			"schema_retries": 0,
			"logged_nits":    nits,
			"verified_files": cur.VerifiedFiles,
			"gate_results":   gateResults,
			"status":         "GREEN",
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:            true,
			RunID:         st.RunID,
			RunDir:        store.RunDir,
			Stage:         "check-audit",
			Status:        "PASS",
			Tier:          st.Tier,
			TreeHash:      st.GreenManifest,
			VerifiedFiles: st.VerifiedFiles,
			NITs:          nits,
			NextStep:      "git add -- <verified_files> && git commit && rtam verify-commit",
		}, nil
	}

	// Blockers found: immediately invalidate GREEN flags and clear green_manifest = "".
	regressed := false
	regReason := ""
	if st.ConvergenceRound > 0 {
		regressed, regReason = EvaluateAuditRegression(st.AcceptedFindings, blockers)
	}

	if regressed {
		nextRound := st.ConvergenceRound + 1
		needsQA := NeedsQARerun(blockers, cur.Entries)
		status := "REGRESSION_ROLLED_BACK"
		runStatus := "RUNNING"
		reason := "AUDIT_REGRESSION"
		if st.ConvergenceRound >= 3 {
			status = "ESCALATED"
			runStatus = "ESCALATED"
			reason = "MAX_CONVERGENCE_ROUNDS_EXCEEDED"
		}
		snapPath := filepath.Join(store.RunDir, "snapshots", fmt.Sprintf("round-%d", st.ConvergenceRound))
		_ = store.AppendLedger(fmt.Sprintf("## Round %d — AUDIT_REGRESSION\n- Reason: %s\n- Reference snapshot: `%s`\n", st.ConvergenceRound, regReason, snapPath))

		st, err = store.AppendEvent("AUDIT_REGRESSION", map[string]any{
			"reason": regReason,
			"state_patch": map[string]any{
				"verify_fast":         "STALE",
				"verify_full":         "STALE",
				"audit":               "FAILED",
				"green_manifest":      "",
				"convergence_round":   nextRound,
				"fast_gate_attempts":  0,
				"stage5_full_repairs": 0,
				"qa_retries":          0,
				"schema_retries":      0,
				"needs_qa_rerun":      needsQA,
				"status":              runStatus,
				"escalation_reason":   map[bool]string{true: reason, false: ""}[runStatus == "ESCALATED"],
			},
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:              false,
			RunID:           st.RunID,
			RunDir:          store.RunDir,
			Stage:           "check-audit",
			Status:          status,
			Reason:          reason,
			Tier:            st.Tier,
			Attempt:         st.ConvergenceRound,
			MaxAttempts:     3,
			NextStep:        "steps/02-developer.md",
			Blockers:        blockers,
			NITs:            nits,
			DistilledErrors: []string{regReason + " (reference snapshot: " + snapPath + ")"},
		}, nil
	}

	// Non-regressing blockers or initial Stage 4 failure.
	if st.ConvergenceRound >= 3 {
		st, err = store.AppendEvent("STATE_PATCH", map[string]any{
			"verify_fast":       "STALE",
			"verify_full":       "STALE",
			"audit":             "FAILED",
			"green_manifest":    "",
			"status":            "ESCALATED",
			"escalation_reason": "MAX_CONVERGENCE_ROUNDS_EXCEEDED",
		})
		if err != nil {
			return nil, err
		}
		return &Response{
			OK:          false,
			RunID:       st.RunID,
			RunDir:      store.RunDir,
			Stage:       "check-audit",
			Status:      "ESCALATED",
			Reason:      "MAX_CONVERGENCE_ROUNDS_EXCEEDED",
			Tier:        st.Tier,
			Attempt:     3,
			MaxAttempts: 3,
			Blockers:    blockers,
			NITs:        nits,
		}, nil
	}

	nextRound := st.ConvergenceRound + 1
	needsQA := NeedsQARerun(blockers, cur.Entries)
	snapPath, err := store.SaveSnapshot(nextRound, e.Git.RepoRoot, st.ServiceRelDir, cur.Entries, st.ProtectedPaths)
	if err != nil {
		return nil, err
	}
	_ = store.AppendLedger(fmt.Sprintf("## Round %d — Blockers (%d)\n- Checkpoint manifest: `%s`\n- Reference snapshot: `%s`\n", nextRound, len(blockers), st.CandidateManifest, snapPath))

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"verify_fast":                  "STALE",
		"verify_full":                  "STALE",
		"audit":                        "FAILED",
		"green_manifest":               "",
		"recovery_checkpoint_manifest": st.CandidateManifest,
		"accepted_findings":            blockers,
		"logged_nits":                  nits,
		"convergence_round":            nextRound,
		"fast_gate_attempts":           0,
		"stage5_full_repairs":          0,
		"qa_retries":                   0,
		"schema_retries":               0,
		"needs_qa_rerun":               needsQA,
		"status":                       "RUNNING",
	})
	if err != nil {
		return nil, err
	}

	return &Response{
		OK:           false,
		RunID:        st.RunID,
		RunDir:       store.RunDir,
		Stage:        "check-audit",
		Status:       "CHANGES_REQUESTED",
		Tier:         st.Tier,
		Attempt:      nextRound,
		MaxAttempts:  3,
		NeedsQARerun: needsQA,
		NextStep:     "steps/02-developer.md",
		Blockers:     blockers,
		NITs:         nits,
	}, nil
}

// VerifyCommit performs idempotent, read-only post-commit verification against green_manifest.
func (e *Engine) VerifyCommit(ctx context.Context, runID, commitRef string) (*Response, error) {
	store, st, unlock, err := e.openRunWithMode(ctx, runID, true)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := assertArchitectReady(st); err != nil {
		return nil, err
	}
	if st.VerifyFast != "GREEN" || st.VerifyFull != "GREEN" || st.Audit != "GREEN" || st.GreenManifest == "" {
		return nil, errors.New("GATES_NOT_GREEN: all gates must be GREEN before verify-commit")
	}

	if commitRef == "" {
		commitRef = "HEAD"
	}
	commitSHA, err := e.Git.RevParse(ctx, commitRef)
	if err != nil {
		return nil, err
	}
	anc, err := e.Git.IsAncestor(ctx, st.BaseSHA, commitSHA)
	if err != nil {
		return nil, err
	}
	if !anc {
		return e.invalidateCommit(store, st, commitSHA, "BASE_SHA_ANCESTRY_BROKEN: base_sha is not an ancestor of commit")
	}

	net, err := state.BuildCommittedNetManifest(ctx, e.Git, st.ServiceRelDir, st.BaseSHA, commitSHA, st.AllowedPaths, st.ProtectedPaths)
	if err != nil {
		return e.invalidateCommit(store, st, commitSHA, "COMMIT_MANIFEST_MISMATCH: "+err.Error())
	}
	if net.CanonicalHash != st.GreenManifest {
		return e.invalidateCommit(store, st, commitSHA, fmt.Sprintf("COMMIT_MANIFEST_MISMATCH: committed net diff (%s) != green_manifest (%s)", net.CanonicalHash, st.GreenManifest))
	}

	evDoc, err := BuildEvidence(st, "LOCAL_INFORMATIVE", commitSHA, RTAMVersion, e.Loaded.Config.GateImage, false, "", "")
	if err != nil {
		return nil, err
	}
	evJSON, _ := json.MarshalIndent(evDoc, "", "  ")
	if err := store.WriteRunFile("evidence.json", append(evJSON, '\n')); err != nil {
		return nil, err
	}
	imRaw, _ := store.ReadRunFile("impact-map.json")
	prMD := RenderPREvidenceMarkdown(evDoc, imRaw)
	if err := store.WriteRunFile("pr-evidence.md", []byte(prMD)); err != nil {
		return nil, err
	}

	st, err = store.AppendEvent("STATE_PATCH", map[string]any{
		"status":     "COMPLETED",
		"commit_sha": commitSHA,
	})
	if err != nil {
		return nil, err
	}

	_ = state.EmitTelemetry(store.RootDir, state.TelemetryRecord{
		RunID:             st.RunID,
		RepoID:            st.RepoID,
		CommitSHA:         commitSHA,
		Tier:              st.Tier,
		FastGateAttempts:  st.FastGateAttempts,
		FullGateAttempts:  st.FullGateAttempts,
		ConvergenceRounds: st.ConvergenceRound,
		BlockersCount:     len(st.AcceptedFindings),
		NITsCount:         len(st.LoggedNITs),
		Outcome:           "COMPLETED",
		QualityMetrics:    st.QualityMetrics,
	})

	return &Response{
		OK:            true,
		RunID:         st.RunID,
		RunDir:        store.RunDir,
		Stage:         "verify-commit",
		Status:        "COMPLETED",
		Tier:          st.Tier,
		TreeHash:      net.CanonicalHash,
		EvidenceFile:  filepath.Join(store.RunDir, "pr-evidence.md"),
		VerifiedFiles: net.VerifiedFiles,
		NITs:          st.LoggedNITs,
	}, nil
}

func (e *Engine) invalidateCommit(store *state.Store, st *state.RunState, commitSHA, reason string) (*Response, error) {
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

func (e *Engine) triggerStage5Exhaustion(store *state.Store, st *state.RunState, tier int, treeHash, detail string, errs []string) (*Response, error) {
	nextRound := st.ConvergenceRound + 1
	status := "STAGE5_GATE_EXHAUSTED"
	runStatus := "RUNNING"
	if st.ConvergenceRound >= 3 {
		status = "ESCALATED"
		runStatus = "ESCALATED"
	}
	snapPath := filepath.Join(store.RunDir, "snapshots", fmt.Sprintf("round-%d", st.ConvergenceRound))
	_ = store.AppendLedger(fmt.Sprintf("## Round %d — STAGE5_GATE_EXHAUSTED\n- Detail: %s\n- Reference snapshot: `%s`\n", st.ConvergenceRound, detail, snapPath))

	st, err := store.AppendEvent("STAGE5_GATE_EXHAUSTED", map[string]any{
		"detail": detail,
		"state_patch": map[string]any{
			"verify_fast":         "STALE",
			"verify_full":         "STALE",
			"audit":               "FAILED",
			"green_manifest":      "",
			"tier":                tier,
			"convergence_round":   nextRound,
			"fast_gate_attempts":  0,
			"stage5_full_repairs": 0,
			"qa_retries":          0,
			"status":              runStatus,
			"escalation_reason":   map[bool]string{true: "STAGE5_GATE_EXHAUSTED", false: ""}[runStatus == "ESCALATED"],
		},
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
		Reason:          "STAGE5_GATE_EXHAUSTED",
		Tier:            tier,
		Attempt:         st.ConvergenceRound,
		MaxAttempts:     3,
		NextStep:        "steps/02-developer.md",
		TreeHash:        treeHash,
		DistilledErrors: append(errs, "reference snapshot: "+snapPath),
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
	return state.BuildSourceManifest(
		ctx, e.Git, st.ServiceRelDir, st.BaseSHA,
		st.AllowedPaths, st.ProtectedPaths, e.Loaded.Config.Manifest.ExcludedBuildDirs,
	)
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
		return errors.New("CLARIFICATION_PENDING: run `rtam save-answers` before proceeding")
	default:
		return errors.New("ARCHITECT_PENDING: run `rtam check-architect` before proceeding")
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
	var b [2]byte
	_, _ = rand.Read(b[:])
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
