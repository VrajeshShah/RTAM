package state

import (
	"bytes"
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
)

const (
	DirPerm  os.FileMode = 0o700
	FilePerm os.FileMode = 0o600
)

// ErrStateLedgerCorrupted indicates non-recoverable tampering or corruption in events.jsonl.
var ErrStateLedgerCorrupted = errors.New("STATE_LEDGER_CORRUPTED")

// LedgerEvent represents one hash-chained entry in events.jsonl.
type LedgerEvent struct {
	Seq       int             `json:"seq"`
	PrevHash  string          `json:"prev_hash"`
	EventHash string          `json:"event_hash"`
	Timestamp string          `json:"timestamp"`
	EventType string          `json:"event_type"`
	Payload   json.RawMessage `json:"payload"`
}

// FingerprintedFinding represents one fingerprinted Stage 4 audit finding.
type FingerprintedFinding struct {
	Fingerprint            string `json:"fingerprint"`
	Severity               string `json:"severity"` // BLOCKER | NIT
	Category               string `json:"category"`
	File                   string `json:"file"`
	Line                   int    `json:"line"`
	Symbol                 string `json:"symbol,omitempty"`
	InvariantOrExploit     string `json:"invariant_or_exploit"`
	CallerMitigationProof  string `json:"caller_mitigation_proof"`
	SuggestedFix           string `json:"suggested_fix,omitempty"`
	TouchesContractOrError bool   `json:"touches_contract_or_error_path,omitempty"`
}

// BreakingWaiver records an audited, digest-pinned waiver for one breaking SQL or OpenAPI finding.
type BreakingWaiver struct {
	Scope       string `json:"scope"`
	FilePath    string `json:"file_path"`
	Fingerprint string `json:"fingerprint"`
	DiffDigest  string `json:"diff_digest"`
	Summary     string `json:"summary"`
	Reason      string `json:"reason"`
	Actor       string `json:"actor"`
	ApprovedAt  string `json:"approved_at"`
}

// DecisionOption describes one actionable choice inside a DecisionCard.
type DecisionOption struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Pros        []string `json:"pros,omitempty"`
	Cons        []string `json:"cons,omitempty"`
	Risk        string   `json:"risk,omitempty"`
	Recommended bool     `json:"recommended,omitempty"`
	Command     string   `json:"command,omitempty"`
}

// DecisionCard summarizes a human decision point with evidence, blast radius, and trade-offs.
type DecisionCard struct {
	Kind        string           `json:"kind"`
	Title       string           `json:"title"`
	Summary     string           `json:"summary"`
	WhyNeeded   string           `json:"why_needed,omitempty"`
	Risk        string           `json:"risk,omitempty"`
	BlastRadius []string         `json:"blast_radius,omitempty"`
	Evidence    []string         `json:"evidence,omitempty"`
	Options     []DecisionOption `json:"options,omitempty"`
	NextCommand string           `json:"next_command,omitempty"`
}

// ApprovalRequest represents one unified human-approval card across deps, breaking, pipeline, and config scopes.
type ApprovalRequest struct {
	ApprovalID       string        `json:"approval_id"`
	Scope            string        `json:"scope"` // deps | breaking | pipeline | config
	Problem          string        `json:"problem"`
	Description      string        `json:"description"`
	ProposedSolution string        `json:"proposed_solution"`
	Risk             string        `json:"risk"` // medium | high
	Digest           string        `json:"digest"`
	Reason           string        `json:"reason,omitempty"`
	Actor            string        `json:"actor,omitempty"`
	ApprovedAt       string        `json:"approved_at,omitempty"`
	Decision         *DecisionCard `json:"decision,omitempty"`
}

// RunState is the deterministic projection rebuilt from events.jsonl.
type RunState struct {
	SchemaVersion              int                    `json:"schema_version"`
	RunID                      string                 `json:"run_id"`
	RepoID                     string                 `json:"repo_id"`
	BaseSHA                    string                 `json:"base_sha"`
	ServiceRelDir              string                 `json:"service_rel_dir"`
	Slug                       string                 `json:"slug"`
	Status                     string                 `json:"status"`
	EscalationReason           string                 `json:"escalation_reason,omitempty"`
	Tier                       int                    `json:"tier"`
	RequestedTier              int                    `json:"requested_tier"`
	DetectedTier               int                    `json:"detected_tier"`
	ConfiguredTier             int                    `json:"configured_tier"`
	AITier                     int                    `json:"ai_tier"`
	Architect                  string                 `json:"architect"`
	VerifyFast                 string                 `json:"verify_fast"`
	VerifyFull                 string                 `json:"verify_full"`
	Audit                      string                 `json:"audit"`
	QAEditsAllowed             bool                   `json:"qa_edits_allowed"`
	NeedsQARerun               bool                   `json:"needs_qa_rerun"`
	AllowPolicyChange          bool                   `json:"allow_policy_change"`
	AllowDirtyBaseline         bool                   `json:"allow_dirty_baseline"`
	BaselineUnitTests          int                    `json:"baseline_unit_tests"`
	HarnessDigest              string                 `json:"harness_digest,omitempty"`
	AllowedPaths               []string               `json:"allowed_paths,omitempty"`
	ProtectedPaths             []string               `json:"protected_paths,omitempty"`
	ApprovedLockfileDigest     string                 `json:"approved_lockfile_digest,omitempty"`
	ApprovedBreakingWaivers    []BreakingWaiver       `json:"approved_breaking_waivers,omitempty"`
	PendingBreakingFindings    []BreakingWaiver       `json:"pending_breaking_findings,omitempty"`
	PendingApprovals           []ApprovalRequest      `json:"pending_approvals,omitempty"`
	ApprovedApprovals          []ApprovalRequest      `json:"approved_approvals,omitempty"`
	ExpandedScope              []ExpandedScopeEntry   `json:"expanded_scope,omitempty"`
	PolicyManifestDigest       string                 `json:"policy_manifest_digest,omitempty"`
	PreQAManifest              string                 `json:"pre_qa_manifest,omitempty"`
	GreenManifest              string                 `json:"green_manifest,omitempty"`
	CandidateManifest          string                 `json:"candidate_manifest,omitempty"`
	RecoveryCheckpointManifest string                 `json:"recovery_checkpoint_manifest,omitempty"`
	ProtectedInputsManifest    string                 `json:"protected_inputs_manifest,omitempty"`
	DirtyBaselineManifest      string                 `json:"dirty_baseline_manifest,omitempty"`
	AcceptedFindings           []FingerprintedFinding `json:"accepted_findings,omitempty"`
	LoggedNITs                 []FingerprintedFinding `json:"logged_nits,omitempty"`
	VerifiedFiles              []string               `json:"verified_files,omitempty"`
	SchemaRetries              int                    `json:"schema_retries"`
	FastGateAttempts           int                    `json:"fast_gate_attempts"`
	FullGateAttempts           int                    `json:"full_gate_attempts"`
	Stage5FullRepairs          int                    `json:"stage5_full_repairs"`
	QARetries                  int                    `json:"qa_retries"`
	ConvergenceRound           int                    `json:"convergence_round"`
	LastEventHash              string                 `json:"last_event_hash,omitempty"`
	EventCount                 int                    `json:"event_count"`
	GateResults                map[string]string      `json:"gate_results,omitempty"`
	GateTimingsMS              map[string]int64       `json:"gate_timings_ms,omitempty"`
	FullGateCache              *FullGateCache         `json:"full_gate_cache,omitempty"`
	AutoResumeCount            int                    `json:"auto_resume_count,omitempty"`
	EscalationConfigDigest     string                 `json:"escalation_config_digest,omitempty"`
	EscalationWaiverCount      int                    `json:"escalation_waiver_count,omitempty"`
	QualityMetrics             map[string]any         `json:"quality_metrics,omitempty"`
	MutationResult             map[string]any         `json:"mutation_result,omitempty"`
	Capabilities               map[string]bool        `json:"capabilities,omitempty"`
	IntentConfirmed            bool                   `json:"intent_confirmed,omitempty"`
	IntentConfirmedBy          string                 `json:"intent_confirmed_by,omitempty"`
	CommitSHA                  string                 `json:"commit_sha,omitempty"`
}

// ExpandedScopeEntry records files appended via `rtam run scope-add` for PR evidence traceability.
type ExpandedScopeEntry struct {
	Files   []string `json:"files"`
	Reason  string   `json:"reason"`
	AddedAt string   `json:"added_at"`
}

// FullGateCache stores passing verify-full lane statuses keyed by (tree_hash, config_digest, tier)
// so non-CI re-runs skip already-green expensive lanes (like DAST) after waivers or unrelated failures.
type FullGateCache struct {
	TreeHash     string            `json:"tree_hash"`
	ConfigDigest string            `json:"config_digest"`
	Tier         int               `json:"tier"`
	Passed       map[string]string `json:"passed,omitempty"`
}

// Store manages isolated ~/.rtam/ storage for a repository run.
type Store struct {
	RootDir string
	RepoID  string
	RunID   string
	RunDir  string
}

// RTAMHome resolves ~/.rtam (honoring RTAM_HOME for isolated tests).
func RTAMHome() (string, error) {
	return config.RTAMHome()
}

func tempRoot() string {
	home, err := RTAMHome()
	if err != nil || home == "" {
		return ""
	}
	dir := filepath.Join(home, "tmp")
	if err := os.MkdirAll(dir, DirPerm); err != nil {
		return ""
	}
	return dir
}

// MkdirTemp creates an ephemeral directory under ~/.rtam/tmp (Docker/Podman-shareable on macOS).
func MkdirTemp(pattern string) (string, error) {
	return os.MkdirTemp(tempRoot(), pattern)
}

// CreateTemp creates an ephemeral file under ~/.rtam/tmp (Docker/Podman-shareable on macOS).
func CreateTemp(pattern string) (*os.File, error) {
	return os.CreateTemp(tempRoot(), pattern)
}

// ComputeRepoID returns the stable project identifier (ComputeWikiID) for repoRoot.
func ComputeRepoID(repoRoot string) string {
	return config.ComputeWikiID(context.Background(), repoRoot)
}

func validateRunID(runsRoot, runID string) (string, error) {
	id := strings.TrimSpace(runID)
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, `/\`) || filepath.Base(id) != id {
		return "", fmt.Errorf("INVALID_RUN_ID: %q", runID)
	}
	runDir := filepath.Join(runsRoot, id)
	rel, err := filepath.Rel(runsRoot, runDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("INVALID_RUN_ID: %q escapes %s", runID, runsRoot)
	}
	return runDir, nil
}

// OpenRunStore creates or opens a run directory under ~/.rtam/projects/<project_id>/runs/<run_id>/.
func OpenRunStore(repoRoot, runID string) (*Store, error) {
	rtamHome, err := RTAMHome()
	if err != nil {
		return nil, err
	}
	repoID, projDir, err := config.ProjectDir(context.Background(), repoRoot)
	if err != nil {
		return nil, err
	}
	runsRoot := filepath.Join(projDir, "runs")
	id := strings.TrimSpace(runID)
	runDir, err := validateRunID(runsRoot, id)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{
		rtamHome,
		filepath.Join(rtamHome, "projects"),
		projDir,
		runsRoot,
		runDir,
		filepath.Join(runDir, "reports"),
		filepath.Join(runDir, "snapshots"),
	} {
		if err := os.MkdirAll(d, DirPerm); err != nil {
			return nil, err
		}
		_ = os.Chmod(d, DirPerm)
	}
	return &Store{
		RootDir: rtamHome,
		RepoID:  repoID,
		RunID:   id,
		RunDir:  runDir,
	}, nil
}

// OpenExistingRunStore opens an existing run directory without creating missing directories.
func OpenExistingRunStore(repoRoot, runID string) (*Store, error) {
	rtamHome, err := RTAMHome()
	if err != nil {
		return nil, err
	}
	repoID, projDir, err := config.ProjectDir(context.Background(), repoRoot)
	if err != nil {
		return nil, err
	}
	runsRoot := filepath.Join(projDir, "runs")
	id := strings.TrimSpace(runID)
	runDir, err := validateRunID(runsRoot, id)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(runDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("run %s not found under %s", id, runsRoot)
	}
	return &Store{
		RootDir: rtamHome,
		RepoID:  repoID,
		RunID:   id,
		RunDir:  runDir,
	}, nil
}

// ReportsDir returns the per-run 0700 directory exported via RTAM_REPORTS_DIR.
func (s *Store) ReportsDir() string {
	return filepath.Join(s.RunDir, "reports")
}

// TempGitleaksDir returns an ephemeral 0700 directory for scoped `gitleaks dir --no-git`.
func (s *Store) TempGitleaksDir() string {
	return filepath.Join(s.RunDir, "tmp-gitleaks")
}

// Lock acquires an exclusive flock on run.lock (blocking unless nonBlocking is true).
func (s *Store) Lock(nonBlocking bool) (func(), error) {
	lockPath := filepath.Join(s.RunDir, "run.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		return nil, err
	}
	if err := acquireFileLock(f, nonBlocking); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire run.lock (%s): %w", lockPath, err)
	}
	return func() {
		_ = releaseFileLock(f)
		_ = f.Close()
	}, nil
}

// AppendEvent appends a hash-chained event to events.jsonl (with fsync), replays state, and atomically writes state.json.
func (s *Store) AppendEvent(eventType string, payload any) (*RunState, error) {
	st, events, err := s.LoadOrRecover()
	if err != nil {
		return nil, err
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	seq := len(events) + 1
	prevHash := ""
	if len(events) > 0 {
		prevHash = events[len(events)-1].EventHash
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	ev := LedgerEvent{
		Seq:       seq,
		PrevHash:  prevHash,
		Timestamp: ts,
		EventType: eventType,
		Payload:   rawPayload,
	}
	ev.EventHash = computeEventHash(ev)

	if err := applyEvent(st, ev); err != nil {
		return nil, err
	}
	st.LastEventHash = ev.EventHash
	st.EventCount = seq

	line, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')

	eventsPath := filepath.Join(s.RunDir, "events.jsonl")
	if existing, rerr := os.ReadFile(eventsPath); rerr == nil && len(existing) > 0 && existing[len(existing)-1] != '\n' {
		line = append([]byte{'\n'}, line...)
	}
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, FilePerm)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	if err := s.writeStateAtomic(st); err != nil {
		return nil, err
	}
	return st, nil
}

func newInitialRunState(runID, repoID string) *RunState {
	return &RunState{
		SchemaVersion:  1,
		RunID:          runID,
		RepoID:         repoID,
		Status:         "RUNNING",
		Architect:      "PENDING",
		VerifyFast:     "PENDING",
		VerifyFull:     "PENDING",
		Audit:          "PENDING",
		AllowedPaths:   []string{},
		ProtectedPaths: []string{},
		GateResults:    map[string]string{},
		QualityMetrics: map[string]any{},
	}
}

// LoadOrRecover validates events.jsonl (recovering from a truncated trailing line) and returns current RunState.
func (s *Store) LoadOrRecover() (*RunState, []LedgerEvent, error) {
	eventsPath := filepath.Join(s.RunDir, "events.jsonl")
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return newInitialRunState(s.RunID, s.RepoID), nil, nil
		}
		return nil, nil, err
	}
	if len(raw) == 0 {
		return newInitialRunState(s.RunID, s.RepoID), nil, nil
	}
	events, validEndOffset, truncatedTail, err := parseLedgerEvents(raw)
	if err != nil {
		return nil, nil, err
	}
	if truncatedTail {
		if err := truncateEventsFile(eventsPath, validEndOffset); err != nil {
			return nil, nil, err
		}
	}
	st, err := replayLedgerState(s.RunID, s.RepoID, events)
	if err != nil {
		return nil, nil, err
	}
	if err := s.ensureStateSynced(st); err != nil {
		return nil, nil, err
	}
	return st, events, nil
}

func parseLedgerEvents(raw []byte) ([]LedgerEvent, int, bool, error) {
	var events []LedgerEvent
	lines := bytes.Split(raw, []byte("\n"))
	validEndOffset := 0
	for idx, l := range lines {
		isLast := idx == len(lines)-1
		if len(l) == 0 {
			if !isLast {
				return nil, 0, false, fmt.Errorf("%w: empty line at %d", ErrStateLedgerCorrupted, idx+1)
			}
			continue
		}
		ev, isTruncated, err := parseSingleLedgerLine(l, idx, isLast, raw[len(raw)-1] != '\n', events)
		if err != nil {
			return nil, 0, false, err
		}
		if isTruncated {
			return events, validEndOffset, true, nil
		}
		events = append(events, ev)
		validEndOffset += len(l)
		if !isLast || raw[len(raw)-1] == '\n' {
			validEndOffset++
		}
	}
	return events, validEndOffset, false, nil
}

func parseSingleLedgerLine(line []byte, idx int, isLast, missingNewline bool, events []LedgerEvent) (LedgerEvent, bool, error) {
	var ev LedgerEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		if isLast {
			return LedgerEvent{}, true, nil
		}
		return LedgerEvent{}, false, fmt.Errorf("%w: invalid json at line %d: %v", ErrStateLedgerCorrupted, idx+1, err)
	}
	if isLast && missingNewline && ev.EventHash != computeEventHash(ev) {
		return LedgerEvent{}, true, nil
	}
	if ev.Seq != len(events)+1 {
		return LedgerEvent{}, false, fmt.Errorf("%w: unexpected seq %d (want %d)", ErrStateLedgerCorrupted, ev.Seq, len(events)+1)
	}
	expectedPrev := ""
	if len(events) > 0 {
		expectedPrev = events[len(events)-1].EventHash
	}
	if ev.PrevHash != expectedPrev {
		return LedgerEvent{}, false, fmt.Errorf("%w: broken prev_hash at seq %d", ErrStateLedgerCorrupted, ev.Seq)
	}
	if ev.EventHash != computeEventHash(ev) {
		return LedgerEvent{}, false, fmt.Errorf("%w: hash mismatch at seq %d", ErrStateLedgerCorrupted, ev.Seq)
	}
	return ev, false, nil
}

func truncateEventsFile(eventsPath string, validEndOffset int) error {
	f, err := os.OpenFile(eventsPath, os.O_WRONLY, FilePerm)
	if err != nil {
		return err
	}
	if err := f.Truncate(int64(validEndOffset)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func replayLedgerState(runID, repoID string, events []LedgerEvent) (*RunState, error) {
	st := newInitialRunState(runID, repoID)
	for _, ev := range events {
		if err := applyEvent(st, ev); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStateLedgerCorrupted, err)
		}
		st.LastEventHash = ev.EventHash
		st.EventCount = ev.Seq
	}
	return st, nil
}

func (s *Store) ensureStateSynced(replayed *RunState) error {
	statePath := filepath.Join(s.RunDir, "state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return s.writeStateAtomic(replayed)
	}
	var disk RunState
	if err := json.Unmarshal(raw, &disk); err != nil || disk.EventCount != replayed.EventCount || disk.LastEventHash != replayed.LastEventHash {
		return s.writeStateAtomic(replayed)
	}
	return nil
}

func (s *Store) writeStateAtomic(st *RunState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := config.ValidateJSON("state.schema.json", raw); err != nil {
		return err
	}

	statePath := filepath.Join(s.RunDir, "state.json")
	tmpPath := filepath.Join(s.RunDir, fmt.Sprintf(".state.json.tmp.%d", time.Now().UnixNano()))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, FilePerm)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, statePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if dir, err := os.Open(s.RunDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// SaveSnapshot writes a read-only reference snapshot for Stage 5 checkpoints under snapshots/round-<N>/.
func (s *Store) SaveSnapshot(round int, repoRoot, serviceRelDir string, entries []ChangedEntry, protectedPaths []string) (string, error) {
	snapDir := filepath.Join(s.RunDir, "snapshots", fmt.Sprintf("round-%d", round))
	if err := os.MkdirAll(snapDir, DirPerm); err != nil {
		return "", err
	}
	var deleted []string
	for _, e := range entries {
		if isProtectedPath(e.Path, serviceRelDir, protectedPaths) {
			continue
		}
		if e.Status == "D" {
			deleted = append(deleted, e.Path)
			continue
		}
		if e.Status == "R" && e.OldPath != "" {
			deleted = append(deleted, e.OldPath)
		}
		src := filepath.Join(repoRoot, filepath.FromSlash(e.Path))
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		dst := filepath.Join(snapDir, "files", filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(dst), DirPerm); err != nil {
			return "", err
		}
		if err := os.WriteFile(dst, data, FilePerm); err != nil {
			return "", err
		}
	}
	delRaw, err := json.MarshalIndent(map[string]any{"deleted_paths": deleted}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(snapDir, "deleted_paths.json"), delRaw, FilePerm); err != nil {
		return "", err
	}
	return snapDir, nil
}

// AppendLedger appends a human-readable entry to ledger.md.
func (s *Store) AppendLedger(markdown string) error {
	p := filepath.Join(s.RunDir, "ledger.md")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, FilePerm)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(markdown + "\n")
	return err
}

// WriteRunFile writes a 0600 JSON/text artifact inside the run directory.
func (s *Store) WriteRunFile(name string, data []byte) error {
	p := filepath.Join(s.RunDir, name)
	return os.WriteFile(p, data, FilePerm)
}

// ReadRunFile reads an artifact from the run directory.
func (s *Store) ReadRunFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.RunDir, name))
}

func computeEventHash(ev LedgerEvent) string {
	material := fmt.Sprintf("%d|%s|%s|%s|%s", ev.Seq, ev.PrevHash, ev.Timestamp, ev.EventType, string(ev.Payload))
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func applyEvent(st *RunState, ev LedgerEvent) error {
	var p map[string]any
	if len(ev.Payload) > 0 {
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return fmt.Errorf("invalid payload for %s: %w", ev.EventType, err)
		}
	}
	switch ev.EventType {
	case "RUN_STARTED":
		b, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, st)
	case "STATE_PATCH":
		return patchRunStateFields(st, p)
	case "SCOPE_EXPANDED":
		if _, ok := p["expanded_scope"]; ok {
			return patchRunStateFields(st, map[string]any{"expanded_scope": p["expanded_scope"]})
		}
		return nil
	default:
		if patch, ok := p["state_patch"].(map[string]any); ok {
			return patchRunStateFields(st, patch)
		}
		return nil
	}
}

func patchRunStateFields(st *RunState, patch map[string]any) error {
	cur, err := json.Marshal(st)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(cur, &m); err != nil {
		return err
	}
	for k, v := range patch {
		m[k] = v
	}
	merged, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(merged, st)
}
