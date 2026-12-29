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
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

var defaultLockfileNames = map[string]bool{
	"go.sum": true, "package-lock.json": true, "pnpm-lock.yaml": true,
	"yarn.lock": true, "bun.lock": true, "bun.lockb": true,
	"poetry.lock": true, "uv.lock": true, "cargo.lock": true,
}

// FindOutOfScopeFiles returns changed source files outside impact-map.json target_files.
// Test paths, lockfiles, and common generated files are automatically allowed.
func FindOutOfScopeFiles(impactMapRaw []byte, entries []state.ChangedEntry, cfg *config.RepoConfig, serviceRelDir string) []string {
	if len(impactMapRaw) == 0 || len(entries) == 0 {
		return nil
	}
	var im struct {
		TargetFiles []string `json:"target_files"`
	}
	if json.Unmarshal(impactMapRaw, &im) != nil || len(im.TargetFiles) == 0 {
		return nil
	}
	allowed := map[string]bool{}
	for _, tf := range im.TargetFiles {
		allowed[filepath.ToSlash(filepath.Clean(tf))] = true
	}
	var testGlobs, lockGlobs []string
	if cfg != nil {
		testGlobs = cfg.TestPaths
		lockGlobs = cfg.RiskTriggers.Lockfiles
	}
	var extra []string
	for _, e := range entries {
		extra = appendIfOutOfScope(extra, e.Path, serviceRelDir, allowed, testGlobs, lockGlobs)
		if e.OldPath != "" {
			extra = appendIfOutOfScope(extra, e.OldPath, serviceRelDir, allowed, testGlobs, lockGlobs)
		}
	}
	sort.Strings(extra)
	return dedupeSortedStrings(extra)
}

func appendIfOutOfScope(extra []string, rawPath, serviceRelDir string, allowed map[string]bool, testGlobs, lockGlobs []string) []string {
	norm := filepath.ToSlash(filepath.Clean(rawPath))
	rel := norm
	if serviceRelDir != "" && serviceRelDir != "." {
		rel = strings.TrimPrefix(norm, filepath.ToSlash(serviceRelDir)+"/")
	}
	if allowed[norm] || allowed[rel] || isAutoAllowedScopeFile(rel, testGlobs, lockGlobs) {
		return extra
	}
	return append(extra, norm)
}

func dedupeSortedStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := []string{in[0]}
	for i := 1; i < len(in); i++ {
		if in[i] != in[i-1] {
			out = append(out, in[i])
		}
	}
	return out
}

func isAutoAllowedScopeFile(rel string, testGlobs, lockGlobs []string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if defaultLockfileNames[base] ||
		strings.HasSuffix(base, "_gen.go") ||
		strings.HasSuffix(base, ".pb.go") ||
		strings.HasSuffix(base, ".d.ts") {
		return true
	}
	for _, g := range testGlobs {
		if config.GlobMatch(g, rel) {
			return true
		}
	}
	for _, g := range lockGlobs {
		if config.GlobMatch(g, rel) {
			return true
		}
	}
	return false
}

// ScopeAdd appends approved target files to impact-map.json and logs SCOPE_EXPANDED
// without resetting Stage 1 Architect state (prevents bounce-loop token waste).
func (e *Engine) ScopeAdd(ctx context.Context, runID string, files []string) (*Response, error) {
	return e.ScopeAddWithReason(ctx, runID, files, "")
}

// ScopeAddWithReason appends target files to impact-map.json, updates intent-confirmation.json
// impact_map_hash if present, and logs a tamper-evident SCOPE_EXPANDED event with optional reason.
func (e *Engine) ScopeAddWithReason(ctx context.Context, runID string, files []string, reason string) (*Response, error) {
	if len(files) == 0 {
		return nil, errors.New("at least one file path is required")
	}
	store, st, unlock, err := e.openLockedRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	imPath := filepath.Join(store.RunDir, "impact-map.json")
	raw, err := os.ReadFile(imPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	targets, added := mergeUniqueTargetFiles(doc["target_files"], files)
	if len(added) > 0 {
		doc["target_files"] = targets
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		updatedRaw := append(out, '\n')
		if err := os.WriteFile(imPath, updatedRaw, state.FilePerm); err != nil {
			return nil, err
		}
		updateIntentConfirmationHash(store, updatedRaw)
		trimmedReason := strings.TrimSpace(reason)
		if trimmedReason == "" {
			trimmedReason = "scope expansion"
		}
		expanded := append([]state.ExpandedScopeEntry(nil), st.ExpandedScope...)
		expanded = append(expanded, state.ExpandedScopeEntry{
			Files: added, Reason: trimmedReason, AddedAt: time.Now().UTC().Format(time.RFC3339),
		})
		if _, err := store.AppendEvent("SCOPE_EXPANDED", map[string]any{
			"added_files":    added,
			"reason":         trimmedReason,
			"expanded_scope": expanded,
		}); err != nil {
			return nil, err
		}
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "scope-add",
		Status: "SCOPE_UPDATED", Tier: st.Tier,
		NextStep: "rtam run fast --run-id " + st.RunID,
	}, nil
}

func updateIntentConfirmationHash(store *state.Store, impactMapRaw []byte) {
	icRaw, err := store.ReadRunFile("intent-confirmation.json")
	if err != nil {
		return
	}
	var rec map[string]any
	if json.Unmarshal(icRaw, &rec) != nil {
		return
	}
	sum := sha256.Sum256(impactMapRaw)
	rec["impact_map_hash"] = hex.EncodeToString(sum[:])
	if updated, err := json.MarshalIndent(rec, "", "  "); err == nil {
		_ = store.WriteRunFile("intent-confirmation.json", updated)
	}
}

func assertArchitectAndIntent(store *state.Store, st *state.RunState) error {
	if err := assertArchitectReady(st); err != nil {
		return err
	}
	return verifyIntentConfirmationHash(store, st)
}

func verifyIntentConfirmationHash(store *state.Store, st *state.RunState) error {
	if !st.IntentConfirmed || st.IntentConfirmedBy == "pre_approved" {
		return nil
	}
	icRaw, err := store.ReadRunFile("intent-confirmation.json")
	if err != nil {
		return fmt.Errorf("INTENT_DRIFT_DETECTED: cannot read intent-confirmation.json: %w", err)
	}
	var rec struct {
		ImpactMapHash string `json:"impact_map_hash"`
	}
	if err := json.Unmarshal(icRaw, &rec); err != nil || rec.ImpactMapHash == "" {
		return errors.New("INTENT_DRIFT_DETECTED: invalid or missing impact_map_hash in intent-confirmation.json; re-run `rtam run architect` and `rtam run confirm`")
	}
	imRaw, err := store.ReadRunFile("impact-map.json")
	if err != nil {
		return fmt.Errorf("INTENT_DRIFT_DETECTED: cannot read impact-map.json: %w", err)
	}
	sum := sha256.Sum256(imRaw)
	if hex.EncodeToString(sum[:]) != rec.ImpactMapHash {
		return errors.New("INTENT_DRIFT_DETECTED: impact-map.json changed after intent confirmation; re-run `rtam run architect` and `rtam run confirm`")
	}
	return nil
}

func mergeUniqueTargetFiles(rawExisting any, newFiles []string) (targets, added []string) {
	seen := map[string]bool{}
	if arr, ok := rawExisting.([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok {
				norm := filepath.ToSlash(filepath.Clean(s))
				seen[norm] = true
				targets = append(targets, norm)
			}
		}
	}
	for _, f := range newFiles {
		norm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(f)))
		if norm == "" || norm == "." || seen[norm] {
			continue
		}
		seen[norm] = true
		targets = append(targets, norm)
		added = append(added, norm)
	}
	return targets, added
}

func (e *Engine) checkSurgicalDiff(store *state.Store, st *state.RunState, entries []state.ChangedEntry, tier int) (warnings []string, errMsg string) {
	imRaw, err := os.ReadFile(filepath.Join(store.RunDir, "impact-map.json"))
	if err != nil {
		if tier >= 2 {
			return nil, fmt.Sprintf("SURGICAL_DIFF_ERROR: cannot read impact-map.json: %v", err)
		}
		return []string{fmt.Sprintf("SURGICAL_DIFF_ERROR: cannot read impact-map.json: %v", err)}, ""
	}
	extra := FindOutOfScopeFiles(imRaw, entries, &e.Loaded.Config, e.Loaded.ServiceRelDir)
	if len(extra) == 0 {
		return nil, ""
	}
	msg := fmt.Sprintf("SURGICAL_DIFF_OUT_OF_SCOPE: file(s) outside impact-map target_files: %s (revert them or run `rtam run scope-add --run-id %s --files %s --reason \"<why>\"`)",
		strings.Join(extra, ", "), st.RunID, strings.Join(extra, ","))
	if tier >= 2 {
		return nil, msg
	}
	return []string{msg}, ""
}
