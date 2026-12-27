package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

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
		norm := filepath.ToSlash(filepath.Clean(e.Path))
		rel := norm
		if serviceRelDir != "" && serviceRelDir != "." {
			rel = strings.TrimPrefix(norm, filepath.ToSlash(serviceRelDir)+"/")
		}
		if allowed[norm] || allowed[rel] || isAutoAllowedScopeFile(rel, testGlobs, lockGlobs) {
			continue
		}
		extra = append(extra, norm)
	}
	sort.Strings(extra)
	return extra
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
		if err := os.WriteFile(imPath, append(out, '\n'), state.FilePerm); err != nil {
			return nil, err
		}
		if _, err := store.AppendEvent("SCOPE_EXPANDED", map[string]any{"added_files": added}); err != nil {
			return nil, err
		}
	}
	return &Response{
		OK: true, RunID: st.RunID, RunDir: store.RunDir, Stage: "scope-add",
		Status: "SCOPE_UPDATED", Tier: st.Tier,
		NextStep: "rtam run fast --run-id " + st.RunID,
	}, nil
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
		return nil, ""
	}
	extra := FindOutOfScopeFiles(imRaw, entries, &e.Loaded.Config, e.Loaded.ServiceRelDir)
	if len(extra) == 0 {
		return nil, ""
	}
	msg := fmt.Sprintf("SURGICAL_DIFF_OUT_OF_SCOPE: file(s) outside impact-map target_files: %s (revert them or run `rtam run scope-add --run-id %s --files %s`)",
		strings.Join(extra, ", "), st.RunID, strings.Join(extra, ","))
	if tier >= 2 {
		return nil, msg
	}
	return []string{msg}, ""
}
