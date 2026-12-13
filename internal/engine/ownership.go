package engine

import (
	"fmt"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

// CheckReadOnlyStage verifies that a read-only stage (Stage 1 or Stage 4) introduced zero repo changes.
func CheckReadOnlyStage(stage string, currentHash, expectedHash string, entries []state.ChangedEntry) error {
	if currentHash == expectedHash {
		return nil
	}
	var paths []string
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	return fmt.Errorf("READONLY_VIOLATION (%s): repository modified during read-only stage: %s", stage, strings.Join(paths, ", "))
}

// CheckQAOwnership verifies that all changes between preQA and current fall strictly within test_paths.
// Never mutates repo files; returns the exact unauthorized paths so callers can emit distilled_errors.
func CheckQAOwnership(serviceRelDir string, preQA, current *state.ManifestResult, testPaths []string) ([]string, error) {
	if preQA == nil {
		return nil, fmt.Errorf("FAST_GATE_STALE: pre_qa_manifest is missing")
	}
	if current.CanonicalHash == preQA.CanonicalHash {
		return nil, nil
	}

	preMap := make(map[string]state.FileRecord, len(preQA.Records))
	for _, r := range preQA.Records {
		preMap[r.Path] = r
	}
	curMap := make(map[string]state.FileRecord, len(current.Records))
	for _, r := range current.Records {
		curMap[r.Path] = r
	}

	var deltaPaths []string
	seen := map[string]bool{}
	for p, cr := range curMap {
		if pr, ok := preMap[p]; !ok || pr != cr {
			deltaPaths = append(deltaPaths, p)
		}
		seen[p] = true
	}
	for p := range preMap {
		if !seen[p] {
			deltaPaths = append(deltaPaths, p)
		}
	}

	var violations []string
	for _, p := range deltaPaths {
		rel := p
		if stripped, ok := config.StripServiceRelDir(p, serviceRelDir); ok {
			rel = stripped
		} else {
			violations = append(violations, p)
			continue
		}
		if !config.MatchesAny(testPaths, rel) {
			violations = append(violations, p)
		}
	}

	if len(violations) > 0 {
		return violations, fmt.Errorf("OWNERSHIP_VIOLATION: QA modified files outside test_paths: %s", strings.Join(violations, ", "))
	}
	return nil, nil
}
