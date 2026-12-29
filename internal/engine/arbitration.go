package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/state"
)

var categoryPrecedence = map[string]int{
	"Security / Data Integrity": 1,
	"Backward Compatibility":    2,
	"Spec / Contract":           3,
	"Performance / Resources":   4,
	"Style":                     5,
}

var categoryWeight = map[string]int{
	"Security / Data Integrity": 10,
	"Backward Compatibility":    7,
	"Spec / Contract":           5,
	"Performance / Resources":   3,
	"Style":                     1,
}

// FingerprintFinding always computes a canonical SHA-256 fingerprint from normalized finding fields
// so callers/auditors cannot spoof fingerprints to evade regression detection.
func FingerprintFinding(f *state.FingerprintedFinding) {
	inv := strings.ToLower(strings.TrimSpace(f.InvariantOrExploit))
	if len(inv) > 80 {
		inv = inv[:80]
	}
	material := fmt.Sprintf("%s|%s|%s|%s|%s", f.Category, f.Severity, f.File, f.Symbol, inv)
	sum := sha256.Sum256([]byte(material))
	f.Fingerprint = hex.EncodeToString(sum[:])[:16]
}

// SplitAndSortFindings fingerprints, separates BLOCKER vs NIT, and sorts blockers by strict precedence.
func SplitAndSortFindings(all []state.FingerprintedFinding) (blockers []state.FingerprintedFinding, nits []state.FingerprintedFinding) {
	for i := range all {
		f := all[i]
		FingerprintFinding(&f)
		if f.Severity == "BLOCKER" {
			blockers = append(blockers, f)
		} else {
			nits = append(nits, f)
		}
	}
	sort.SliceStable(blockers, func(i, j int) bool {
		pi := precedenceOf(blockers[i].Category)
		pj := precedenceOf(blockers[j].Category)
		if pi != pj {
			return pi < pj
		}
		if blockers[i].File != blockers[j].File {
			return blockers[i].File < blockers[j].File
		}
		return blockers[i].Line < blockers[j].Line
	})
	sort.SliceStable(nits, func(i, j int) bool {
		if nits[i].File != nits[j].File {
			return nits[i].File < nits[j].File
		}
		return nits[i].Line < nits[j].Line
	})
	return blockers, nits
}

// EvaluateAuditRegression checks whether newBlockers regressed relative to acceptedFindings.
func EvaluateAuditRegression(accepted, newBlockers []state.FingerprintedFinding) (bool, string) {
	if len(accepted) == 0 {
		return false, ""
	}
	acceptedSet := make(map[string]bool, len(accepted))
	prevMinPrec := 99
	prevScore := 0
	for _, a := range accepted {
		if a.Severity != "BLOCKER" {
			continue
		}
		FingerprintFinding(&a)
		acceptedSet[a.Fingerprint] = true
		if p := precedenceOf(a.Category); p < prevMinPrec {
			prevMinPrec = p
		}
		prevScore += weightOf(a.Category)
	}

	newMinPrec := 99
	newScore := 0
	for _, nb := range newBlockers {
		FingerprintFinding(&nb)
		if nb.Category == "Security / Data Integrity" && !acceptedSet[nb.Fingerprint] {
			return true, "new Security / Data Integrity blocker introduced (" + nb.Fingerprint + ")"
		}
		if p := precedenceOf(nb.Category); p < newMinPrec {
			newMinPrec = p
		}
		newScore += weightOf(nb.Category)
	}

	if newMinPrec < prevMinPrec {
		return true, "maximum blocker severity increased"
	}
	if newScore > prevScore {
		return true, fmt.Sprintf("severity-weighted blocker score increased (%d -> %d)", prevScore, newScore)
	}
	return false, ""
}

// NeedsQARerun returns true if blockers or changed files touch contracts, migrations, auth, or error paths.
func NeedsQARerun(blockers []state.FingerprintedFinding, entries []state.ChangedEntry) bool {
	for _, b := range blockers {
		if b.TouchesContractOrError {
			return true
		}
		inv := strings.ToLower(b.InvariantOrExploit)
		for _, kw := range []string{"contract", "schema", "openapi", "proto", "migration", "auth", "tenant", "error", "status", "timeout"} {
			if strings.Contains(inv, kw) {
				return true
			}
		}
	}
	for _, e := range entries {
		low := strings.ToLower(e.Path)
		for _, kw := range []string{"openapi", ".proto", "migration", "auth", "controller", "handler", "router"} {
			if strings.Contains(low, kw) {
				return true
			}
		}
	}
	return false
}

func precedenceOf(cat string) int {
	if p, ok := categoryPrecedence[cat]; ok {
		return p
	}
	return 99
}

func weightOf(cat string) int {
	if w, ok := categoryWeight[cat]; ok {
		return w
	}
	return 1
}
