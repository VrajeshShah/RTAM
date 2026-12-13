package engine

import (
	"github.com/rtam-dev/rtam/internal/config"
)

// RouteTarget identifies the stage prompt routed on a verify-full failure.
type RouteTarget string

const (
	RouteQA        RouteTarget = "steps/03-qa.md"
	RouteDeveloper RouteTarget = "steps/02-developer.md"
	RouteAbort     RouteTarget = "ABORT"
)

// RouteDecision holds the deterministic attribution decision for verify-full failures.
type RouteDecision struct {
	Target RouteTarget
	Reason string
	Abort  bool
}

// AttributeVerifyFullFailure implements the complete 8-gate attribution table.
func AttributeVerifyFullFailure(
	step string,
	failureKind string,
	offendingFiles []string,
	qaEditsAllowed bool,
	qaRetries int,
	serviceRelDir string,
	testPaths []string,
) RouteDecision {
	var target RouteTarget
	reason := failureKind

	switch step {
	case "ownership":
		if failureKind == "OWNERSHIP_VIOLATION" {
			if qaRetries >= 1 {
				return RouteDecision{
					Target: RouteAbort,
					Reason: "OWNERSHIP_VIOLATION: QA violated test_paths ownership on retry",
					Abort:  true,
				}
			}
			return RouteDecision{Target: RouteQA, Reason: "OWNERSHIP_VIOLATION"}
		}
		return RouteDecision{Target: RouteDeveloper, Reason: "UNAUTHORIZED_EDIT"}

	case "anticheat", "sleep_clock":
		if qaEditsAllowed && len(offendingFiles) > 0 && allInsideTestPaths(serviceRelDir, offendingFiles, testPaths) {
			target = RouteQA
		} else {
			target = RouteDeveloper
		}

	case "qa_compile_or_fixture", "qa_secret_or_lint":
		if qaEditsAllowed {
			target = RouteQA
		} else {
			target = RouteDeveloper
		}

	case "sca", "contracts", "opa", "arch_fitness", "mutation", "dast", "runtime_assertion", "flake":
		target = RouteDeveloper

	default:
		target = RouteDeveloper
	}

	// Fallback rule: whenever attribution selects 03-qa.md and qa_retries >= 1, route to 02-developer.md instead.
	if target == RouteQA && qaRetries >= 1 {
		target = RouteDeveloper
		reason = reason + " (qa_retries exhausted; routed to developer)"
	}

	return RouteDecision{Target: target, Reason: reason}
}

func allInsideTestPaths(serviceRelDir string, files, testPaths []string) bool {
	for _, f := range files {
		rel, ok := config.StripServiceRelDir(f, serviceRelDir)
		if !ok || !config.MatchesAny(testPaths, rel) {
			return false
		}
	}
	return true
}
