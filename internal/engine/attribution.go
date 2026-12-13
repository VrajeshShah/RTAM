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

// AttributionReq bundles inputs for AttributeVerifyFullFailure.
type AttributionReq struct {
	Step           string
	FailureKind    string
	OffendingFiles []string
	QAEditsAllowed bool
	QARetries      int
	ServiceRelDir  string
	TestPaths      []string
}

// AttributeVerifyFullFailure implements the complete 8-gate attribution table.
func AttributeVerifyFullFailure(req AttributionReq) RouteDecision {
	var target RouteTarget
	reason := req.FailureKind

	switch req.Step {
	case "ownership":
		if req.FailureKind == "OWNERSHIP_VIOLATION" {
			if req.QARetries >= 1 {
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
		if req.QAEditsAllowed && len(req.OffendingFiles) > 0 && allInsideTestPaths(req.ServiceRelDir, req.OffendingFiles, req.TestPaths) {
			target = RouteQA
		} else {
			target = RouteDeveloper
		}

	case "qa_compile_or_fixture", "qa_secret_or_lint":
		if req.QAEditsAllowed {
			target = RouteQA
		} else {
			target = RouteDeveloper
		}

	default:
		target = RouteDeveloper
	}

	if target == RouteQA && req.QARetries >= 1 {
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
