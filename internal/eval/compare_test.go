package eval

import (
	"strings"
	"testing"
)

func TestCompareScorecards(t *testing.T) {
	base := &Scorecard{Recall: 1.0, FalsePositiveRate: 0.0}
	okDelta := CompareScorecards(base, &Scorecard{Recall: 1.0, FalsePositiveRate: 0.0})
	if okDelta.Regressed || !strings.Contains(okDelta.Summary, "EVAL_OK") {
		t.Fatalf("expected EVAL_OK, got %+v", okDelta)
	}
	regRecall := CompareScorecards(base, &Scorecard{Recall: 0.8, FalsePositiveRate: 0.0})
	if !regRecall.Regressed || !strings.Contains(regRecall.Summary, "EVAL_REGRESSION") {
		t.Fatalf("expected recall regression, got %+v", regRecall)
	}
	regFP := CompareScorecards(base, &Scorecard{Recall: 1.0, FalsePositiveRate: 0.2})
	if !regFP.Regressed {
		t.Fatalf("expected FP regression, got %+v", regFP)
	}
}
