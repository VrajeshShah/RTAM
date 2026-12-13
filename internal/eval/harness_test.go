package eval

import (
	"context"
	"path/filepath"
	"testing"
)

func TestGoldenEvalCorpusRecallAndZeroFalsePositives(t *testing.T) {
	ctx := context.Background()
	casesDir := filepath.Join("..", "..", "evals", "cases")
	sc, err := RunSuite(ctx, casesDir)
	if err != nil {
		t.Fatalf("RunSuite failed: %v", err)
	}
	if sc.TotalCases < 5 {
		t.Fatalf("expected >= 5 starter cases, got %d", sc.TotalCases)
	}
	if sc.PassedCases != sc.TotalCases {
		t.Fatalf("not all eval cases passed (%d/%d):\n%s", sc.PassedCases, sc.TotalCases, RenderMarkdownScorecard(sc))
	}
	if sc.Recall != 1.0 {
		t.Fatalf("expected recall 1.0, got %.2f", sc.Recall)
	}
	if sc.FalsePositiveRate != 0.0 {
		t.Fatalf("expected false-positive rate 0.0, got %.2f", sc.FalsePositiveRate)
	}
}
