package eval

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rtam-dev/rtam/internal/state"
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
	md := RenderMarkdownScorecard(sc)
	if md == "" {
		t.Fatal("expected non-empty markdown scorecard")
	}

	// Cover SQL destructive fallback + CREATE INDEX without CONCURRENTLY + RunSuite bad dir.
	r := t.TempDir()
	migDir := filepath.Join(r, "db", "migrations")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(migDir, "001.sql"), []byte("CREATE INDEX idx_a ON t(a);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkSQLDestructiveFallback(r, ".", []state.ChangedEntry{{Path: "db/migrations/001.sql", Status: "A"}}, "db/migrations"); err == nil {
		t.Fatal("expected CREATE INDEX violation")
	}
	if err := os.WriteFile(filepath.Join(migDir, "002.sql"), []byte("DROP TABLE t;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkSQLDestructiveFallback(r, ".", []state.ChangedEntry{{Path: "db/migrations/002.sql", Status: "A"}}, "db/migrations"); err == nil {
		t.Fatal("expected DROP TABLE violation")
	}
	if err := checkSQLDestructiveFallback(r, ".", []state.ChangedEntry{{Path: "db/migrations/001.sql", Status: "D"}}, "db/migrations"); err != nil {
		t.Fatalf("expected deleted migration skipped, got %v", err)
	}
	if err := checkSQLDestructiveFallback(r, ".", nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := RunSuite(ctx, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected missing cases dir error")
	}
}
