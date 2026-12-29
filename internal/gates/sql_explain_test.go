package gates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestParseExplainOutputAcrossDialects(t *testing.T) {
	// SQLite: index scan passes, bare SCAN fails.
	if f := ParseExplainOutput("sqlite", "SEARCH users USING INDEX idx_email (email=?)"); len(f) != 0 {
		t.Fatalf("expected indexed sqlite query clean, got %v", f)
	}
	if f := ParseExplainOutput("sqlite", "SCAN users USING COVERING INDEX idx_all"); len(f) != 0 {
		t.Fatalf("expected covering index scan clean, got %v", f)
	}
	if f := ParseExplainOutput("sqlite", "SCAN orders"); len(f) != 1 || !strings.Contains(f[0], "orders") {
		t.Fatalf("expected sqlite full table scan finding, got %v", f)
	}

	// Postgres: Seq Scan fails, Index Scan passes.
	if f := ParseExplainOutput("postgres", "Index Scan using users_pkey on users"); len(f) != 0 {
		t.Fatalf("expected postgres Index Scan clean, got %v", f)
	}
	if f := ParseExplainOutput("postgres", "Seq Scan on orders  (cost=0.00..15.00 rows=500 width=32)"); len(f) != 1 || !strings.Contains(f[0], "orders") {
		t.Fatalf("expected postgres Seq Scan finding, got %v", f)
	}

	// MySQL: type=ALL fails.
	if f := ParseExplainOutput("mysql", "| 1 | SIMPLE | orders | NULL | ALL | NULL | NULL |"); len(f) != 1 {
		t.Fatalf("expected mysql ALL scan finding, got %v", f)
	}
	if f := ParseExplainOutput("mysql", "| 1 | SIMPLE | orders | NULL | ref | idx_user | idx_user |"); len(f) != 0 {
		t.Fatalf("expected mysql ref scan clean, got %v", f)
	}
}

func TestRunLiveSQLExplainSQLitePassAndFail(t *testing.T) {
	repo := t.TempDir()
	migDir := filepath.Join(repo, "db", "migrations")
	qDir := filepath.Join(repo, "db", "queries")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(qDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(migDir, "001_init.sql"), "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INT);")
	writeFile(t, filepath.Join(qDir, "list.sql"), "SELECT id FROM orders WHERE user_id = 1;")

	cfg := &config.RepoConfig{
		Contracts: config.ContractsConfig{
			Migrations:           "db/migrations",
			SQLDialect:           "sqlite",
			SQLExplainEnabled:    true,
			SQLExplainQueriesDir: "db/queries",
		},
	}
	entries := []state.ChangedEntry{{Path: "db/queries/list.sql", Status: "M"}}

	// Disabled -> SKIPPED.
	offCfg := &config.RepoConfig{}
	if res, err := RunLiveSQLExplain(context.Background(), SQLExplainReq{RepoRoot: repo, Entries: entries, Config: offCfg}); err != nil || res.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED when disabled, got res=%+v err=%v", res, err)
	}

	// Indexed -> PASS.
	res, err := RunLiveSQLExplain(context.Background(), SQLExplainReq{
		RepoRoot: repo, Entries: entries, Config: cfg,
		ExecFunc: func(_ context.Context, _ string, args []string, _ string) (string, error) {
			if len(args) > 1 && strings.Contains(args[1], "EXPLAIN") {
				return "SEARCH orders USING INDEX idx_user (user_id=?)", nil
			}
			return "", nil
		},
	})
	if err != nil || res.Status != "PASS" || res.Queries != 1 {
		t.Fatalf("expected PASS with 1 query, got res=%+v err=%v", res, err)
	}

	// Full table scan -> FAIL.
	res, err = RunLiveSQLExplain(context.Background(), SQLExplainReq{
		RepoRoot: repo, Entries: entries, Config: cfg,
		ExecFunc: func(_ context.Context, _ string, args []string, _ string) (string, error) {
			if len(args) > 1 && strings.Contains(args[1], "EXPLAIN") {
				return "SCAN orders", nil
			}
			return "", nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "SQL_FULL_TABLE_SCAN") || res.Status != "FAIL" {
		t.Fatalf("expected SQL_FULL_TABLE_SCAN, got res=%+v err=%v", res, err)
	}

	// Postgres DSN missing -> SKIPPED; configured DSN -> PASS and Seq Scan FAIL.
	pgCfg := &config.RepoConfig{Contracts: config.ContractsConfig{SQLDialect: "postgres", SQLExplainEnabled: true, SQLExplainQueriesDir: "db/queries"}}
	if r, e := RunLiveSQLExplain(context.Background(), SQLExplainReq{RepoRoot: repo, Entries: entries, Config: pgCfg}); e != nil || r.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED without postgres DSN, got %+v %v", r, e)
	}
	pgCfg.Contracts.SQLExplainDSN = "postgres://example/test"
	if r, e := RunLiveSQLExplain(context.Background(), SQLExplainReq{
		RepoRoot: repo, Entries: entries, Config: pgCfg,
		ExecFunc: func(context.Context, string, []string, string) (string, error) {
			return "Index Scan using idx_user on orders", nil
		},
	}); e != nil || r.Status != "PASS" {
		t.Fatalf("expected postgres PASS, got %+v %v", r, e)
	}
	if r, e := RunLiveSQLExplain(context.Background(), SQLExplainReq{
		RepoRoot: repo, Entries: entries, Config: pgCfg,
		ExecFunc: func(context.Context, string, []string, string) (string, error) {
			return "Seq Scan on orders (cost=0..10)", nil
		},
	}); e == nil || r.Status != "FAIL" {
		t.Fatalf("expected postgres Seq Scan FAIL, got %+v %v", r, e)
	}

	// MySQL DSN path (both tab-delimited default mysql -e output and -t pipe output).
	myCfg := &config.RepoConfig{Contracts: config.ContractsConfig{SQLDialect: "mysql", SQLExplainEnabled: true, SQLExplainQueriesDir: "db/queries", SQLExplainDSN: "mysql://u:p@localhost:3306/db"}}
	if r, e := RunLiveSQLExplain(context.Background(), SQLExplainReq{
		RepoRoot: repo, Entries: entries, Config: myCfg,
		ExecFunc: func(context.Context, string, []string, string) (string, error) {
			return "1\tSIMPLE\torders\tNULL\tALL\tNULL\tNULL", nil
		},
	}); e == nil || r.Status != "FAIL" {
		t.Fatalf("expected mysql tab-delimited ALL FAIL, got %+v %v", r, e)
	}
	if _, args, _ := buildExplainInvocation("mysql", "mysql://localhost:3306/db", "SELECT 1"); len(args) == 0 {
		t.Fatal("expected mysql args for passwordless URL")
	}

	// Auto-detect dialect from manifest + defaultExplainExec sanity check.
	writeFile(t, filepath.Join(repo, "go.mod"), "module x\nrequire modernc.org/sqlite v1.0.0\n")
	if d := resolveExplainDialect(repo, ".", ""); d != "sqlite" {
		t.Fatalf("expected sqlite auto-detect, got %q", d)
	}
	if out, e := defaultExplainExec(context.Background(), "echo", []string{"ok"}, ""); e != nil || !strings.Contains(out, "ok") {
		t.Fatalf("defaultExplainExec failed: %q %v", out, e)
	}
}
