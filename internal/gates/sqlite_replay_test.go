package gates

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplaySQLiteRebuildSkipsWhenUnconfigured(t *testing.T) {
	res, err := ReplaySQLiteRebuild(context.Background(), "", "", []string{"users"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Skipped {
		t.Fatalf("expected skipped result, got %+v", res)
	}
}

func TestReplaySQLiteRebuildDetectsParityAndFK(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not installed")
	}
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fixture.db")
	seed := `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
INSERT INTO users (id, email) VALUES (1, 'a@example.com'), (2, 'b@example.com');`
	if err := execSQLiteScript(ctx, dbPath, seed); err != nil {
		t.Fatal(err)
	}
	rebuild := `CREATE TABLE users_new (id INTEGER PRIMARY KEY, email TEXT);
INSERT INTO users_new (id, email) SELECT id, email FROM users;
DROP TABLE users;
ALTER TABLE users_new RENAME TO users;`
	res, err := ReplaySQLiteRebuild(ctx, dbPath, rebuild, []string{"users"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped || len(res.Mismatches) != 0 || res.FKViolations != "" {
		t.Fatalf("expected clean rebuild parity, got %+v", res)
	}
	if res.BeforeRows["users"] != 2 || res.AfterRows["users"] != 2 {
		t.Fatalf("expected 2 rows before and after, got %+v", res)
	}
	// Broken statement must fail loudly because sqlite3 runs with -bail.
	if err := execSQLiteScript(ctx, dbPath, "SELECT * FROM nonexistent_table;\nSELECT 1;"); err == nil {
		t.Fatal("expected sqlite3 -bail to fail on broken statement")
	}
}

func TestStripSQLCommentsPreservesStringLiterals(t *testing.T) {
	sql := "INSERT INTO t VALUES ('http://x--y'); DROP TABLE users;"
	cleaned := StripSQLComments(sql)
	if !strings.Contains(cleaned, "DROP TABLE users") {
		t.Fatalf("string literal '--' swallowed DROP TABLE: %q", cleaned)
	}
	sql2 := "INSERT INTO t VALUES ('/*'); DROP TABLE secrets; SELECT '*/';"
	cleaned2 := StripSQLComments(sql2)
	if !strings.Contains(cleaned2, "DROP TABLE secrets") {
		t.Fatalf("string literal '/*' swallowed DROP TABLE: %q", cleaned2)
	}
}
