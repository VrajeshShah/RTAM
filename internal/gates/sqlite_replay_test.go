package gates

import (
	"context"
	"os/exec"
	"path/filepath"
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
}
