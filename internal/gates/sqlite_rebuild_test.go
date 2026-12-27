package gates

import (
	"slices"
	"testing"
)

func TestDetectSQLiteTableRebuilds(t *testing.T) {
	// Valid 4-step ordered SQLite rebuild (with comments & quoting).
	valid := SplitSQLStatements(`
		-- Rebuild users table to relax CHECK constraint
		CREATE TABLE "users_new" (id INTEGER PRIMARY KEY, role TEXT);
		INSERT INTO users_new (id, role) SELECT id, role FROM "users";
		DROP TABLE users;
		ALTER TABLE users_new RENAME TO users;
		CREATE INDEX idx_users_role ON users(role);
	`)
	if got := DetectSQLiteTableRebuilds(valid); !slices.Equal(got, []string{"users"}) {
		t.Fatalf("expected [users], got %v", got)
	}

	// Unbacked DROP TABLE must NOT be recognized.
	unbacked := SplitSQLStatements(`DROP TABLE users;`)
	if got := DetectSQLiteTableRebuilds(unbacked); len(got) != 0 {
		t.Fatalf("expected empty for unbacked drop, got %v", got)
	}

	// Wrong source table in INSERT must NOT be recognized.
	wrongSrc := SplitSQLStatements(`
		CREATE TABLE users_new (id INTEGER PRIMARY KEY);
		INSERT INTO users_new (id) SELECT id FROM other_table;
		DROP TABLE users;
		ALTER TABLE users_new RENAME TO users;
	`)
	if got := DetectSQLiteTableRebuilds(wrongSrc); len(got) != 0 {
		t.Fatalf("expected empty when INSERT copies from wrong table, got %v", got)
	}

	// Out-of-order DROP before INSERT must NOT be recognized.
	outOfOrder := SplitSQLStatements(`
		CREATE TABLE users_new (id INTEGER PRIMARY KEY);
		DROP TABLE users;
		INSERT INTO users_new (id) SELECT id FROM users;
		ALTER TABLE users_new RENAME TO users;
	`)
	if got := DetectSQLiteTableRebuilds(outOfOrder); len(got) != 0 {
		t.Fatalf("expected empty for out-of-order rebuild, got %v", got)
	}

	// Missing RENAME step must NOT be recognized.
	missingRename := SplitSQLStatements(`
		CREATE TABLE users_new (id INTEGER PRIMARY KEY);
		INSERT INTO users_new (id) SELECT id FROM users;
		DROP TABLE users;
	`)
	if got := DetectSQLiteTableRebuilds(missingRename); len(got) != 0 {
		t.Fatalf("expected empty when RENAME is missing, got %v", got)
	}
}
