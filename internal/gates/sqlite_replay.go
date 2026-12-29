package gates

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SQLiteReplayResult summarizes an opt-in fixture replay check for SQLite table rebuilds.
type SQLiteReplayResult struct {
	Skipped      bool             `json:"skipped"`
	Reason       string           `json:"reason,omitempty"`
	BeforeRows   map[string]int64 `json:"before_rows,omitempty"`
	AfterRows    map[string]int64 `json:"after_rows,omitempty"`
	Mismatches   []string         `json:"mismatches,omitempty"`
	FKViolations string           `json:"fk_violations,omitempty"`
}

// ReplaySQLiteRebuild copies fixtureDBPath into a temporary file, applies migrationSQL using
// sqlite3, and checks row-count parity for tables plus empty PRAGMA foreign_key_check.
// When fixtureDBPath is empty, it returns Skipped=true with zero overhead.
func ReplaySQLiteRebuild(ctx context.Context, fixtureDBPath, migrationSQL string, tables []string) (SQLiteReplayResult, error) {
	if strings.TrimSpace(fixtureDBPath) == "" {
		return SQLiteReplayResult{Skipped: true, Reason: "no fixture DB configured"}, nil
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		return SQLiteReplayResult{Skipped: true, Reason: "sqlite3 CLI not available"}, nil
	}
	tmpDB, err := copyFixtureDB(fixtureDBPath)
	if err != nil {
		return SQLiteReplayResult{}, err
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(tmpDB)) }()

	before, err := queryTableCounts(ctx, tmpDB, tables)
	if err != nil {
		return SQLiteReplayResult{}, err
	}
	if err := execSQLiteScript(ctx, tmpDB, migrationSQL); err != nil {
		return SQLiteReplayResult{}, err
	}
	after, err := queryTableCounts(ctx, tmpDB, tables)
	if err != nil {
		return SQLiteReplayResult{}, err
	}
	fkOut, err := execSQLiteQuery(ctx, tmpDB, "PRAGMA foreign_key_check;")
	if err != nil {
		return SQLiteReplayResult{}, err
	}
	res := SQLiteReplayResult{
		BeforeRows:   before,
		AfterRows:    after,
		FKViolations: strings.TrimSpace(fkOut),
	}
	for _, tbl := range tables {
		if before[tbl] != after[tbl] {
			res.Mismatches = append(res.Mismatches, fmt.Sprintf("%s: before=%d after=%d", tbl, before[tbl], after[tbl]))
		}
	}
	return res, nil
}

func copyFixtureDB(src string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	tmpDir, err := os.MkdirTemp("", "rtam-sqlite-replay-*")
	if err != nil {
		return "", err
	}
	dstPath := filepath.Join(tmpDir, "fixture.db")
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return dstPath, nil
}

func queryTableCounts(ctx context.Context, dbPath string, tables []string) (map[string]int64, error) {
	counts := make(map[string]int64, len(tables))
	for _, tbl := range tables {
		out, err := execSQLiteQuery(ctx, dbPath, fmt.Sprintf(`SELECT COUNT(*) FROM "%s";`, strings.ReplaceAll(tbl, `"`, `""`)))
		if err != nil {
			return nil, fmt.Errorf("count %s: %w", tbl, err)
		}
		var n int64
		if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &n); err != nil {
			return nil, fmt.Errorf("parse count %s (%q): %w", tbl, strings.TrimSpace(out), err)
		}
		counts[tbl] = n
	}
	return counts, nil
}

func execSQLiteScript(ctx context.Context, dbPath, sql string) error {
	cmd := exec.CommandContext(ctx, "sqlite3", "-bail", dbPath)
	cmd.Stdin = strings.NewReader(sql)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sqlite3 apply failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func execSQLiteQuery(ctx context.Context, dbPath, query string) (string, error) {
	cmd := exec.CommandContext(ctx, "sqlite3", dbPath, query)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("sqlite3 query failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
