package gates

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

type explainExecFunc func(ctx context.Context, name string, args []string, stdin string) (string, error)

// SQLExplainReq configures live EXPLAIN query-plan verification.
type SQLExplainReq struct {
	RepoRoot      string
	ServiceRelDir string
	Entries       []state.ChangedEntry
	Config        *config.RepoConfig
	ExecFunc      explainExecFunc
}

// SQLExplainResult summarizes live query-plan analysis.
type SQLExplainResult struct {
	Status   string   `json:"status"` // PASS | FAIL | SKIPPED | NOT_APPLICABLE
	Dialect  string   `json:"dialect,omitempty"`
	Queries  int      `json:"queries,omitempty"`
	Findings []string `json:"findings,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

var (
	reSQLiteScan = regexp.MustCompile(`(?i)\bSCAN\s+([A-Za-z0-9_."` + "`" + `]+)`)
	rePGSeqScan  = regexp.MustCompile(`(?i)\bSeq Scan on\s+([A-Za-z0-9_."]+)`)
	reMySQLAll   = regexp.MustCompile(`(?i)(?:^|[\|\t]\s*)ALL(?:\s*[\|\t]|$)|"access_type"\s*:\s*"ALL"`)
)

// ParseExplainOutput inspects EXPLAIN output across SQLite, PostgreSQL, and MySQL for full-table scans.
func ParseExplainOutput(dialect, output string) []string {
	d := strings.ToLower(strings.TrimSpace(dialect))
	var findings []string
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if f := explainLineFinding(d, line); f != "" {
			findings = append(findings, f)
		}
	}
	return findings
}

func explainLineFinding(dialect, line string) string {
	switch dialect {
	case "sqlite":
		return sqliteExplainFinding(line)
	case "postgres", "postgresql":
		if m := rePGSeqScan.FindStringSubmatch(line); len(m) == 2 {
			return fmt.Sprintf("postgres full table scan (Seq Scan) on %s: %s", m[1], line)
		}
	case "mysql":
		if reMySQLAll.MatchString(line) {
			return fmt.Sprintf("mysql full table scan (type=ALL): %s", line)
		}
	}
	return ""
}

func sqliteExplainFinding(line string) string {
	if !reSQLiteScan.MatchString(line) {
		return ""
	}
	up := strings.ToUpper(line)
	if strings.Contains(up, "USING INDEX") || strings.Contains(up, "USING COVERING INDEX") ||
		strings.Contains(up, "USING INTEGER PRIMARY KEY") || strings.Contains(up, "CONSTANT SUBQUERY") ||
		strings.Contains(up, "CONSTANT ROW") {
		return ""
	}
	m := reSQLiteScan.FindStringSubmatch(line)
	return fmt.Sprintf("sqlite full table scan on %s: %s", m[1], line)
}

// CollectExplainQueries returns SELECT statements from changed .sql files under queriesDir.
func CollectExplainQueries(repoRoot, serviceRelDir, queriesDir string, entries []state.ChangedEntry) ([]string, error) {
	if strings.TrimSpace(queriesDir) == "" {
		return nil, nil
	}
	prefix := strings.TrimSuffix(filepath.ToSlash(queriesDir), "/") + "/"
	var queries []string
	for _, e := range entries {
		if e.Status == "D" || !strings.EqualFold(filepath.Ext(e.Path), ".sql") {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if !strings.HasPrefix(rel, prefix) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			return nil, err
		}
		for _, stmt := range SplitSQLStatements(string(raw)) {
			trimmed := strings.TrimSpace(stmt)
			if strings.HasPrefix(strings.ToUpper(trimmed), "SELECT") {
				queries = append(queries, trimmed)
			}
		}
	}
	return queries, nil
}

// RunLiveSQLExplain executes EXPLAIN / EXPLAIN QUERY PLAN against changed SQL queries when configured.
func RunLiveSQLExplain(ctx context.Context, req SQLExplainReq) (SQLExplainResult, error) {
	if req.Config == nil || !req.Config.Contracts.SQLExplainEnabled {
		return SQLExplainResult{Status: "SKIPPED", Reason: "contracts.sql_explain_enabled is false"}, nil
	}
	queries, err := CollectExplainQueries(req.RepoRoot, req.ServiceRelDir, req.Config.Contracts.SQLExplainQueriesDir, req.Entries)
	if err != nil {
		return SQLExplainResult{Status: "FAIL"}, err
	}
	if len(queries) == 0 {
		return SQLExplainResult{Status: "SKIPPED", Reason: "no changed SELECT queries in sql_explain_queries_dir"}, nil
	}
	dialect := resolveExplainDialect(req.RepoRoot, req.ServiceRelDir, req.Config.Contracts.SQLDialect)
	if dialect == "" {
		return SQLExplainResult{Status: "SKIPPED", Reason: "SQL dialect not detected"}, nil
	}
	execFn := req.ExecFunc
	if execFn == nil {
		execFn = defaultExplainExec
	}
	ctxTO, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	switch dialect {
	case "sqlite":
		return runSQLiteExplain(ctxTO, req, queries, execFn)
	case "postgres", "postgresql":
		return runDSNExplain(ctxTO, req, "postgres", "psql", queries, execFn)
	case "mysql":
		return runDSNExplain(ctxTO, req, "mysql", "mysql", queries, execFn)
	default:
		return SQLExplainResult{Status: "SKIPPED", Dialect: dialect, Reason: "unsupported dialect for live EXPLAIN"}, nil
	}
}

func resolveExplainDialect(repoRoot, serviceRelDir, configured string) string {
	if strings.TrimSpace(configured) != "" {
		return strings.ToLower(strings.TrimSpace(configured))
	}
	dir := repoRoot
	if serviceRelDir != "" && serviceRelDir != "." {
		dir = filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir))
	}
	return detectSQLDialectFromManifests(dir)
}

func runSQLiteExplain(ctx context.Context, req SQLExplainReq, queries []string, execFn explainExecFunc) (SQLExplainResult, error) {
	if req.ExecFunc == nil {
		if _, err := exec.LookPath("sqlite3"); err != nil {
			return SQLExplainResult{Status: "SKIPPED", Dialect: "sqlite", Reason: "sqlite3 binary not installed"}, nil
		}
	}
	tmpDir, err := state.MkdirTemp("rtam-explain-*")
	if err != nil {
		return SQLExplainResult{Status: "FAIL", Dialect: "sqlite"}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	dbPath := filepath.Join(tmpDir, "explain.db")
	if err := replaySQLiteMigrations(ctx, req, dbPath, execFn); err != nil {
		return SQLExplainResult{Status: "FAIL", Dialect: "sqlite"}, err
	}
	var findings []string
	for _, q := range queries {
		out, err := execFn(ctx, "sqlite3", []string{dbPath, "EXPLAIN QUERY PLAN " + q + ";"}, "")
		if err != nil {
			return SQLExplainResult{Status: "FAIL", Dialect: "sqlite"}, fmt.Errorf("SQL_EXPLAIN_ERROR: %w\n%s", err, out)
		}
		findings = append(findings, ParseExplainOutput("sqlite", out)...)
	}
	return finalizeExplainResult("sqlite", len(queries), findings)
}

func replaySQLiteMigrations(ctx context.Context, req SQLExplainReq, dbPath string, execFn explainExecFunc) error {
	if strings.TrimSpace(req.Config.Contracts.Migrations) == "" {
		return nil
	}
	migDir := filepath.Join(req.RepoRoot, filepath.FromSlash(req.ServiceRelDir), filepath.FromSlash(req.Config.Contracts.Migrations))
	matches, err := filepath.Glob(filepath.Join(migDir, "*.sql"))
	if err != nil || len(matches) == 0 {
		return err
	}
	sort.Strings(matches)
	for _, m := range matches {
		raw, rerr := os.ReadFile(m)
		if rerr != nil {
			return rerr
		}
		if out, eerr := execFn(ctx, "sqlite3", []string{dbPath}, string(raw)); eerr != nil {
			return fmt.Errorf("SQL_EXPLAIN_MIGRATION_ERROR (%s): %w\n%s", filepath.Base(m), eerr, out)
		}
	}
	return nil
}

func runDSNExplain(ctx context.Context, req SQLExplainReq, dialect, bin string, queries []string, execFn explainExecFunc) (SQLExplainResult, error) {
	dsn := strings.TrimSpace(req.Config.Contracts.SQLExplainDSN)
	if dsn == "" {
		return SQLExplainResult{Status: "SKIPPED", Dialect: dialect, Reason: "contracts.sql_explain_dsn not configured"}, nil
	}
	if req.ExecFunc == nil {
		if _, err := exec.LookPath(bin); err != nil {
			return SQLExplainResult{Status: "SKIPPED", Dialect: dialect, Reason: bin + " binary not installed"}, nil
		}
	}
	var findings []string
	for _, q := range queries {
		env, args, stdin := buildExplainInvocation(dialect, dsn, q)
		out, err := execExplainWithEnv(ctx, explainExecReq{
			Bin: bin, Env: env, Args: args, Stdin: stdin, Custom: req.ExecFunc, Fallback: execFn,
		})
		if err != nil {
			return SQLExplainResult{Status: "FAIL", Dialect: dialect}, fmt.Errorf("SQL_EXPLAIN_ERROR: %w\n%s", err, out)
		}
		findings = append(findings, ParseExplainOutput(dialect, out)...)
	}
	return finalizeExplainResult(dialect, len(queries), findings)
}

func buildExplainInvocation(dialect, dsn, q string) (env, args []string, stdin string) {
	if dialect == "mysql" {
		return buildMySQLExplainInvocation(dsn, q)
	}
	env = append(env, "PGOPTIONS=-c default_transaction_read_only=on")
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			env = append(env, "PGPASSWORD="+pw)
			u.User = url.User(u.User.Username())
			dsn = u.String()
		}
	}
	return env, []string{dsn, "-t", "-A", "-c", "EXPLAIN " + q + ";"}, ""
}

func buildMySQLExplainInvocation(dsn, q string) (env, args []string, stdin string) {
	sql := "START TRANSACTION READ ONLY; EXPLAIN " + q + "; ROLLBACK;"
	u, err := url.Parse(dsn)
	if err != nil || !strings.HasPrefix(strings.ToLower(u.Scheme), "mysql") {
		return nil, []string{"-t", "-e", sql, dsn}, ""
	}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			env = append(env, "MYSQL_PWD="+pw)
		}
	}
	args = append(args, "-t")
	if host := u.Hostname(); host != "" {
		args = append(args, "--host="+host)
	}
	if port := u.Port(); port != "" {
		args = append(args, "--port="+port)
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			args = append(args, "--user="+user)
		}
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		args = append(args, "--database="+db)
	}
	return env, append(args, "-e", sql), ""
}

type explainExecReq struct {
	Bin      string
	Env      []string
	Args     []string
	Stdin    string
	Custom   explainExecFunc
	Fallback explainExecFunc
}

func execExplainWithEnv(ctx context.Context, req explainExecReq) (string, error) {
	if req.Custom != nil {
		return req.Fallback(ctx, req.Bin, req.Args, req.Stdin)
	}
	cmd := exec.CommandContext(ctx, req.Bin, req.Args...)
	if len(req.Env) > 0 {
		cmd.Env = append(os.Environ(), req.Env...)
	}
	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func finalizeExplainResult(dialect string, count int, findings []string) (SQLExplainResult, error) {
	if len(findings) > 0 {
		return SQLExplainResult{Status: "FAIL", Dialect: dialect, Queries: count, Findings: findings},
			fmt.Errorf("SQL_FULL_TABLE_SCAN: %s", strings.Join(findings, "; "))
	}
	return SQLExplainResult{Status: "PASS", Dialect: dialect, Queries: count}, nil
}

func defaultExplainExec(ctx context.Context, name string, args []string, stdin string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
