package gates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
	"gopkg.in/yaml.v3"
)

// SQLMigrationFile represents one parsed SQL migration file passed to Conftest.
type SQLMigrationFile struct {
	Path          string   `json:"path"`
	Raw           string   `json:"raw"`
	Statements    []string `json:"statements"`
	RebuiltTables []string `json:"rebuilt_tables,omitempty"`
}

// SplitSQLStatements splits SQL scripts while respecting quotes, comments, and $$ dollar-quoting.
func SplitSQLStatements(sql string) []string {
	var stmts []string
	var cur strings.Builder
	n := len(sql)

	for i := 0; i < n; i++ {
		if next, ok := consumeSQLToken(sql, i, &cur); ok {
			i = next
			continue
		}
		if sql[i] == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(sql[i])
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts
}

func consumeSQLToken(sql string, i int, cur *strings.Builder) (int, bool) {
	n := len(sql)
	ch := sql[i]
	if ch == '-' && i+1 < n && sql[i+1] == '-' {
		return consumeLineComment(sql, i, cur), true
	}
	if ch == '/' && i+1 < n && sql[i+1] == '*' {
		return consumeBlockComment(sql, i, cur), true
	}
	if ch == '\'' || ch == '"' {
		return consumeQuotedString(sql, i, cur), true
	}
	if ch == '$' {
		if tag, ok := readDollarTag(sql[i:]); ok {
			return consumeDollarQuoted(sql, i, tag, cur), true
		}
	}
	return i, false
}

func consumeLineComment(sql string, i int, cur *strings.Builder) int {
	cur.WriteByte(sql[i])
	i++
	cur.WriteByte(sql[i])
	for i+1 < len(sql) && sql[i+1] != '\n' {
		i++
		cur.WriteByte(sql[i])
	}
	return i
}

func consumeBlockComment(sql string, i int, cur *strings.Builder) int {
	cur.WriteByte(sql[i])
	i++
	cur.WriteByte(sql[i])
	for i+2 < len(sql) {
		i++
		cur.WriteByte(sql[i])
		if sql[i] == '*' && sql[i+1] == '/' {
			i++
			cur.WriteByte(sql[i])
			break
		}
	}
	return i
}

func consumeQuotedString(sql string, i int, cur *strings.Builder) int {
	quote := sql[i]
	cur.WriteByte(quote)
	for i+1 < len(sql) {
		i++
		cur.WriteByte(sql[i])
		if sql[i] == quote {
			if i+1 < len(sql) && sql[i+1] == quote {
				i++
				cur.WriteByte(sql[i])
				continue
			}
			break
		}
	}
	return i
}

func consumeDollarQuoted(sql string, i int, tag string, cur *strings.Builder) int {
	cur.WriteString(tag)
	i += len(tag) - 1
	endIdx := strings.Index(sql[i+1:], tag)
	if endIdx >= 0 {
		cur.WriteString(sql[i+1 : i+1+endIdx+len(tag)])
		return i + endIdx + len(tag)
	}
	cur.WriteString(sql[i+1:])
	return len(sql) - 1
}

func readDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '$' {
			return s[:i+1], true
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return "", false
		}
	}
	return "", false
}

// RunSQLMigrationPolicy collects changed .sql migrations and pipes structured JSON to Conftest,
// auto-detecting SQLite vs PostgreSQL when no explicit dialect is configured.
func RunSQLMigrationPolicy(ctx context.Context, sc ScannerContext, policyDir, migrationsDir string) error {
	return RunSQLMigrationPolicyWithDialect(ctx, sc, policyDir, migrationsDir, "")
}

// RunSQLMigrationPolicyWithDialect evaluates changed .sql migrations with an explicit or auto-detected SQL dialect.
func RunSQLMigrationPolicyWithDialect(ctx context.Context, sc ScannerContext, policyDir, migrationsDir, configuredDialect string) error {
	if strings.TrimSpace(migrationsDir) == "" {
		return nil
	}
	files, err := collectSQLMigrationFiles(sc, migrationsDir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return err
	}
	dialect := detectSQLDialect(sc.RepoRoot, sc.ServiceRelDir, files, configuredDialect)
	if dialect == "sqlite" {
		for i := range files {
			files[i].RebuiltTables = DetectSQLiteTableRebuilds(files[i].Statements)
		}
	}
	payload := struct {
		Dialect string             `json:"dialect"`
		Files   []SQLMigrationFile `json:"files"`
	}{
		Dialect: dialect,
		Files:   files,
	}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if resolved.Mode == ModeContainer {
		cSpec := ContainerExecSpec{
			Tool: "conftest", Runtime: resolved.ContainerRuntime, Image: resolved.GateImage,
			Args:          []string{"test", "--parser", "json", "-p", "/policies/sql_migrations.rego", "-"},
			Mounts:        []ContainerMount{{HostPath: policyDir, ContainerPath: "/policies", ReadOnly: true}},
			SELinuxSuffix: resolved.SELinuxSuffix,
			Stdin:         jsonBytes,
		}
		cSpec.Args = append([]string{"conftest"}, cSpec.Args...)
		res, cerr := ExecContainer(ctx, cSpec)
		if cerr != nil {
			if IsContainerInfraFailure(res) {
				return FormatContainerInfraError(cSpec, res, string(res.Combined()))
			}
			return fmt.Errorf("OPA_POLICY_VIOLATION (sql_migrations): %s", string(res.Combined()))
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, resolved.BinaryPath, "test", "--parser", "json", "-p", filepath.Join(policyDir, "sql_migrations.rego"), "-")
	cmd.Stdin = bytes.NewReader(jsonBytes)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("OPA_POLICY_VIOLATION (sql_migrations): %s", out.String())
	}
	return nil
}

func detectSQLDialect(repoRoot, serviceRelDir string, files []SQLMigrationFile, configured string) string {
	if d := strings.ToLower(strings.TrimSpace(configured)); d != "" {
		return d
	}
	if filesHaveSQLiteSyntax(files) {
		return "sqlite"
	}
	if filesHaveMySQLSyntax(files) {
		return "mysql"
	}
	dir := repoRoot
	if rel := strings.Trim(filepath.ToSlash(serviceRelDir), "/"); rel != "" && rel != "." {
		dir = filepath.Join(repoRoot, filepath.FromSlash(rel))
	}
	if d := detectSQLDialectFromManifests(dir); d != "" {
		return d
	}
	return "postgres"
}

func filesHaveSQLiteSyntax(files []SQLMigrationFile) bool {
	for _, f := range files {
		upper := strings.ToUpper(f.Raw)
		if strings.Contains(upper, "AUTOINCREMENT") ||
			strings.Contains(upper, "WITHOUT ROWID") ||
			strings.Contains(upper, "INTEGER PRIMARY KEY") ||
			strings.Contains(upper, "PRAGMA ") ||
			strings.Contains(upper, ") STRICT") {
			return true
		}
	}
	return false
}

func filesHaveMySQLSyntax(files []SQLMigrationFile) bool {
	for _, f := range files {
		upper := strings.ToUpper(f.Raw)
		if strings.Contains(upper, "AUTO_INCREMENT") ||
			strings.Contains(upper, "ENGINE=INNODB") ||
			strings.Contains(upper, "ENGINE = INNODB") ||
			strings.Contains(upper, "ON UPDATE CURRENT_TIMESTAMP") {
			return true
		}
	}
	return false
}

func detectSQLDialectFromManifests(dir string) string {
	if dir == "" {
		return ""
	}
	manifest := readSQLManifestsLower(dir)
	if manifest == "" {
		return ""
	}
	hasSQLite := containsAnyToken(manifest,
		"modernc.org/sqlite", "github.com/mattn/go-sqlite3", "zombiezen.com/go/sqlite", "gorm.io/driver/sqlite", "github.com/ncruces/go-sqlite3",
		"aiosqlite", "microsoft.data.sqlite", "microsoft.entityframeworkcore.sqlite", "sqlite-jdbc",
		"better-sqlite3", "sql.js", "@libsql/client", "d1_databases",
	)
	hasMySQL := containsAnyToken(manifest,
		"go-sql-driver/mysql", "pymysql", "mysqlclient", "pomelo.entityframeworkcore.mysql",
		"mysqlconnector", "mysql-connector", "mysql2", "mariadb",
	)
	hasPostgres := containsAnyToken(manifest,
		"github.com/jackc/pgx", "github.com/lib/pq", "gorm.io/driver/postgres",
		"psycopg", "asyncpg", "npgsql", "org.postgresql", `"pg"`, `"postgres"`,
	)
	switch {
	case hasSQLite && !hasMySQL && !hasPostgres:
		return "sqlite"
	case hasMySQL && !hasSQLite && !hasPostgres:
		return "mysql"
	default:
		return ""
	}
}

func readSQLManifestsLower(dir string) string {
	var b strings.Builder
	for _, name := range []string{"go.mod", "pyproject.toml", "requirements.txt", "setup.py", "pom.xml", "build.gradle", "build.gradle.kts", "package.json", "wrangler.jsonc", "wrangler.toml"} {
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			b.WriteString(strings.ToLower(string(raw)))
			b.WriteByte('\n')
		}
	}
	if matches, err := filepath.Glob(filepath.Join(dir, "*.csproj")); err == nil {
		for _, m := range matches {
			if raw, rerr := os.ReadFile(m); rerr == nil {
				b.WriteString(strings.ToLower(string(raw)))
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func containsAnyToken(haystack string, tokens ...string) bool {
	for _, tok := range tokens {
		if strings.Contains(haystack, tok) {
			return true
		}
	}
	return false
}

func collectSQLMigrationFiles(sc ScannerContext, migrationsDir string) ([]SQLMigrationFile, error) {
	var files []SQLMigrationFile
	migPrefix := strings.TrimSuffix(filepath.ToSlash(migrationsDir), "/") + "/"
	for _, e := range sc.Entries {
		if e.Status == "D" || strings.ToLower(filepath.Ext(e.Path)) != ".sql" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, sc.ServiceRelDir); ok {
			rel = stripped
		}
		if !strings.HasPrefix(rel, migPrefix) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sc.RepoRoot, filepath.FromSlash(e.Path)))
		if err != nil {
			return nil, err
		}
		files = append(files, SQLMigrationFile{
			Path:       rel,
			Raw:        string(raw),
			Statements: SplitSQLStatements(string(raw)),
		})
	}
	return files, nil
}

// HasContractOrPolicyTargets reports whether any changed file triggers contract, event, SQL migration, or infra checks.
func HasContractOrPolicyTargets(sc ScannerContext, cfg *config.RepoConfig) bool {
	if cfg.Contracts.OpenAPI != "" && anyPathMatches(sc.Entries, sc.ServiceRelDir, cfg.Contracts.OpenAPI) {
		return true
	}
	if cfg.Contracts.ProtoDir != "" && hasMatchingExtUnder(sc.Entries, sc.ServiceRelDir, cfg.Contracts.ProtoDir, ".proto") {
		return true
	}
	if cfg.Contracts.EventsDir != "" && anyPrefixMatches(sc.Entries, sc.ServiceRelDir, cfg.Contracts.EventsDir) {
		return true
	}
	if cfg.Contracts.Migrations != "" && hasMatchingExtUnder(sc.Entries, sc.ServiceRelDir, cfg.Contracts.Migrations, ".sql") {
		return true
	}
	return len(matchingInfraFiles(sc.Entries, sc.ServiceRelDir, cfg.InfraPaths)) > 0
}

func hasMatchingExtUnder(entries []state.ChangedEntry, serviceRelDir, dir, wantExt string) bool {
	prefix := strings.TrimSuffix(filepath.ToSlash(dir), "/") + "/"
	for _, e := range entries {
		if e.Status == "D" || !strings.EqualFold(filepath.Ext(e.Path), wantExt) {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
}

// ContractDiffReq bundles parameters for RunContractDiffs.
type ContractDiffReq struct {
	Scanner    ScannerContext
	Git        *state.GitClient
	BaseSHA    string
	ServiceDir string
	Config     *config.RepoConfig
}

// RunContractDiffs executes oasdiff and buf breaking checks when OpenAPI / Protobuf files changed.
func RunContractDiffs(ctx context.Context, req ContractDiffReq) error {
	if req.Config.Contracts.OpenAPI != "" && anyPathMatches(req.Scanner.Entries, req.Scanner.ServiceRelDir, req.Config.Contracts.OpenAPI) {
		if err := runOpenAPIBreakingCheck(ctx, req); err != nil {
			return err
		}
	}
	if req.Config.Contracts.ProtoDir != "" && anyPrefixMatches(req.Scanner.Entries, req.Scanner.ServiceRelDir, req.Config.Contracts.ProtoDir) {
		if err := runBufBreakingCheck(ctx, req); err != nil {
			return err
		}
	}
	return nil
}

func runOpenAPIBreakingCheck(ctx context.Context, req ContractDiffReq) error {
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "oasdiff"}, req.Scanner.GateImage, req.Scanner.CIMode)
	if err != nil {
		return err
	}
	specRel := joinServiceRel(req.Scanner.ServiceRelDir, req.Config.Contracts.OpenAPI)
	baseBytes, berr := req.Git.ShowFile(ctx, req.BaseSHA, specRel)
	if berr != nil {
		return nil
	}
	tmpBase, err := state.CreateTemp("rtam-oas-base-*.yaml")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpBase.Name()) }()
	if _, err := tmpBase.Write(baseBytes); err != nil {
		_ = tmpBase.Close()
		return err
	}
	if err := tmpBase.Close(); err != nil {
		return err
	}
	curSpec := filepath.Join(req.ServiceDir, filepath.FromSlash(req.Config.Contracts.OpenAPI))
	if resolved.Mode == ModeContainer {
		cSpec := ContainerExecSpec{
			Tool: "oasdiff", Runtime: resolved.ContainerRuntime, Image: resolved.GateImage,
			Args: []string{"oasdiff", "breaking", "/base.yaml", "/workspace/" + specRel, "--fail-on", "ERR"},
			Mounts: []ContainerMount{
				{HostPath: req.Git.RepoRoot, ContainerPath: "/workspace", ReadOnly: true},
				{HostPath: tmpBase.Name(), ContainerPath: "/base.yaml", ReadOnly: true},
			},
			SELinuxSuffix: resolved.SELinuxSuffix,
		}
		res, cerr := ExecContainer(ctx, cSpec)
		if cerr != nil {
			if IsContainerInfraFailure(res) {
				return FormatContainerInfraError(cSpec, res, string(res.Combined()))
			}
			return fmt.Errorf("OPENAPI_BREAKING_CHANGE: %s", string(res.Combined()))
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, resolved.BinaryPath, "breaking", tmpBase.Name(), curSpec, "--fail-on", "ERR")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("OPENAPI_BREAKING_CHANGE: %s", out.String())
	}
	return nil
}

func runBufBreakingCheck(ctx context.Context, req ContractDiffReq) error {
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "buf"}, req.Scanner.GateImage, req.Scanner.CIMode)
	if err != nil {
		return err
	}
	protoRel := joinServiceRel(req.Scanner.ServiceRelDir, req.Config.Contracts.ProtoDir)
	if resolved.Mode == ModeContainer {
		cSpec := ContainerExecSpec{
			Tool: "buf", Runtime: resolved.ContainerRuntime, Image: resolved.GateImage,
			WorkDir:       "/workspace",
			Args:          []string{"buf", "breaking", protoRel, "--against", ".git#ref=" + req.BaseSHA + ",subdir=" + protoRel},
			Mounts:        []ContainerMount{{HostPath: req.Git.RepoRoot, ContainerPath: "/workspace", ReadOnly: true}},
			SELinuxSuffix: resolved.SELinuxSuffix,
		}
		res, cerr := ExecContainer(ctx, cSpec)
		if cerr != nil {
			if IsContainerInfraFailure(res) {
				return FormatContainerInfraError(cSpec, res, string(res.Combined()))
			}
			return fmt.Errorf("PROTO_BREAKING_CHANGE: %s", string(res.Combined()))
		}
		return nil
	}
	cmd := exec.CommandContext(ctx, resolved.BinaryPath, "breaking", protoRel, "--against", ".git#ref="+req.BaseSHA+",subdir="+protoRel)
	cmd.Dir = req.Git.RepoRoot
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("PROTO_BREAKING_CHANGE: %s", out.String())
	}
	return nil
}

// EventSchemaReq bundles parameters for CheckEventSchemasCompatibility.
type EventSchemaReq struct {
	Scanner   ScannerContext
	Git       *state.GitClient
	BaseSHA   string
	EventsDir string
	Mode      string
}

// CheckEventSchemasCompatibility runs pure-Go direction-aware async event compatibility checks.
func CheckEventSchemasCompatibility(ctx context.Context, req EventSchemaReq) error {
	if strings.TrimSpace(req.EventsDir) == "" {
		return nil
	}
	mode := req.Mode
	if mode == "" {
		mode = "backward"
	}
	prefix := strings.TrimSuffix(filepath.ToSlash(req.EventsDir), "/") + "/"
	for _, e := range req.Scanner.Entries {
		if err := checkSingleEventEntry(ctx, req, e, prefix, mode); err != nil {
			return err
		}
	}
	return nil
}

func checkSingleEventEntry(ctx context.Context, req EventSchemaReq, e state.ChangedEntry, prefix, mode string) error {
	rel := e.Path
	if stripped, ok := config.StripServiceRelDir(e.Path, req.Scanner.ServiceRelDir); ok {
		rel = stripped
	}
	if !strings.HasPrefix(rel, prefix) {
		return nil
	}
	if e.Status == "D" {
		return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): schema file deleted", rel)
	}
	newBytes, err := os.ReadFile(filepath.Join(req.Git.RepoRoot, filepath.FromSlash(e.Path)))
	if err != nil {
		return err
	}
	if e.Status == "A" || e.Status == "U" {
		if _, perr := parseSchemaFile(rel, newBytes); perr != nil {
			return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s): %w", rel, perr)
		}
		return nil
	}
	oldRel := e.Path
	if e.OldPath != "" {
		oldRel = e.OldPath
	}
	oldBytes, err := req.Git.ShowFile(ctx, req.BaseSHA, oldRel)
	if err != nil {
		return err
	}
	return CompareEventSchemaBytes(rel, oldBytes, newBytes, mode)
}

// CompareEventSchemaBytes checks backward/forward/full compatibility between two schema versions.
func CompareEventSchemaBytes(relPath string, oldBytes, newBytes []byte, mode string) error {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".avsc" {
		oldMap, err := parseSchemaFile(relPath, oldBytes)
		if err != nil {
			return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s base): %w", relPath, err)
		}
		newMap, err := parseSchemaFile(relPath, newBytes)
		if err != nil {
			return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s new): %w", relPath, err)
		}
		return compareAvroDirection(relPath, oldMap, newMap, mode)
	}

	oldDoc, err := parseSchemaFile(relPath, oldBytes)
	if err != nil {
		return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s base): %w", relPath, err)
	}
	newDoc, err := parseSchemaFile(relPath, newBytes)
	if err != nil {
		return fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR (%s new): %w", relPath, err)
	}

	// AsyncAPI YAML/JSON with channels/components.schemas: compare each message schema.
	if isAsyncAPIDoc(oldDoc) || isAsyncAPIDoc(newDoc) {
		oldSchemas := extractAsyncAPISchemas(oldDoc)
		newSchemas := extractAsyncAPISchemas(newDoc)
		for name, osch := range oldSchemas {
			nsch, ok := newSchemas[name]
			if !ok {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): schema %q removed", relPath, name)
			}
			if err := compareJSONSchemaDirection(relPath+":"+name, osch, nsch, oldDoc, newDoc, mode); err != nil {
				return err
			}
		}
		return nil
	}

	return compareJSONSchemaDirection(relPath, oldDoc, newDoc, oldDoc, newDoc, mode)
}

func compareJSONSchemaDirection(ctxName string, oldSch, newSch, oldRoot, newRoot map[string]any, mode string) error {
	switch mode {
	case "backward":
		return checkJSONSchemaBackward(ctxName, oldSch, newSch, oldRoot, newRoot, map[string]bool{})
	case "forward":
		return checkJSONSchemaBackward(ctxName+" [forward]", newSch, oldSch, newRoot, oldRoot, map[string]bool{})
	case "full":
		if err := checkJSONSchemaBackward(ctxName, oldSch, newSch, oldRoot, newRoot, map[string]bool{}); err != nil {
			return err
		}
		return checkJSONSchemaBackward(ctxName+" [forward]", newSch, oldSch, newRoot, oldRoot, map[string]bool{})
	default:
		return fmt.Errorf("unsupported events_compatibility_mode %q", mode)
	}
}

// checkJSONSchemaBackward verifies that a consumer using `newSch` can safely read data produced with `oldSch`.
func checkJSONSchemaBackward(ctxName string, oldSch, newSch, oldRoot, newRoot map[string]any, seen map[string]bool) error {
	oldFlat, err := flattenJSONSchema(oldSch, oldRoot, map[string]bool{})
	if err != nil {
		return err
	}
	newFlat, err := flattenJSONSchema(newSch, newRoot, map[string]bool{})
	if err != nil {
		return err
	}
	if err := rejectUnsupportedSchemaConstructs(ctxName, oldFlat, newFlat); err != nil {
		return err
	}
	pairKey := schemaPairKey(ctxName, oldFlat, newFlat)
	if seen[pairKey] {
		return nil
	}
	seen[pairKey] = true
	if err := checkJSONSchemaUnions(ctxName, oldFlat, newFlat, oldRoot, newRoot, seen); err != nil {
		return err
	}
	if err := checkJSONSchemaConstraints(ctxName, oldFlat, newFlat); err != nil {
		return err
	}
	return checkJSONSchemaChildren(ctxName, oldFlat, newFlat, oldRoot, newRoot, seen)
}

func schemaPairKey(fallback string, oldFlat, newFlat map[string]any) string {
	ob, oerr := json.Marshal(oldFlat)
	nb, nerr := json.Marshal(newFlat)
	if oerr != nil || nerr != nil {
		return fallback
	}
	return string(ob) + "\x00" + string(nb)
}

func rejectUnsupportedSchemaConstructs(ctxName string, oldFlat, newFlat map[string]any) error {
	for _, unsupported := range []string{"if", "then", "else", "not", "patternProperties"} {
		if _, ok := oldFlat[unsupported]; ok {
			return fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT (%s): %q is not supported", ctxName, unsupported)
		}
		if _, ok := newFlat[unsupported]; ok {
			return fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT (%s): %q is not supported", ctxName, unsupported)
		}
	}
	return nil
}

func checkJSONSchemaUnions(ctxName string, oldFlat, newFlat, oldRoot, newRoot map[string]any, seen map[string]bool) error {
	oldAlts, ok := extractSchemaSlice(oldFlat, "oneOf", "anyOf")
	if !ok {
		return nil
	}
	newAlts, nok := extractSchemaSlice(newFlat, "oneOf", "anyOf")
	if !nok || len(newAlts) < len(oldAlts) {
		return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): union variants removed or narrowed", ctxName)
	}
	for i, oa := range oldAlts {
		if !matchesAnyJSONSchemaVariant(fmt.Sprintf("%s[alt%d]", ctxName, i), oa, newAlts, oldRoot, newRoot, seen) {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): union variant %d incompatible across candidate variants", ctxName, i)
		}
	}
	return nil
}

func matchesAnyJSONSchemaVariant(altCtx string, oa map[string]any, newAlts []map[string]any, oldRoot, newRoot map[string]any, seen map[string]bool) bool {
	for _, na := range newAlts {
		if checkJSONSchemaBackward(altCtx, oa, na, oldRoot, newRoot, cloneSeenMap(seen)) == nil {
			return true
		}
	}
	return false
}

func cloneSeenMap(seen map[string]bool) map[string]bool {
	out := make(map[string]bool, len(seen))
	for k, v := range seen {
		out[k] = v
	}
	return out
}

func checkJSONSchemaConstraints(ctxName string, oldFlat, newFlat map[string]any) error {
	oldType, newType := strVal(oldFlat["type"]), strVal(newFlat["type"])
	if oldType != "" && newType != "" && oldType != newType && (oldType != "integer" || newType != "number") {
		return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): incompatible type change %q -> %q", ctxName, oldType, newType)
	}
	if err := checkJSONSchemaEnumChange(ctxName, oldFlat["enum"], newFlat["enum"]); err != nil {
		return err
	}
	if err := checkBounds(ctxName, oldFlat, newFlat); err != nil {
		return err
	}
	if apNew, ok := newFlat["additionalProperties"].(bool); ok && !apNew {
		if apOld, ok := oldFlat["additionalProperties"].(bool); !ok || apOld {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): additionalProperties tightened to false", ctxName)
		}
	}
	oldReq := toRequiredSet(oldFlat["required"])
	for reqField := range toRequiredSet(newFlat["required"]) {
		if !oldReq[reqField] {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): newly required field %q added", ctxName, reqField)
		}
	}
	return nil
}

func checkJSONSchemaEnumChange(ctxName string, oldRaw, newRaw any) error {
	oldEnums, oldHasEnum := toStringSet(oldRaw)
	newEnums, newHasEnum := toStringSet(newRaw)
	if !oldHasEnum && newHasEnum && len(newEnums) > 0 {
		return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): new enum constraint added", ctxName)
	}
	if oldHasEnum && newHasEnum {
		for ev := range oldEnums {
			if !newEnums[ev] {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): enum value %q removed", ctxName, ev)
			}
		}
	}
	return nil
}

func checkJSONSchemaChildren(ctxName string, oldFlat, newFlat, oldRoot, newRoot map[string]any, seen map[string]bool) error {
	oldProps := asMap(oldFlat["properties"])
	newProps := asMap(newFlat["properties"])
	propNames := make([]string, 0, len(oldProps))
	for propName := range oldProps {
		propNames = append(propNames, propName)
	}
	sort.Strings(propNames)
	for _, propName := range propNames {
		npRaw, exists := newProps[propName]
		if !exists {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): property %q removed", ctxName, propName)
		}
		op, ok1 := oldProps[propName].(map[string]any)
		np, ok2 := npRaw.(map[string]any)
		if ok1 && ok2 {
			if err := checkJSONSchemaBackward(ctxName+"."+propName, op, np, oldRoot, newRoot, seen); err != nil {
				return err
			}
		}
	}
	if oi, ok1 := oldFlat["items"].(map[string]any); ok1 {
		if ni, ok2 := newFlat["items"].(map[string]any); ok2 {
			return checkJSONSchemaBackward(ctxName+"[]", oi, ni, oldRoot, newRoot, seen)
		}
	}
	return nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func flattenJSONSchema(sch, root map[string]any, refSeen map[string]bool) (map[string]any, error) {
	if refStr, ok := sch["$ref"].(string); ok && refStr != "" {
		if !strings.HasPrefix(refStr, "#/") {
			return nil, fmt.Errorf("UNSUPPORTED_SCHEMA_CONSTRUCT: external $ref %q is not supported", refStr)
		}
		if refSeen[refStr] {
			return sch, nil
		}
		refSeen[refStr] = true
		target, err := resolveLocalRef(root, refStr)
		if err != nil {
			return nil, err
		}
		return flattenJSONSchema(target, root, refSeen)
	}
	merged := make(map[string]any, len(sch))
	for k, v := range sch {
		merged[k] = v
	}
	allOfRaw, ok := sch["allOf"].([]any)
	if !ok {
		return merged, nil
	}
	if err := mergeAllOfEntries(merged, allOfRaw, root, refSeen); err != nil {
		return nil, err
	}
	return merged, nil
}

func mergeAllOfEntries(merged map[string]any, allOfRaw []any, root map[string]any, refSeen map[string]bool) error {
	props := map[string]any{}
	if existing := asMap(merged["properties"]); existing != nil {
		for k, v := range existing {
			props[k] = v
		}
	}
	reqSet := toRequiredSet(merged["required"])
	for _, subRaw := range allOfRaw {
		subMap, ok := subRaw.(map[string]any)
		if !ok {
			continue
		}
		subFlat, err := flattenJSONSchema(subMap, root, refSeen)
		if err != nil {
			return err
		}
		for k, v := range asMap(subFlat["properties"]) {
			props[k] = v
		}
		for r := range toRequiredSet(subFlat["required"]) {
			reqSet[r] = true
		}
		if t := strVal(subFlat["type"]); t != "" && strVal(merged["type"]) == "" {
			merged["type"] = t
		}
	}
	if len(props) > 0 {
		merged["properties"] = props
	}
	if len(reqSet) > 0 {
		reqList := make([]any, 0, len(reqSet))
		for r := range reqSet {
			reqList = append(reqList, r)
		}
		merged["required"] = reqList
	}
	return nil
}

func resolveLocalRef(root map[string]any, ref string) (map[string]any, error) {
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = root
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: cannot resolve $ref %q", ref)
		}
		next, exists := m[p]
		if !exists {
			return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: $ref target %q not found", ref)
		}
		cur = next
	}
	res, ok := cur.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("EVENT_SCHEMA_PARSE_ERROR: $ref %q is not an object", ref)
	}
	return res, nil
}

func compareAvroDirection(ctxName string, oldSch, newSch map[string]any, mode string) error {
	switch mode {
	case "backward":
		return checkAvroReaderWriter(ctxName, oldSch, newSch)
	case "forward":
		return checkAvroReaderWriter(ctxName+" [forward]", newSch, oldSch)
	case "full":
		if err := checkAvroReaderWriter(ctxName, oldSch, newSch); err != nil {
			return err
		}
		return checkAvroReaderWriter(ctxName+" [forward]", newSch, oldSch)
	default:
		return fmt.Errorf("unsupported events_compatibility_mode %q", mode)
	}
}

func checkAvroReaderWriter(ctxName string, writer, reader map[string]any) error {
	if strVal(writer["type"]) == "enum" && strVal(reader["type"]) == "enum" {
		rSyms, rOK := toStringSet(reader["symbols"])
		wSyms, wOK := toStringSet(writer["symbols"])
		if !wOK {
			return nil
		}
		for sym := range wSyms {
			if !rOK || !rSyms[sym] {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): Avro enum symbol %q removed", ctxName, sym)
			}
		}
		return nil
	}

	wFields := avroFieldsByName(writer["fields"])
	rFields := avroFieldsByName(reader["fields"])

	// Every field in reader must either exist in writer (or match alias) or have a default.
	for rName, rf := range rFields {
		wf, ok := findAvroWriterField(rName, rf, wFields)
		if !ok {
			if _, hasDefault := rf["default"]; !hasDefault {
				return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): new Avro field %q lacks default", ctxName, rName)
			}
			continue
		}
		if !avroTypesCompatible(ctxName+"."+rName, wf["type"], rf["type"]) {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): incompatible Avro type change on field %q", ctxName, rName)
		}
	}
	return nil
}

func avroFieldsByName(raw any) map[string]map[string]any {
	out := map[string]map[string]any{}
	arr, _ := raw.([]any)
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if name := strVal(m["name"]); name != "" {
				out[name] = m
			}
		}
	}
	return out
}

func findAvroWriterField(rName string, rf map[string]any, wFields map[string]map[string]any) (map[string]any, bool) {
	if wf, ok := wFields[rName]; ok {
		return wf, true
	}
	if aliases, ok := rf["aliases"].([]any); ok {
		for _, a := range aliases {
			if wf, ok := wFields[strVal(a)]; ok {
				return wf, true
			}
		}
	}
	return nil, false
}

func avroTypesCompatible(ctxName string, wType, rType any) bool {
	ws := strVal(wType)
	rs := strVal(rType)
	if ws != "" && rs != "" {
		if ws == rs {
			return true
		}
		promotions := map[string][]string{
			"int":    {"long", "float", "double"},
			"long":   {"float", "double"},
			"float":  {"double"},
			"string": {"bytes"},
			"bytes":  {"string"},
		}
		for _, allowed := range promotions[ws] {
			if rs == allowed {
				return true
			}
		}
		return false
	}
	if wm, ok1 := wType.(map[string]any); ok1 {
		if rm, ok2 := rType.(map[string]any); ok2 {
			wt := strVal(wm["type"])
			rt := strVal(rm["type"])
			if wt != rt {
				return false
			}
			switch wt {
			case "record", "enum":
				return checkAvroReaderWriter(ctxName, wm, rm) == nil
			case "array":
				return avroTypesCompatible(ctxName+"[]", wm["items"], rm["items"])
			case "map":
				return avroTypesCompatible(ctxName+"{}", wm["values"], rm["values"])
			}
		}
	}
	// Union types (slices) or identical nested structures.
	wb, wErr := json.Marshal(wType)
	rb, rErr := json.Marshal(rType)
	if wErr != nil || rErr != nil {
		return false
	}
	return string(wb) == string(rb)
}

func checkBounds(ctxName string, oldSch, newSch map[string]any) error {
	if oMax, ok := floatVal(oldSch["maxLength"]); ok {
		if nMax, ok := floatVal(newSch["maxLength"]); ok && nMax < oMax {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): maxLength tightened (%.0f -> %.0f)", ctxName, oMax, nMax)
		}
	}
	if oMin, ok := floatVal(oldSch["minLength"]); ok {
		if nMin, ok := floatVal(newSch["minLength"]); ok && nMin > oMin {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): minLength raised (%.0f -> %.0f)", ctxName, oMin, nMin)
		}
	}
	if oMax, ok := floatVal(oldSch["maximum"]); ok {
		if nMax, ok := floatVal(newSch["maximum"]); ok && nMax < oMax {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): maximum lowered (%v -> %v)", ctxName, oMax, nMax)
		}
	}
	if oMin, ok := floatVal(oldSch["minimum"]); ok {
		if nMin, ok := floatVal(newSch["minimum"]); ok && nMin > oMin {
			return fmt.Errorf("EVENT_SCHEMA_BREAKING (%s): minimum raised (%v -> %v)", ctxName, oMin, nMin)
		}
	}
	return nil
}

func parseSchemaFile(relPath string, raw []byte) (map[string]any, error) {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".yaml" || ext == ".yml" {
		var generic any
		if err := yaml.Unmarshal(raw, &generic); err != nil {
			return nil, err
		}
		jsonBytes, err := json.Marshal(generic)
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(jsonBytes, &m); err != nil {
			return nil, err
		}
		return m, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("empty schema object")
	}
	return m, nil
}

func isAsyncAPIDoc(m map[string]any) bool {
	_, hasAsync := m["asyncapi"]
	return hasAsync
}

func extractAsyncAPISchemas(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	if comps := asMap(doc["components"]); comps != nil {
		for k, v := range asMap(comps["schemas"]) {
			if sm := asMap(v); sm != nil {
				out[k] = sm
			}
		}
	}
	for chName, chRaw := range asMap(doc["channels"]) {
		if ch := asMap(chRaw); ch != nil {
			extractAsyncChannelPayloads(chName, ch, out)
		}
	}
	return out
}

func extractAsyncChannelPayloads(chName string, ch map[string]any, out map[string]map[string]any) {
	for _, op := range []string{"publish", "subscribe"} {
		if opMap := asMap(ch[op]); opMap != nil {
			if msg := asMap(opMap["message"]); msg != nil {
				if payload := asMap(msg["payload"]); payload != nil {
					out[fmt.Sprintf("channel:%s.%s", chName, op)] = payload
				}
			}
		}
	}
	for mName, mRaw := range asMap(ch["messages"]) {
		if msg := asMap(mRaw); msg != nil {
			if payload := asMap(msg["payload"]); payload != nil {
				out[fmt.Sprintf("channel:%s.messages.%s", chName, mName)] = payload
			}
		}
	}
}

func extractSchemaSlice(m map[string]any, keys ...string) ([]map[string]any, bool) {
	for _, k := range keys {
		if arr, ok := m[k].([]any); ok {
			var res []map[string]any
			for _, it := range arr {
				if sm, ok := it.(map[string]any); ok {
					res = append(res, sm)
				}
			}
			return res, true
		}
	}
	return nil, false
}

func toRequiredSet(raw any) map[string]bool {
	out := map[string]bool{}
	arr, _ := raw.([]any)
	for _, v := range arr {
		if s := strVal(v); s != "" {
			out[s] = true
		}
	}
	return out
}

func toStringSet(raw any) (map[string]bool, bool) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := map[string]bool{}
	for _, v := range arr {
		out[fmt.Sprint(v)] = true
	}
	return out, true
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

func floatVal(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	default:
		return 0, false
	}
}

func anyPathMatches(entries []state.ChangedEntry, serviceRelDir, target string) bool {
	t := strings.TrimPrefix(filepath.ToSlash(target), "./")
	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if rel == t {
			return true
		}
	}
	return false
}

func anyPrefixMatches(entries []state.ChangedEntry, serviceRelDir, prefix string) bool {
	p := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(prefix), "./"), "/") + "/"
	for _, e := range entries {
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

func joinServiceRel(serviceRelDir, rel string) string {
	svc := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(serviceRelDir), "./"), "/")
	r := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if svc == "" || svc == "." {
		return r
	}
	return svc + "/" + r
}
