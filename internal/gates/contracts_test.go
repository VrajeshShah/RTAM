package gates

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestSQLSplitterDollarQuotesAndComments(t *testing.T) {
	sql := `
-- semicolons; in comments must not split;
CREATE FUNCTION fn() RETURNS void AS $$
BEGIN
  INSERT INTO logs(msg) VALUES ('a;b;c');
END;
$$ LANGUAGE plpgsql;
ALTER TABLE users ADD COLUMN nickname text;
`
	stmts := SplitSQLStatements(sql)
	if len(stmts) != 2 {
		t.Fatalf("expected 2 statements, got %d: %#v", len(stmts), stmts)
	}
}

func TestDirectionAwareEventSchemaCompatibility(t *testing.T) {
	oldJSON := `{
  "$defs": {"Money": {"type": "object", "required": ["amount"], "properties": {"amount": {"type": "integer"}}}},
  "type": "object",
  "required": ["id", "total"],
  "properties": {
    "id": {"type": "string"},
    "total": {"$ref": "#/$defs/Money"}
  }
}`
	// Adding optional field is backward, forward, and full compatible.
	okNewJSON := `{
  "$defs": {"Money": {"type": "object", "required": ["amount"], "properties": {"amount": {"type": "number"}}}},
  "type": "object",
  "required": ["id", "total"],
  "properties": {
    "id": {"type": "string"},
    "total": {"$ref": "#/$defs/Money"},
    "note": {"type": "string"}
  }
}`
	if err := CompareEventSchemaBytes("events/payment.json", []byte(oldJSON), []byte(okNewJSON), "backward"); err != nil {
		t.Fatalf("expected backward compatibility pass, got %v", err)
	}

	// Adding a newly required field (even with default!) is ALWAYS backward-breaking in JSON Schema.
	reqBreakJSON := `{
  "$defs": {"Money": {"type": "object", "required": ["amount"], "properties": {"amount": {"type": "integer"}}}},
  "type": "object",
  "required": ["id", "total", "currency"],
  "properties": {
    "id": {"type": "string"},
    "total": {"$ref": "#/$defs/Money"},
    "currency": {"type": "string", "default": "USD"}
  }
}`
	if err := CompareEventSchemaBytes("events/payment.json", []byte(oldJSON), []byte(reqBreakJSON), "backward"); err == nil || !strings.Contains(err.Error(), "newly required") {
		t.Fatalf("expected newly required field error, got %v", err)
	}

	// Forward mode rejects widening integer -> number AND catches unignored new property when types match.
	forwardNarrowJSON := strings.ReplaceAll(okNewJSON, `"note": {"type": "string"}`, ``)
	forwardNarrowJSON = strings.ReplaceAll(forwardNarrowJSON, ",\n    \n  }", "\n  }")
	if err := CompareEventSchemaBytes("events/payment.json", []byte(oldJSON), []byte(forwardNarrowJSON), "forward"); err == nil || !strings.Contains(err.Error(), "incompatible type change") {
		t.Fatalf("expected forward check to catch number -> integer narrowing, got %v", err)
	}
	okAddPropJSON := strings.ReplaceAll(okNewJSON, `"amount": {"type": "number"}`, `"amount": {"type": "integer"}`)
	if err := CompareEventSchemaBytes("events/payment.json", []byte(oldJSON), []byte(okAddPropJSON), "forward"); err == nil || !strings.Contains(err.Error(), "property \"note\" removed") {
		t.Fatalf("expected forward check to catch unignored new property, got %v", err)
	}

	// Avro int -> long promotion passes, missing default fails.
	oldAvro := `{"type":"record","name":"Evt","fields":[{"name":"count","type":"int"}]}`
	okAvro := `{"type":"record","name":"Evt","fields":[{"name":"count","type":"long"},{"name":"tag","type":"string","default":""}]}`
	if err := CompareEventSchemaBytes("events/evt.avsc", []byte(oldAvro), []byte(okAvro), "backward"); err != nil {
		t.Fatalf("expected Avro promotion + defaulted field pass, got %v", err)
	}
	badAvro := `{"type":"record","name":"Evt","fields":[{"name":"count","type":"long"},{"name":"tag","type":"string"}]}`
	if err := CompareEventSchemaBytes("events/evt.avsc", []byte(oldAvro), []byte(badAvro), "backward"); err == nil {
		t.Fatal("expected Avro new field without default to fail")
	}

	// Malformed JSON fails closed with EVENT_SCHEMA_PARSE_ERROR.
	if err := CompareEventSchemaBytes("events/bad.json", []byte(oldJSON), []byte(`{bad`), "backward"); err == nil || !strings.Contains(err.Error(), "EVENT_SCHEMA_PARSE_ERROR") {
		t.Fatalf("expected EVENT_SCHEMA_PARSE_ERROR, got %v", err)
	}
}

func TestUnionReorderingCyclesAndContractTargets(t *testing.T) {
	oldUnion := `{"type":"object","properties":{"payload":{"oneOf":[{"type":"string"},{"type":"integer"}]}}}`
	reorderedUnion := `{"type":"object","properties":{"payload":{"oneOf":[{"type":"integer"},{"type":"string"}]}}}`
	if err := CompareEventSchemaBytes("events/union.json", []byte(oldUnion), []byte(reorderedUnion), "backward"); err != nil {
		t.Fatalf("expected reordered union variants to pass, got %v", err)
	}
	narrowedUnion := `{"type":"object","properties":{"payload":{"oneOf":[{"type":"string"}]}}}`
	if err := CompareEventSchemaBytes("events/union.json", []byte(oldUnion), []byte(narrowedUnion), "backward"); err == nil {
		t.Fatal("expected removed union variant to fail")
	}

	recUnion := `{"$defs":{"Node":{"oneOf":[{"type":"null"},{"type":"object","properties":{"next":{"$ref":"#/$defs/Node"}}}]}},"$ref":"#/$defs/Node"}`
	if err := CompareEventSchemaBytes("events/rec.json", []byte(recUnion), []byte(recUnion), "backward"); err != nil {
		t.Fatalf("expected recursive union cycle to terminate cleanly, got %v", err)
	}

	scNoOp := ScannerContext{
		ServiceRelDir: ".",
		Entries: []state.ChangedEntry{
			{Path: "migrations/001.sql", Status: "D"},
			{Path: "migrations/README.md", Status: "M"},
		},
	}
	if HasContractOrPolicyTargets(scNoOp, &config.RepoConfig{Contracts: config.ContractsConfig{Migrations: "migrations"}}) {
		t.Fatal("expected deleted/non-sql edits in migrations to not mark contracts active")
	}
}

func TestSQLCommentsEventSchemasAllOfAndAsyncAPI(t *testing.T) {
	stmts := SplitSQLStatements("/* block\n; comment */ SELECT 'a;b' FROM t; -- trailing\nALTER TABLE x ADD c INT;")
	if len(stmts) != 2 {
		t.Fatalf("expected 2 SQL statements, got %v", stmts)
	}

	asyncOld := `asyncapi: "2.6.0"
channels:
  user/signedup:
    subscribe:
      message:
        payload:
          type: object
          properties:
            id: { type: integer }
          required: ["id"]`
	asyncNew := `asyncapi: "2.6.0"
channels:
  user/signedup:
    subscribe:
      message:
        payload:
          allOf:
            - type: object
              properties:
                id: { type: number }
              required: ["id"]
            - type: object
              properties:
                email: { type: string }`
	if err := CompareEventSchemaBytes("events/async.yaml", []byte(asyncOld), []byte(asyncNew), "backward"); err != nil {
		t.Fatalf("expected compatible allOf/AsyncAPI change, got %v", err)
	}

	repo, gc, baseSHA := initGatesGitRepo(t)
	writeGatesFile(t, filepath.Join(repo, "events", "ev.avsc"), `{"type":"record","name":"Ev","fields":[{"name":"id","type":"int"}]}`)
	req := EventSchemaReq{
		Scanner:   ScannerContext{RepoRoot: repo, ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "events/ev.avsc", Status: "U"}}},
		Git:       gc,
		BaseSHA:   baseSHA,
		EventsDir: "events",
	}
	if err := CheckEventSchemasCompatibility(t.Context(), req); err != nil {
		t.Fatalf("expected added valid avro schema to pass, got %v", err)
	}
	req.Scanner.Entries[0].Status = "D"
	if err := CheckEventSchemasCompatibility(t.Context(), req); err == nil {
		t.Fatal("expected deleted event schema rejection")
	}

	// Avro compatibility: promotion allowed, removed field/enum/type narrowing rejected, forward/full modes.
	avOld := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"int"},{"name":"st","type":{"type":"enum","name":"S","symbols":["A","B"]}}]}`
	avPromo := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"long"},{"name":"st","type":{"type":"enum","name":"S","symbols":["A","B","C"]}},{"name":"note","type":"string","default":""}]}`
	if err := CompareEventSchemaBytes("events/ev.avsc", []byte(avOld), []byte(avPromo), "backward"); err != nil {
		t.Fatalf("expected compatible avro promotion, got %v", err)
	}
	avBreak := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"string"},{"name":"st","type":{"type":"enum","name":"S","symbols":["A"]}}]}`
	if err := CompareEventSchemaBytes("events/ev.avsc", []byte(avOld), []byte(avBreak), "backward"); err == nil {
		t.Fatal("expected breaking avro change rejected")
	}
	if err := CompareEventSchemaBytes("events/ev.avsc", []byte(avOld), []byte(avPromo), "full"); err == nil {
		t.Fatal("expected full-mode rejection for non-forward-compatible int->long widening")
	}
	avFull := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"int"},{"name":"st","type":{"type":"enum","name":"S","symbols":["A","B"]}},{"name":"note","type":"string","default":""}]}`
	if err := CompareEventSchemaBytes("events/ev.avsc", []byte(avOld), []byte(avFull), "full"); err != nil {
		t.Fatalf("expected compatible full-mode avro change, got %v", err)
	}

	// JSON Schema bounds tightening + forward mode.
	jOld := `{"type":"object","properties":{"code":{"type":"string","minLength":2,"maxLength":10},"n":{"type":"number","minimum":0,"maximum":100}}}`
	jTight := `{"type":"object","properties":{"code":{"type":"string","minLength":4,"maxLength":8},"n":{"type":"number","minimum":5,"maximum":50}}}`
	if err := CompareEventSchemaBytes("events/j.json", []byte(jOld), []byte(jTight), "backward"); err == nil {
		t.Fatal("expected tightened bounds rejected")
	}
	if err := CompareEventSchemaBytes("events/j.json", []byte(jOld), []byte(jTight), "forward"); err != nil {
		t.Fatalf("expected forward-mode tightened bounds allowed, got %v", err)
	}
	if err := CompareEventSchemaBytes("events/j.json", []byte(jTight), []byte(jOld), "forward"); err == nil {
		t.Fatal("expected forward-mode loosened bounds rejected")
	}

	// Modified event schema checked against git BASE_SHA, plus HasContractOrPolicyTargets branches.
	repo2, gc2, baseSHA2 := initGatesGitRepo(t)
	writeGatesFile(t, filepath.Join(repo2, "events", "ev.json"), `{"type":"object","properties":{"a":{"type":"string","enum":["X","Y"]}}}`)
	scMod := ScannerContext{RepoRoot: repo2, ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "events/ev.json", Status: "M"}}}
	_ = CheckEventSchemasCompatibility(t.Context(), EventSchemaReq{Scanner: scMod, Git: gc2, BaseSHA: baseSHA2, EventsDir: "events"})
	jEnumOld := `{"type":"object","properties":{"a":{"type":"string","enum":["X","Y"]}},"additionalProperties":true}`
	jEnumBad := `{"type":"object","properties":{"a":{"type":"string","enum":["X"]}},"additionalProperties":false,"required":["a"]}`
	if err := CompareEventSchemaBytes("events/e.json", []byte(jEnumOld), []byte(jEnumBad), "backward"); err == nil {
		t.Fatal("expected enum/additionalProperties/required breaking change rejected")
	}
	if _, ok := readDollarTag("$bad-tag$"); ok {
		t.Fatal("expected invalid hyphenated dollar tag rejected")
	}
	if _, ok := readDollarTag("$unclosed"); ok {
		t.Fatal("expected unclosed dollar tag rejected")
	}
	if !HasContractOrPolicyTargets(ScannerContext{ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "api/openapi.yaml", Status: "M"}}}, &config.RepoConfig{Contracts: config.ContractsConfig{OpenAPI: "api/openapi.yaml"}}) {
		t.Fatal("expected OpenAPI target match")
	}
	if !HasContractOrPolicyTargets(ScannerContext{ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "proto/a.proto", Status: "M"}}}, &config.RepoConfig{Contracts: config.ContractsConfig{ProtoDir: "proto"}}) {
		t.Fatal("expected ProtoDir target match")
	}
	if !HasContractOrPolicyTargets(ScannerContext{ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "events/a.json", Status: "M"}}}, &config.RepoConfig{Contracts: config.ContractsConfig{EventsDir: "events"}}) {
		t.Fatal("expected EventsDir target match")
	}
	if !HasContractOrPolicyTargets(ScannerContext{ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "infra/k8s.yaml", Status: "M"}}}, &config.RepoConfig{InfraPaths: []string{"infra/*.yaml"}}) {
		t.Fatal("expected InfraPaths target match")
	}
	if err := RunSQLMigrationPolicyWithDialect(t.Context(), ScannerContext{}, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := RunSQLMigrationPolicyWithDialect(t.Context(), ScannerContext{Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}}}, "", "db/migrations", ""); err != nil {
		t.Fatal(err)
	}
	if d := detectSQLDialect("", ".", nil, "MySQL"); d != "mysql" {
		t.Fatalf("expected explicit mysql dialect, got %q", d)
	}
	if d := detectSQLDialect("", ".", []SQLMigrationFile{{Raw: "CREATE TABLE c (id INTEGER PRIMARY KEY AUTOINCREMENT);"}}, ""); d != "sqlite" {
		t.Fatalf("expected sqlite dialect from SQL syntax, got %q", d)
	}
	goSQLite := t.TempDir()
	writeGatesFile(t, filepath.Join(goSQLite, "go.mod"), "module x\nrequire modernc.org/sqlite v1.34.0\n")
	if d := detectSQLDialect(goSQLite, ".", []SQLMigrationFile{{Raw: "CREATE INDEX idx_c ON clients(slug);"}}, ""); d != "sqlite" {
		t.Fatalf("expected sqlite dialect from go.mod, got %q", d)
	}
	goBoth := t.TempDir()
	writeGatesFile(t, filepath.Join(goBoth, "go.mod"), "module x\nrequire (\nmodernc.org/sqlite v1.34.0\ngithub.com/lib/pq v1.10.9\n)\n")
	if d := detectSQLDialect(goBoth, ".", []SQLMigrationFile{{Raw: "CREATE INDEX idx_c ON clients(slug);"}}, ""); d != "postgres" {
		t.Fatalf("expected postgres fallback on ambiguous manifests, got %q", d)
	}
	if d := detectSQLDialect(t.TempDir(), ".", []SQLMigrationFile{{Raw: "CREATE INDEX idx_c ON clients(slug);"}}, ""); d != "postgres" {
		t.Fatalf("expected postgres fallback on unknown repo, got %q", d)
	}
	if d := detectSQLDialect("", ".", []SQLMigrationFile{{Raw: "CREATE TABLE u (id INT AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;"}}, ""); d != "mysql" {
		t.Fatalf("expected mysql dialect from SQL syntax, got %q", d)
	}
	tsMySQL := t.TempDir()
	writeGatesFile(t, filepath.Join(tsMySQL, "package.json"), `{"dependencies":{"mysql2":"^3.11.0"}}`)
	if d := detectSQLDialect(tsMySQL, ".", []SQLMigrationFile{{Raw: "CREATE INDEX idx_c ON clients(slug);"}}, ""); d != "mysql" {
		t.Fatalf("expected mysql dialect from package.json, got %q", d)
	}
	d1Dir := t.TempDir()
	writeGatesFile(t, filepath.Join(d1Dir, "wrangler.jsonc"), `{"d1_databases":[{"binding":"DB"}]}`)
	if d := detectSQLDialect(d1Dir, ".", []SQLMigrationFile{{Raw: "CREATE INDEX idx_c ON clients(slug);"}}, ""); d != "sqlite" {
		t.Fatalf("expected sqlite dialect from wrangler.jsonc d1_databases, got %q", d)
	}
	cArgs := assembleContainerArgs(ContainerExecSpec{
		Tool: "conftest", Image: "img:1", Stdin: []byte("{}"),
		Mounts: []ContainerMount{{HostPath: "/tmp/pol", ContainerPath: "/policies", ReadOnly: true}},
		Args:   []string{"conftest", "test", "--parser", "json", "-p", "/policies/sql_migrations.rego", "-"},
	}, "rtam-conftest-test")
	if len(cArgs) == 0 {
		t.Fatal("expected container conftest args")
	}
	if !avroTypesCompatible("ev", "int", "long") {
		t.Fatal("expected int->long promotion compatibility")
	}
	if avroTypesCompatible("ev", "long", "int") {
		t.Fatal("expected long->int narrowing incompatible")
	}
	if !avroTypesCompatible("ev", []any{"null", "string"}, []any{"null", "string"}) {
		t.Fatal("expected union avro compatibility")
	}
	if avroTypesCompatible("ev", "int", "string") {
		t.Fatal("expected int->string incompatible")
	}
	if _, err := parseSchemaFile("events/bad.txt", []byte("x")); err == nil {
		t.Fatal("expected unsupported extension error")
	}
	if _, err := parseSchemaFile("events/bad.json", []byte("{bad")); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if _, err := parseSchemaFile("events/bad.yaml", []byte(":\n  - [bad")); err == nil {
		t.Fatal("expected invalid YAML error")
	}
	if err := checkJSONSchemaEnumChange("f", []any{"a", "b"}, []any{"a"}); err == nil {
		t.Fatal("expected removed enum error")
	}
	if err := checkJSONSchemaEnumChange("f", []any{"a"}, []any{"a", "b"}); err != nil {
		t.Fatalf("expected added enum allowed, got %v", err)
	}

	// Cover Avro removed field, enum symbol removal, non-default field addition, and JSON Schema oneOf/anyOf breaking.
	avBase := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"int"},{"name":"dropme","type":"string"}]}`
	avRem := `{"type":"record","name":"Ev","fields":[{"name":"id","type":"int"},{"name":"added","type":"string"}]}`
	if err := CompareEventSchemaBytes("events/a.avsc", []byte(avBase), []byte(avRem), "backward"); err == nil {
		t.Fatal("expected avro non-default added field / removed field rejection")
	}
	avEnumBase := `{"type":"record","name":"Ev","fields":[{"name":"s","type":{"type":"enum","name":"S","symbols":["A","B"]}}]}`
	avEnumDrop := `{"type":"record","name":"Ev","fields":[{"name":"s","type":{"type":"enum","name":"S","symbols":["A"]}}]}`
	if err := CompareEventSchemaBytes("events/e.avsc", []byte(avEnumBase), []byte(avEnumDrop), "backward"); err == nil {
		t.Fatal("expected avro enum removal rejection")
	}
	jOneOld := `{"oneOf":[{"type":"string"},{"type":"integer"}]}`
	jOneBad := `{"oneOf":[{"type":"boolean"}]}`
	if err := CompareEventSchemaBytes("events/o.json", []byte(jOneOld), []byte(jOneBad), "backward"); err == nil {
		t.Fatal("expected oneOf breaking change rejection")
	}
	if err := CompareEventSchemaBytes("events/o.json", []byte(jOneOld), []byte(jOneOld), "backward"); err != nil {
		t.Fatalf("expected identical oneOf pass, got %v", err)
	}
	asyncV3 := `asyncapi: "3.0.0"
channels:
  orders:
    messages:
      created:
        payload:
          type: object
          properties:
            id: { type: string }`
	if err := CompareEventSchemaBytes("events/v3.yaml", []byte(asyncV3), []byte(asyncV3), "backward"); err != nil {
		t.Fatalf("expected AsyncAPI v3 identical pass, got %v", err)
	}
	if _, err := parseSchemaFile("events/bad.avsc", []byte(`{bad`)); err == nil {
		t.Fatal("expected invalid avro parse error")
	}
	if !avroTypesCompatible("ev", map[string]any{"type": "enum", "symbols": []any{"A", "B"}}, map[string]any{"type": "enum", "symbols": []any{"A", "B", "C"}}) {
		t.Fatal("expected avro enum widening compatible")
	}

	// Cover Avro incompatible record/enum, JSON schema missing/removed property, and container-mode RunContractDiffs.
	if avroTypesCompatible("ev", map[string]any{"type": "enum", "symbols": []any{"A", "B"}}, map[string]any{"type": "enum", "symbols": []any{"A"}}) {
		t.Fatal("expected avro enum narrowing incompatible")
	}
	if avroTypesCompatible("ev", map[string]any{"type": "record"}, map[string]any{"type": "array"}) {
		t.Fatal("expected different avro complex types incompatible")
	}
	jPropOld := `{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"}}}`
	jPropRem := `{"type":"object","properties":{"id":{"type":"string"}}}`
	if err := CompareEventSchemaBytes("events/p.json", []byte(jPropOld), []byte(jPropRem), "backward"); err == nil {
		t.Fatal("expected removed property rejected in backward mode")
	}
	if err := CompareEventSchemaBytes("events/p.json", []byte(jPropOld), []byte(jPropRem), "forward"); err != nil {
		t.Fatalf("expected removed optional property allowed in forward mode, got %v", err)
	}
	if err := CompareEventSchemaBytes("events/p.json", []byte(jPropOld), []byte(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`), "backward"); err == nil {
		t.Fatal("expected removed property + new required rejected")
	}
	// Trigger container-mode oasdiff and buf command execution paths using fake docker on PATH.
	repoC, gcC, baseC := initGatesGitRepo(t)
	contBin := t.TempDir()
	installFakeBin(t, contBin, "docker", "exit 0")
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("PATH", contBin)
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")
	scCont := ScannerContext{
		RepoRoot: repoC, ServiceRelDir: ".", GateImage: "img:1",
		Entries: []state.ChangedEntry{{Path: "api/openapi.yaml", Status: "M"}, {Path: "proto/v1/a.proto", Status: "M"}},
	}
	cfgCont := &config.RepoConfig{Contracts: config.ContractsConfig{OpenAPI: "api/openapi.yaml", ProtoDir: "proto"}}
	if err := RunContractDiffs(t.Context(), ContractDiffReq{Scanner: scCont, Git: gcC, BaseSHA: baseC, ServiceDir: repoC, Config: cfgCont}); err != nil {
		t.Fatalf("container-mode RunContractDiffs failed: %v", err)
	}

	// Cover EVENT_SCHEMA_PARSE_ERROR on added file + empty EventsDir + OpenAPI missing at baseSHA.
	if err := CheckEventSchemasCompatibility(t.Context(), EventSchemaReq{EventsDir: ""}); err != nil {
		t.Fatal(err)
	}
	writeGatesFile(t, filepath.Join(repoC, "events", "bad.json"), "{bad")
	if err := CheckEventSchemasCompatibility(t.Context(), EventSchemaReq{
		Scanner: ScannerContext{RepoRoot: repoC, ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "events/bad.json", Status: "U"}}},
		Git:     gcC, BaseSHA: baseC, EventsDir: "events",
	}); err == nil {
		t.Fatal("expected EVENT_SCHEMA_PARSE_ERROR")
	}
	writeGatesFile(t, filepath.Join(repoC, "api", "new.yaml"), "openapi: 3.0.3\n")
	if err := runOpenAPIBreakingCheck(t.Context(), ContractDiffReq{
		Scanner: ScannerContext{RepoRoot: repoC, ServiceRelDir: ".", GateImage: "img:1"},
		Git:     gcC, BaseSHA: baseC, ServiceDir: repoC,
		Config: &config.RepoConfig{Contracts: config.ContractsConfig{OpenAPI: "api/new.yaml"}},
	}); err != nil {
		t.Fatalf("expected new OpenAPI missing at baseSHA skipped, got %v", err)
	}
	if err := CompareEventSchemaBytes("events/b.json", []byte(`{"type":"object","properties":{"x":{"type":"string"}}}`), []byte(`{"type":"object","properties":{"x":{"type":"string"}},"additionalProperties":false}`), "backward"); err == nil {
		t.Fatal("expected additionalProperties:false breaking change")
	}
	if err := CompareEventSchemaBytes("events/r.json", []byte(`{"type":"object","properties":{"x":{"type":"string"}}}`), []byte(`{"type":"object","properties":{"x":{"type":"string"},"y":{"type":"string"}},"required":["y"]}`), "backward"); err == nil {
		t.Fatal("expected new required field without default rejected")
	}
}
