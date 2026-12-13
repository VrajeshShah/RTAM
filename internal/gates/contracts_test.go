package gates

import (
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
