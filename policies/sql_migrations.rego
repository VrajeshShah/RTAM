package main

import rego.v1

# Note: Go caller strips SQL comments using a quote-aware lexer (StripSQLComments)
# before invoking Conftest so string literals containing '--' or '/*' cannot hide DROP TABLE.
strip_sql_comments(stmt) := trim_space(stmt)

is_sqlite_dialect if {
	lower(input.dialect) == "sqlite"
}

is_sqlite_table_rebuild_drop(f, lower_stmt) if {
	is_sqlite_dialect
	regex.match("^\\s*drop\\s+table\\s+(?:if\\s+exists\\s+)?(?:[a-z0-9_]+\\.)?[`\"\\[]?[a-z0-9_]+[`\"\\]]?\\s*$", lower_stmt)
	some tbl in f.rebuilt_tables
	norm_tbl := lower(tbl)
	regex.match(sprintf("^\\s*drop\\s+table\\s+(?:if\\s+exists\\s+)?(?:[a-z0-9_]+\\.)?[`\"\\[]?%s[`\"\\]]?\\s*$", [norm_tbl]), lower_stmt)
}

# Enforces expand-contract N-1 rolling deploy safety on SQL migrations.
deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\bdrop\s+(?:table|column)\b|\balter\s+table\b[\s\S]*\bdrop\s+[a-z0-9_."]+`, lower_stmt)
	not regex.match(`\bdrop\s+(?:constraint|index|trigger|foreign\s+key|primary\s+key)\b`, lower_stmt)
	not is_sqlite_table_rebuild_drop(f, lower_stmt)
	msg := sprintf("%s: destructive DROP TABLE/COLUMN breaks N-1 rolling deploys; use expand-contract", [f.path])
}

warn contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	is_sqlite_table_rebuild_drop(f, lower_stmt)
	msg := sprintf("%s: SQLite ordered table rebuild DROP TABLE allowed (verify row count and PRAGMA foreign_key_check)", [f.path])
}

deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\btruncate\s+table\b`, lower_stmt)
	msg := sprintf("%s: TRUNCATE TABLE is disallowed in migrations", [f.path])
}

is_postgres_dialect if {
	not input.dialect
}

is_postgres_dialect if {
	lower(input.dialect) in {"postgres", "postgresql"}
}

deny contains msg if {
	is_postgres_dialect
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\bcreate\s+(?:unique\s+)?index\b`, lower_stmt)
	not regex.match(`\bcreate\s+(?:unique\s+)?index\s+concurrently\b`, lower_stmt)
	msg := sprintf("%s: CREATE INDEX without CONCURRENTLY takes table write locks", [f.path])
}

deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\balter\s+table\b[\s\S]*\balter\s+(?:column\s+)?[a-z0-9_."]+\s+type\b`, lower_stmt)
	msg := sprintf("%s: ALTER COLUMN TYPE may rewrite the table and block traffic; use expand-contract", [f.path])
}

deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\bdelete\s+from\s+[a-z0-9_."]+`, lower_stmt)
	not regex.match(`\bwhere\b`, lower_stmt)
	msg := sprintf("%s: DELETE FROM without WHERE wipes all rows", [f.path])
}
