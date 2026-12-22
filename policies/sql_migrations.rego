package main

import rego.v1

strip_sql_comments(stmt) := out if {
	no_block := regex.replace(stmt, `/\*[\s\S]*?\*/`, " ")
	out := regex.replace(no_block, `--[^\n]*`, " ")
}

# Enforces expand-contract N-1 rolling deploy safety on SQL migrations.
deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(strip_sql_comments(stmt))
	regex.match(`\bdrop\s+(table|column)\b`, lower_stmt)
	msg := sprintf("%s: destructive DROP TABLE/COLUMN breaks N-1 rolling deploys; use expand-contract", [f.path])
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
	regex.match(`\balter\s+table\b[\s\S]*\balter\s+column\b[\s\S]*\btype\b`, lower_stmt)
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
