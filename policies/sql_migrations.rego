package main

import rego.v1

# Enforces expand-contract N-1 rolling deploy safety on SQL migrations.
deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(stmt)
	regex.match(`\bdrop\s+(table|column)\b`, lower_stmt)
	msg := sprintf("%s: destructive DROP TABLE/COLUMN breaks N-1 rolling deploys; use expand-contract", [f.path])
}

deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(stmt)
	regex.match(`\btruncate\s+table\b`, lower_stmt)
	msg := sprintf("%s: TRUNCATE TABLE is disallowed in migrations", [f.path])
}

deny contains msg if {
	some f in input.files
	some stmt in f.statements
	lower_stmt := lower(stmt)
	regex.match(`\bcreate\s+index\b`, lower_stmt)
	not contains(lower_stmt, "concurrently")
	msg := sprintf("%s: CREATE INDEX without CONCURRENTLY takes table write locks", [f.path])
}
