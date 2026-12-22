package main

import rego.v1

test_blocks_destructive_drop if {
	msgs := deny with input as {"files": [{"path": "db/migrations/002.sql", "statements": ["ALTER TABLE users DROP COLUMN email"]}]}
	count(msgs) == 1
}

test_allows_expand_contract_concurrent_index if {
	msgs := deny with input as {"files": [{"path": "db/migrations/003.sql", "statements": ["CREATE INDEX CONCURRENTLY idx_users_email ON users(email)"]}]}
	count(msgs) == 0
}

test_blocks_comment_bypass_on_create_index if {
	msgs := deny with input as {"files": [{"path": "db/migrations/004.sql", "statements": ["CREATE INDEX idx_u ON users(email) -- concurrently"]}]}
	count(msgs) == 1
}

test_blocks_alter_column_type_and_unbounded_delete if {
	msgs := deny with input as {"files": [{"path": "db/migrations/005.sql", "statements": ["ALTER TABLE users ALTER COLUMN age TYPE bigint", "DELETE FROM sessions"]}]}
	count(msgs) == 2
}

test_allows_scoped_delete if {
	msgs := deny with input as {"files": [{"path": "db/migrations/006.sql", "statements": ["DELETE FROM sessions WHERE expired_at < now()"]}]}
	count(msgs) == 0
}
