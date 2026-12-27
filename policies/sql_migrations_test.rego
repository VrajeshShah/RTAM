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

test_allows_sqlite_create_index_without_concurrently if {
	msgs := deny with input as {
		"dialect": "sqlite",
		"files": [{"path": "db/migrations/00002_clients_and_services.sql", "statements": ["CREATE INDEX idx_clients_slug ON clients(slug)"]}],
	}
	count(msgs) == 0
}

test_still_blocks_sqlite_destructive_drop if {
	msgs := deny with input as {
		"dialect": "sqlite",
		"files": [{"path": "db/migrations/00003.sql", "statements": ["DROP TABLE clients"]}],
	}
	count(msgs) == 1
}

test_blocks_postgres_explicit_create_index_without_concurrently if {
	msgs := deny with input as {
		"dialect": "postgres",
		"files": [{"path": "db/migrations/00004.sql", "statements": ["CREATE INDEX idx_users_email ON users(email)"]}],
	}
	count(msgs) == 1
}

test_allows_mysql_create_index_without_concurrently if {
	msgs := deny with input as {
		"dialect": "mysql",
		"files": [{"path": "db/migrations/00005.sql", "statements": ["CREATE INDEX idx_users_email ON users(email)"]}],
	}
	count(msgs) == 0
}

test_warns_not_denies_verified_sqlite_table_rebuild if {
	inp := {
		"dialect": "sqlite",
		"files": [{
			"path": "db/migrations/00006.sql",
			"statements": ["DROP TABLE clients"],
			"rebuilt_tables": ["clients"],
		}],
	}
	d := deny with input as inp
	w := warn with input as inp
	count(d) == 0
	count(w) == 1
}

test_still_denies_unrelated_sqlite_drop_alongside_rebuild if {
	inp := {
		"dialect": "sqlite",
		"files": [{
			"path": "db/migrations/00007.sql",
			"statements": ["DROP TABLE clients", "DROP TABLE payments"],
			"rebuilt_tables": ["clients"],
		}],
	}
	d := deny with input as inp
	count(d) == 1
}

test_still_denies_postgres_drop_even_if_rebuilt_tables_set if {
	inp := {
		"dialect": "postgres",
		"files": [{
			"path": "db/migrations/00008.sql",
			"statements": ["DROP TABLE clients"],
			"rebuilt_tables": ["clients"],
		}],
	}
	d := deny with input as inp
	count(d) == 1
}
