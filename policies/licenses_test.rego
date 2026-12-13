package main

import rego.v1

test_blocks_agpl_license if {
	msgs := deny with input as {"components": [{"name": "evil-lib", "licenses": [{"license": {"id": "AGPL-3.0"}}]}]}
	count(msgs) == 1
}

test_allows_mit_license if {
	msgs := deny with input as {"components": [{"name": "good-lib", "licenses": [{"license": {"id": "MIT"}}]}]}
	count(msgs) == 0
}
