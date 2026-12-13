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

test_blocks_disallowed_spdx_expression if {
	msgs := deny with input as {"components": [{"name": "dual-lib", "licenses": [{"expression": "MIT OR GPL-3.0-only"}]}]}
	count(msgs) == 1
}

test_allows_lgpl_license if {
	msgs := deny with input as {"components": [{"name": "lgpl-lib", "licenses": [{"license": {"id": "LGPL-3.0-only"}}]}]}
	count(msgs) == 0
}
