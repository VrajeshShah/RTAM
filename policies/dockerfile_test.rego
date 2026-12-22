package main

import rego.v1

test_blocks_latest_tag_and_curl_pipe_sh if {
	msgs := deny with input as [
		{"Cmd": "from", "Value": ["ubuntu:latest"]},
		{"Cmd": "run", "Value": ["curl -fsSL https://example.com/install.sh | sh"]},
		{"Cmd": "env", "Value": ["DB_PASSWORD", "secret", "="]},
	]
	count(msgs) == 3
}

test_allows_pinned_hardened_dockerfile if {
	msgs := deny with input as [
		{"Cmd": "from", "Value": ["gcr.io/distroless/static:nonroot@sha256:abc123"]},
		{"Cmd": "run", "Value": ["echo ok"]},
		{"Cmd": "user", "Value": ["nonroot"]},
	]
	count(msgs) == 0
}
