package main

import rego.v1

# Dockerfile / Containerfile baseline hardening rules (MIT License).
deny contains msg if {
	is_array(input)
	some i
	lower(input[i].Cmd) == "from"
	ref := input[i].Value[0]
	endswith(ref, ":latest")
	msg := sprintf("Dockerfile FROM %q uses mutable :latest tag; pin a version or @sha256 digest", [ref])
}

deny contains msg if {
	is_array(input)
	some i
	lower(input[i].Cmd) == "run"
	cmd := lower(concat(" ", input[i].Value))
	regex.match(`(curl|wget).*\|[ \t]*(sh|bash)\b`, cmd)
	msg := "Dockerfile RUN pipes remote curl/wget output directly into a shell without verification"
}

secret_env_keys := {"AWS_SECRET_ACCESS_KEY", "PRIVATE_KEY", "API_KEY", "DB_PASSWORD", "PASSWORD"}

deny contains msg if {
	is_array(input)
	some i
	lower(input[i].Cmd) == "env"
	upper(input[i].Value[0]) in secret_env_keys
	msg := sprintf("Dockerfile ENV %q appears to embed a secret or password", [input[i].Value[0]])
}

deny contains msg if {
	is_array(input)
	some i
	lower(input[i].Cmd) == "env"
	val := upper(concat(" ", input[i].Value))
	regex.match(`(^|\s)(AWS_SECRET_ACCESS_KEY|PRIVATE_KEY|API_KEY|DB_PASSWORD|PASSWORD)\s*=`, val)
	msg := "Dockerfile ENV appears to embed a secret or password"
}
