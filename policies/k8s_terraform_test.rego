package main

import rego.v1

test_blocks_privileged_or_missing_limits if {
	msgs := deny with input as {
		"kind": "Deployment",
		"spec": {"template": {"spec": {"containers": [{"name": "api", "securityContext": {"privileged": true}}]}}},
	}
	count(msgs) == 3
}

test_allows_hardened_deployment if {
	msgs := deny with input as {
		"kind": "Deployment",
		"spec": {"template": {"spec": {"containers": [{
			"name": "api",
			"resources": {"limits": {"memory": "256Mi"}},
			"securityContext": {"privileged": false, "runAsNonRoot": true},
		}]}}},
	}
	count(msgs) == 0
}

test_blocks_daemonset_initcontainer if {
	msgs := deny with input as {
		"kind": "DaemonSet",
		"spec": {"template": {"spec": {"initContainers": [{"name": "init", "securityContext": {"privileged": true}}]}}},
	}
	count(msgs) == 3
}

test_blocks_insecure_terraform_resources if {
	msgs := deny with input as {
		"resource": {
			"aws_security_group": {"open": {"ingress": {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}}},
			"aws_s3_bucket": {"pub": {"acl": "public-read"}},
			"aws_db_instance": {"db": {"publicly_accessible": true, "storage_encrypted": false}},
		},
	}
	count(msgs) == 4
}

test_allows_hardened_terraform_resources if {
	msgs := deny with input as {
		"resource": {
			"aws_security_group": {"vpn": {"ingress": {"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]}}},
			"aws_s3_bucket": {"priv": {"acl": "private"}},
			"aws_db_instance": {"db": {"publicly_accessible": false, "storage_encrypted": true}},
		},
	}
	count(msgs) == 0
}
