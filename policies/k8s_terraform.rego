package main

import rego.v1

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"}

pod_spec := input.spec if {
	input.kind == "Pod"
} else := input.spec.jobTemplate.spec.template.spec if {
	input.kind == "CronJob"
} else := input.spec.template.spec if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

all_containers := array.concat(
	object.get(pod_spec, "containers", []),
	object.get(pod_spec, "initContainers", []),
)

# Enforces Kubernetes container security & resource boundaries across all workload kinds.
deny contains msg if {
	input.kind in workload_kinds
	some c in all_containers
	not c.resources.limits.memory
	msg := sprintf("%s container %q missing memory limit", [input.kind, c.name])
}

deny contains msg if {
	input.kind in workload_kinds
	some c in all_containers
	c.securityContext.privileged == true
	msg := sprintf("%s container %q must not run privileged", [input.kind, c.name])
}

deny contains msg if {
	input.kind in workload_kinds
	some c in all_containers
	not c.securityContext.runAsNonRoot
	msg := sprintf("%s container %q must set securityContext.runAsNonRoot=true", [input.kind, c.name])
}

# Terraform HCL2 security rules (aws_security_group, aws_s3_bucket, aws_db_instance).
tf_resources := object.get(input, "resource", {}) if {
	is_object(input)
}

deny contains msg if {
	some name, sg in object.get(tf_resources, "aws_security_group", {})
	ingresses := as_array(object.get(sg, "ingress", []))
	some ing in ingresses
	"0.0.0.0/0" in object.get(ing, "cidr_blocks", [])
	ing.from_port <= 22
	ing.to_port >= 22
	msg := sprintf("aws_security_group.%s allows SSH (port 22) from 0.0.0.0/0", [name])
}

deny contains msg if {
	some name, sg in object.get(tf_resources, "aws_security_group", {})
	ingresses := as_array(object.get(sg, "ingress", []))
	some ing in ingresses
	"0.0.0.0/0" in object.get(ing, "cidr_blocks", [])
	ing.from_port <= 3389
	ing.to_port >= 3389
	msg := sprintf("aws_security_group.%s allows RDP (port 3389) from 0.0.0.0/0", [name])
}

deny contains msg if {
	some name, bucket in object.get(tf_resources, "aws_s3_bucket", {})
	object.get(bucket, "acl", "") in {"public-read", "public-read-write"}
	msg := sprintf("aws_s3_bucket.%s must not use public ACL %q", [name, bucket.acl])
}

deny contains msg if {
	some name, db in object.get(tf_resources, "aws_db_instance", {})
	object.get(db, "publicly_accessible", false) == true
	msg := sprintf("aws_db_instance.%s must not be publicly_accessible", [name])
}

deny contains msg if {
	some name, db in object.get(tf_resources, "aws_db_instance", {})
	object.get(db, "storage_encrypted", true) == false
	msg := sprintf("aws_db_instance.%s must enable storage_encrypted", [name])
}

as_array(x) := x if is_array(x)
as_array(x) := [x] if not is_array(x)
