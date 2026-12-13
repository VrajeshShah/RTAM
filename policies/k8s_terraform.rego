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
