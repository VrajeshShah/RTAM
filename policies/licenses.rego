package main

import rego.v1

disallowed_licenses := {"AGPL-3.0", "AGPL-3.0-only", "GPL-3.0", "GPL-3.0-only", "SSPL-1.0"}

# Evaluates CycloneDX JSON SBOM components against org license policy (id, name, or SPDX expression).
deny contains msg if {
	some comp in input.components
	some lic in comp.licenses
	some val in [
		object.get(lic, ["license", "id"], ""),
		object.get(lic, ["license", "name"], ""),
		object.get(lic, "expression", ""),
	]
	val != ""
	some bad in disallowed_licenses
	contains(upper(val), bad)
	msg := sprintf("package %q uses disallowed license %q", [comp.name, val])
}
