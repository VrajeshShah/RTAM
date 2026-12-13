package main

import rego.v1

disallowed_licenses := {"AGPL-3.0", "AGPL-3.0-only", "GPL-3.0", "GPL-3.0-only", "SSPL-1.0"}

# Evaluates CycloneDX JSON SBOM components against org license policy.
deny contains msg if {
	some comp in input.components
	some lic in comp.licenses
	id := object.get(lic, ["license", "id"], "")
	id in disallowed_licenses
	msg := sprintf("package %q uses disallowed license %q", [comp.name, id])
}
