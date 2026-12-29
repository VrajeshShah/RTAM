package main

import rego.v1

disallowed_license_re := `(^|[^A-Z0-9])((AGPL-3\.0|GPL-3\.0)(-ONLY|-OR-LATER)?|SSPL-1\.0|GNU GENERAL PUBLIC LICENSE V3)($|[^A-Z0-9])`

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
	regex.match(disallowed_license_re, upper(val))
	msg := sprintf("package %q uses disallowed license %q", [comp.name, val])
}
