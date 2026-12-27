package gates

// Gate image role identifiers matching the 3 role-based RTAM container images.
const (
	ImageRoleCore = "core"
	ImageRoleDAST = "dast"
	ImageRoleUI   = "ui"

	// GateImageRepoPrefix is the GHCR repository prefix for role-based gate images.
	GateImageRepoPrefix = "ghcr.io/vrajeshshah/rtam-gates-"
)

// AllImageRoles lists all supported gate image roles in canonical order.
var AllImageRoles = []string{ImageRoleCore, ImageRoleDAST, ImageRoleUI}

// ImageRepoForRole returns the GHCR repository name for a gate image role.
func ImageRepoForRole(role string) string {
	return GateImageRepoPrefix + role
}

// DefaultImageForRole returns ghcr.io/vrajeshshah/rtam-gates-<role>:<version>
// (using :latest when version is empty or "dev").
func DefaultImageForRole(role, version string) string {
	tag := version
	if tag == "" || tag == "dev" {
		tag = "latest"
	}
	return ImageRepoForRole(role) + ":" + tag
}

// RoleForTool maps a scanner tool name to its role-based container image.
func RoleForTool(tool string) string {
	switch tool {
	case "zap", "zap-baseline.py", "zap-api-scan.py", "nuclei", "schemathesis", "auth-seed", "health-probe":
		return ImageRoleDAST
	case "ui-audit":
		return ImageRoleUI
	default:
		return ImageRoleCore
	}
}
