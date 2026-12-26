package templates

import "embed"

// FS embeds starter rtam.yaml templates and portable linked skill files.
//
//go:embed rtam-*.yaml all:skills ci/github-actions.yaml design-system.md ui-audit.mjs
var FS embed.FS
