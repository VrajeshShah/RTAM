package templates

import "embed"

// FS embeds starter rtam.yaml templates and portable linked skill files.
//
//go:embed rtam-*.yaml all:skills ci/github-actions.yaml
var FS embed.FS
