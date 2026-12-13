package schemas

import "embed"

// FS embeds all RTAM JSON Schema files for compile-time validation.
//
//go:embed *.schema.json
var FS embed.FS
