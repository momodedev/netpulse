package migrations

import "embed"

// FS holds the embedded SQL schema migrations bundled into the binary.
//
//go:embed *.sql
var FS embed.FS
