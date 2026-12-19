// Package console embeds the built console SPA (console/ builds into dist/). The admin listener
// serves it at / with SPA fallback (internal/trap/apiv1_console.go).
package console

import "embed"

// Dist holds dist/: index.html and the hashed assets under dist/assets/.
//
//go:embed all:dist
var Dist embed.FS
