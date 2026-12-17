// Package packs embeds the built-in decoy packs. Packs are YAML plus Go text/template; see
// docs/packs.md to write your own.
package packs

import "embed"

// FS holds every built-in pack.
//
//go:embed *.yaml
var FS embed.FS
