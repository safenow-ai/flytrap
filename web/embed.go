// Package web holds the dashboard templates and static assets, embedded into the binary.
package web

import "embed"

// FS holds templates/ and static/.
//
//go:embed templates/*.html static/*
var FS embed.FS
