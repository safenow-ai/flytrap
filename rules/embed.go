// Package rulesbundle embeds the managed rules bundle this binary was released with, so a fresh
// install has rules with no network access. The feed only ever moves forward from it.
//
// baseline.tar.gz and its .sig are a release of the rules feed (safenow-ai/flytrap-rules), copied
// here unchanged; internal/feed verifies the signature like any downloaded bundle. To refresh them,
// copy bundle-<version>.tar.gz and bundle-<version>.tar.gz.sig from the feed's latest release (see
// docs/rules.md).
package rulesbundle

import _ "embed"

// Bundle is the embedded bundle (a feed release tarball).
//
//go:embed baseline.tar.gz
var Bundle []byte

// Signature is its detached signature.
//
//go:embed baseline.tar.gz.sig
var Signature []byte
