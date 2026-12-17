// Package version holds build information, set by the linker at release time.
package version

import "fmt"

// Set with -ldflags "-X github.com/NishantChandla/flytrap/internal/version.Version=..." by GoReleaser.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String is the one-line version shown by `flytrap version`.
func String() string {
	return fmt.Sprintf("flytrap %s (commit %s, built %s)", Version, Commit, Date)
}
