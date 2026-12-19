package trap

import "time"

// SetDumpDuration shortens the dump tarpit for tests and returns a func that restores it.
func SetDumpDuration(d time.Duration) func() {
	old := dumpDuration
	dumpDuration = d
	return func() { dumpDuration = old }
}
