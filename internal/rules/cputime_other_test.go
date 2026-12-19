//go:build !linux

package rules_test

import "time"

func threadCPU() (time.Duration, bool) { return 0, false }
