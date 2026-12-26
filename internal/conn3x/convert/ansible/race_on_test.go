// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build race

package ansible

import "testing"

// raceOn is true under -race, which slows code unevenly, so timing tests
// skip there.
const raceOn = true

// slowInstrumented reports whether -race or -cover slows the test binary, so
// wall-clock and allocation bounds skip; the functional checks still run.
func slowInstrumented() bool { return raceOn || testing.CoverMode() != "" }
