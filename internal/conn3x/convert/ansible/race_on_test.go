// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build race

package ansible

// raceOn is true under -race, which slows code unevenly, so timing tests
// skip there.
const raceOn = true
