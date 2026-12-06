// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const batchStep = `step "motd" {
    command {
      command = "true"
    }
  }`

func TestCircuitBatchErrors(t *testing.T) {
	for attrs, want := range map[string]string{
		`batch_size = 2`: "strategy = \"per_host\"",
		`strategy = "per_host"` + "\n" + `batch_size = 0`:                                  "isn't a number of hosts",
		`strategy = "per_host"` + "\n" + `batch_size = "0%"`:                               "isn't a percentage",
		`strategy = "per_host"` + "\n" + `batch_size = var.n`:                              "must be a constant",
		`strategy = "per_host"` + "\n" + `batch_size = []`:                                 "at least one size",
		`strategy = "per_host"` + "\n" + `batch_size = [1, 0]`:                             "item 2: \"0\" isn't a number of hosts",
		`strategy = "per_host"` + "\n" + `batch_size = [1, "0%"]`:                          "item 2: \"0%\" isn't a percentage",
		`strategy = "per_host"` + "\n" + `batch_size = [1, [2]]`:                           "must be a constant",
		`strategy = "per_host"` + "\n" + `max_failures = 1`:                                "needs batch_size",
		`strategy = "per_host"` + "\n" + `batch_size = 2` + "\n" + `max_failures = -1`:     "0 or more",
		`strategy = "per_host"` + "\n" + `batch_size = 2` + "\n" + `max_failures = "101%"`: "percentage from 0%",
		`strategy = "per_host"` + "\n" + `batch_size = 2` + "\n" + `max_failures = 1.5`:    "isn't a number of hosts",
	} {
		_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": onceCircuit(attrs, batchStep)})
		if !strings.Contains(diags.Error(), want) {
			t.Errorf("%s: got %q, want %q", attrs, diags.Error(), want)
		}
	}
}

func TestCircuitBatchRefusesRunOnce(t *testing.T) {
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": onceCircuit(`strategy = "per_host"`+"\n"+`batch_size = 1`, `step "migrate" {
    run_once = true
    command {
      command = "true"
    }
  }`)})
	if !strings.Contains(diags.Error(), "run_once in a batched circuit") {
		t.Fatalf("got %q", diags.Error())
	}
}

func TestConn3xBatches(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"web.circuit.hcl": strings.Replace(onceCircuit(`strategy = "per_host"`+"\n"+`batch_size = "40%"`+"\n"+`max_failures = 1`, batchStep), `"app"`, `"web"`, 1),
		"db.circuit.hcl":  onceCircuit(`strategy = "per_host"`, batchStep),
		"main.tf.json":    `{"circuit": {"ignored": {"batch_size": 1}}}`, // JSON can't hold circuits
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, diags := Conn3xBatches(dir)
	if diags.HasErrors() || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, diags)
	}
	want := Conn3xBatch{Circuit: "web", Sizes: []Conn3xBatchSize{{Percent: 40}}, MaxFailures: 1}
	if b := got[0]; !reflect.DeepEqual(b, want) || !slices.Equal(b.Of(5), []int{2, 2, 1}) || !slices.Equal(b.Of(1), []int{1}) {
		t.Errorf("got %+v, Of(5) = %v", b, b.Of(5))
	}
}

// A circuit reads the same batches whichever file it's in: the config loader
// lowers circuits from .tf and .tofu files too (#1357).
func TestConn3xBatchesInEveryCircuitFile(t *testing.T) {
	src := onceCircuit(`strategy = "per_host"`+"\n"+`batch_size = 2`+"\n"+`max_failures = 0`, batchStep)
	want := []Conn3xBatch{{Circuit: "app", Sizes: []Conn3xBatchSize{{Size: 2}}}}
	for _, name := range []string{"main.circuit.hcl", "main.tf", "main.tofu"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		got, diags := Conn3xBatches(dir)
		if diags.HasErrors() || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, %v, want %+v", name, got, diags, want)
		}
	}
}

func TestConn3xMaxFailures(t *testing.T) {
	for s, want := range map[string]Conn3xBatch{
		"0":   {},
		"3":   {MaxFailures: 3},
		"0%":  {},
		"25%": {FailedPercent: 25},
	} {
		var b Conn3xBatch
		var err error
		if b.MaxFailures, b.FailedPercent, err = ParseConn3xMaxFailures(s); err != nil || !reflect.DeepEqual(b, want) {
			t.Errorf("%s: got %+v, %v", s, b, err)
		}
	}
	// Rounded down: 25% of 10 hosts lets 2 fail, and the third stops it.
	if got := (Conn3xBatch{FailedPercent: 25}).FailuresOf(10); got != 2 {
		t.Errorf("25%% of 10 = %d", got)
	}
	if got := (Conn3xBatch{MaxFailures: 3}).FailuresOf(10); got != 3 {
		t.Errorf("3 of 10 = %d", got)
	}
}

// A list reads as Ansible's serial: each size is the next batch's, mixed
// numbers and percentages, and the last repeats.
func TestConn3xBatchesList(t *testing.T) {
	dir := t.TempDir()
	src := onceCircuit(`strategy = "per_host"`+"\n"+`batch_size = [1, 5, "50%"]`, batchStep)
	if err := os.WriteFile(filepath.Join(dir, "main.circuit.hcl"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, diags := Conn3xBatches(dir)
	want := []Conn3xBatch{{Circuit: "app", Sizes: []Conn3xBatchSize{{Size: 1}, {Size: 5}, {Percent: 50}}}}
	if diags.HasErrors() || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v, want %+v", got, diags, want)
	}
}

func TestConn3xBatchOf(t *testing.T) {
	sizes := func(s ...string) Conn3xBatch {
		var b Conn3xBatch
		for _, s := range s {
			var size Conn3xBatchSize
			var err error
			if size.Size, size.Percent, err = ParseConn3xBatchSize(s); err != nil {
				t.Fatal(err)
			}
			b.Sizes = append(b.Sizes, size)
		}
		return b
	}
	for _, tc := range []struct {
		b    Conn3xBatch
		n    int
		want []int
	}{
		{sizes("1", "5", "50%"), 20, []int{1, 5, 10, 4}}, // the issue's example
		{sizes("1", "5", "50%"), 7, []int{1, 5, 1}},
		{sizes("1", "5", "50%"), 1, []int{1}},
		{sizes("2", "50%"), 9, []int{2, 4, 3}}, // 50% is of all 9, rounded down
		{sizes("1", "30%"), 10, []int{1, 3, 3, 3}},
		{sizes("10%"), 3, []int{1, 1, 1}}, // never smaller than one host
		{sizes("10%"), 5, []int{1, 1, 1, 1, 1}},
		{sizes("50%"), 15, []int{7, 7, 1}}, // 7 of 15, not 8
		{sizes("33%"), 100, []int{33, 33, 33, 1}},
		{sizes("5"), 12, []int{5, 5, 2}}, // one size, as before
		{sizes("5"), 0, nil},
		{sizes("1", "30%"), 7, []int{1, 2, 2, 2}},
	} {
		if got := tc.b.Of(tc.n); !slices.Equal(got, tc.want) {
			t.Errorf("%+v of %d: got %v, want %v", tc.b.Sizes, tc.n, got, tc.want)
		}
	}
}
