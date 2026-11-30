// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
)

func retryCircuit(retry string) string {
	return `
circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "key" {
    ` + retry + `
    command {
      command = "true"
    }
  }
  step "other" {
    command {
      command = "true"
    }
  }
}
`
}

// A step's retry block lands on its ssh block, where the provider reads it.
func TestStepRetryLowersToSSH(t *testing.T) {
	for name, tc := range map[string]struct {
		retry          string
		attempts       cty.Value
		delay          cty.Value
		wantNoDelaySet bool
	}{
		"both":          {retry: "retry {\n      attempts = 6\n      delay = \"10s\"\n    }", attempts: cty.NumberIntVal(6), delay: cty.StringVal("10s")},
		"attempts only": {retry: `retry { attempts = 2 }`, attempts: cty.NumberIntVal(2), wantNoDelaySet: true},
	} {
		t.Run(name, func(t *testing.T) {
			mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": retryCircuit(tc.retry)})
			if diags.HasErrors() {
				t.Fatal(diags.Error())
			}
			r := mod.ManagedResources["conn3x_command.a__key"]
			ssh, _, _ := r.Config.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "ssh"}}})
			attrs, _ := ssh.Blocks[0].Body.JustAttributes()
			if got, _ := attrs["retry_attempts"].Expr.Value(nil); !got.RawEquals(tc.attempts) {
				t.Errorf("retry_attempts = %#v, want %#v", got, tc.attempts)
			}
			other, _, _ := mod.ManagedResources["conn3x_command.a__other"].Config.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "ssh"}}})
			if otherAttrs, _ := other.Blocks[0].Body.JustAttributes(); otherAttrs["retry_attempts"] != nil || otherAttrs["retry_delay"] != nil {
				t.Error("a step without a retry block got one")
			}
			d, ok := attrs["retry_delay"]
			if tc.wantNoDelaySet {
				if ok {
					t.Error("retry_delay is set without a delay")
				}
				return
			}
			if got, _ := d.Expr.Value(nil); !got.RawEquals(tc.delay) {
				t.Errorf("retry_delay = %#v, want %#v", got, tc.delay)
			}
		})
	}
}

func TestStepRetryErrors(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"zero attempts":     {retryCircuit(`retry { attempts = 0 }`), "Invalid retry attempts"},
		"fraction":          {retryCircuit(`retry { attempts = 1.5 }`), "Invalid retry attempts"},
		"string attempts":   {retryCircuit(`retry { attempts = "three" }`), "Invalid retry attempts"},
		"no attempts":       {retryCircuit(`retry { delay = "1s" }`), "attempts"},
		"bad delay":         {retryCircuit("retry {\n      attempts = 2\n      delay = \"ten\"\n    }"), "Invalid retry delay"},
		"bare number delay": {retryCircuit("retry {\n      attempts = 2\n      delay = 10\n    }"), "Invalid retry delay"},
		"negative delay":    {retryCircuit("retry {\n      attempts = 2\n      delay = \"-1s\"\n    }"), "Invalid retry delay"},
		"unknown argument":  {retryCircuit("retry {\n      attempts = 2\n      until = true\n    }"), "until"},
		"two blocks": {retryCircuit(`retry { attempts = 2 }
    retry { attempts = 3 }`), "Duplicate retry block"},
		"in circuit ssh": {strings.Replace(retryCircuit(""), `user = "root"`, `user = "root"
    retry_attempts = 3`, 1), "retry block of its own"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": tc.src})
			if !diags.HasErrors() {
				t.Fatal("no error")
			}
			if !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", diags.Error(), tc.want)
			}
		})
	}
}
