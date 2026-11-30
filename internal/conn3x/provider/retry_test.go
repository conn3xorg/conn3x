// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func retrySSH(attempts, delay cty.Value) cty.Value {
	return cty.ObjectVal(map[string]cty.Value{"host": cty.StringVal("h"), "retry_attempts": attempts, "retry_delay": delay})
}

func TestStepRetrySettings(t *testing.T) {
	for name, tc := range map[string]struct {
		attempts, delay cty.Value
		want            int
		wantDelay       time.Duration
		wantErr         string
	}{
		"unset":          {cty.NullVal(cty.Number), cty.NullVal(cty.String), 1, defaultRetryDelay, ""},
		"set":            {cty.NumberIntVal(6), cty.StringVal("10s"), 6, 10 * time.Second, ""},
		"zero delay":     {cty.NumberIntVal(2), cty.StringVal("0s"), 2, 0, ""},
		"unknown":        {cty.UnknownVal(cty.Number), cty.UnknownVal(cty.String), 1, defaultRetryDelay, ""},
		"zero attempts":  {cty.NumberIntVal(0), cty.NullVal(cty.String), 0, 0, "at least 1"},
		"fraction":       {cty.NumberFloatVal(2.5), cty.NullVal(cty.String), 0, 0, "at least 1"},
		"bad delay":      {cty.NumberIntVal(2), cty.StringVal("soon"), 0, 0, "duration"},
		"negative delay": {cty.NumberIntVal(2), cty.StringVal("-1s"), 0, 0, "duration"},
	} {
		t.Run(name, func(t *testing.T) {
			n, d, err := stepRetry(retrySSH(tc.attempts, tc.delay))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one mentioning %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || n != tc.want || d != tc.wantDelay {
				t.Fatalf("got %d, %s, %v; want %d, %s", n, d, err, tc.want, tc.wantDelay)
			}
		})
	}
}

// A step that fails tries again after the delay, up to its attempts, and
// stops at the first success.
func TestApplyRetrying(t *testing.T) {
	for name, tc := range map[string]struct {
		attempts  int64
		failFirst int
		wantCalls int
		wantErr   bool
	}{
		"no retry fails once":           {1, 1, 1, true},
		"fails twice then succeeds":     {3, 2, 3, false},
		"succeeds first, no retry":      {3, 0, 1, false},
		"fails every try":               {3, 99, 3, true},
		"stops at the first success":    {5, 1, 2, false},
		"fails until the last succeeds": {4, 3, 4, false},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			rt := resourceType{apply: func(context.Context, providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
				calls++
				var resp providers.ApplyResourceChangeResponse
				if calls <= tc.failFirst {
					resp.Diagnostics = resp.Diagnostics.Append(errors.New("transient"))
				}
				return resp
			}}
			planned := cty.ObjectVal(map[string]cty.Value{"ssh": retrySSH(cty.NumberIntVal(tc.attempts), cty.StringVal("10ms"))})
			start := time.Now()
			resp := (&Provider{}).applyRetrying(context.Background(), rt, providers.ApplyResourceChangeRequest{TypeName: "conn3x_command", PlannedState: planned}, planned)
			if calls != tc.wantCalls || resp.Diagnostics.HasErrors() != tc.wantErr {
				t.Fatalf("%d calls, error %v; want %d calls, error %v", calls, resp.Diagnostics.HasErrors(), tc.wantCalls, tc.wantErr)
			}
			if min := time.Duration(calls-1) * 10 * time.Millisecond; time.Since(start) < min {
				t.Fatalf("%d tries took %s, under the %s of delays between them", calls, time.Since(start), min)
			}
			if tc.wantErr && tc.attempts > 1 && !strings.Contains(warnings(resp.Diagnostics), "failed 3 times") {
				t.Fatalf("no warning says how many tries failed: %v", resp.Diagnostics)
			}
		})
	}
}

func warnings(diags tfdiags.Diagnostics) string {
	var out []string
	for _, d := range diags {
		if d.Severity() == tfdiags.Warning {
			out = append(out, d.Description().Detail)
		}
	}
	return strings.Join(out, "\n")
}

// A stop during the delay ends the retries.
func TestApplyRetryingStops(t *testing.T) {
	calls := 0
	rt := resourceType{apply: func(context.Context, providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
		calls++
		var resp providers.ApplyResourceChangeResponse
		resp.Diagnostics = resp.Diagnostics.Append(errors.New("down"))
		return resp
	}}
	planned := cty.ObjectVal(map[string]cty.Value{"ssh": retrySSH(cty.NumberIntVal(5), cty.StringVal("1h"))})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	resp := (&Provider{}).applyRetrying(ctx, rt, providers.ApplyResourceChangeRequest{PlannedState: planned}, planned)
	if calls != 1 || !resp.Diagnostics.HasErrors() {
		t.Fatalf("%d calls, error %v; want 1 call and its error", calls, resp.Diagnostics.HasErrors())
	}
}

// A try that can't connect isn't retried, as Ansible's until doesn't
// retry an unreachable host; one whose command fails is.
func TestApplyRetryingSkipsConnectFailures(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing answers there now
	down := map[string]cty.Value{"host": cty.StringVal("127.0.0.1"), "port": cty.NumberIntVal(int64(port)),
		"user": cty.StringVal("x"), "timeout": cty.StringVal("10ms"), "retry_attempts": cty.NumberIntVal(3), "retry_delay": cty.StringVal("1ms")}
	for name, a := range connectionBlock().Block.Attributes {
		if _, ok := down[name]; !ok {
			down[name] = cty.NullVal(a.Type)
		}
	}
	conn := cty.ObjectVal(down)
	planned := cty.ObjectVal(map[string]cty.Value{"ssh": conn})
	for name, tc := range map[string]struct {
		connect   bool
		wantCalls int
	}{
		"connection failure": {true, 1},
		"command failure":    {false, 3},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			rt := resourceType{apply: func(ctx context.Context, _ providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
				calls++
				var resp providers.ApplyResourceChangeResponse
				if tc.connect {
					_, err := pooled(ctx, conn, 0)
					if err == nil {
						t.Fatal("connected to a closed port")
					}
					resp.Diagnostics = resp.Diagnostics.Append(err)
				} else {
					resp.Diagnostics = resp.Diagnostics.Append(errors.New("exit status 1"))
				}
				return resp
			}}
			resp := (&Provider{}).applyRetrying(context.Background(), rt, providers.ApplyResourceChangeRequest{PlannedState: planned}, planned)
			if calls != tc.wantCalls || !resp.Diagnostics.HasErrors() {
				t.Fatalf("%d tries, error %v; want %d and an error", calls, resp.Diagnostics.HasErrors(), tc.wantCalls)
			}
		})
	}
}
