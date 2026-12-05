// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/conn3x/provider"
	"github.com/opentofu/opentofu/internal/states"
)

func rollbackTestState(t *testing.T) *states.State {
	t.Helper()
	sshd := addrs.Resource{Mode: addrs.ManagedResourceMode, Type: "conn3x_line", Name: "web__sshd"}
	put := func(s *states.SyncState, typ, name string, key addrs.InstanceKey, attrs string, deps ...addrs.ConfigResource) {
		s.SetResourceInstanceCurrent(
			addrs.Resource{Mode: addrs.ManagedResourceMode, Type: typ, Name: name}.Instance(key).Absolute(addrs.RootModuleInstance),
			&states.ResourceInstanceObjectSrc{AttrsJSON: []byte(attrs), Status: states.ObjectReady, Dependencies: deps},
			addrs.AbsProviderConfig{Provider: addrs.NewDefaultProvider("conn3x"), Module: addrs.RootModule},
			addrs.NoKey,
		)
	}
	watches := sshd.InModule(addrs.RootModule)
	return states.BuildState(func(s *states.SyncState) {
		put(s, "conn3x_line", "web__sshd", addrs.StringKey("web1"), `{"path":"/etc/ssh/sshd_config","ssh":{"host":"10.0.0.1"}}`)
		put(s, "conn3x_package", "web__nginx", addrs.StringKey("web1"), `{"ssh":{"host":"10.0.0.1"}}`)
		put(s, "conn3x_service_action", "web__reload_sshd", addrs.StringKey("web1"), `{"name":"sshd","action":"reload","ssh":{"host":"10.0.0.1"}}`, watches)
		put(s, "conn3x_service_action", "web__reload_sshd", addrs.StringKey("web2"), `{"name":"sshd","action":"reload","ssh":{"host":"10.0.0.2"}}`, watches)
		put(s, "conn3x_command_action", "web__notify", addrs.StringKey("web1"), `{"command":"curl -H 'token: s3cret' x","ssh":{"host":"10.0.0.1"}}`, watches)
		put(s, "conn3x_service_action", "web__restart_nginx", addrs.StringKey("web1"), `{"name":"nginx","ssh":{"host":"10.0.0.1"}}`)
	})
}

const sshdAddr = `conn3x_line.web__sshd["web1"]`

func TestRollbackPutsBackAndNamesHandlers(t *testing.T) {
	var gotType string
	var gotForce bool
	fake := func(_ context.Context, typ string, _ uint64, attrs []byte, force bool) (provider.RolledBack, error) {
		gotType, gotForce = typ, force
		if !strings.Contains(string(attrs), "/etc/ssh/sshd_config") {
			t.Errorf("the rollback got %s, not the step's state", attrs)
		}
		return provider.RolledBack{Path: "/etc/ssh/sshd_config", Backup: "/etc/ssh/sshd_config.conn3x-1~", Saved: "/etc/ssh/sshd_config.conn3x-2~"}, nil
	}
	var out, errOut bytes.Buffer
	if code := runRollback(context.Background(), rollbackTestState(t), sshdAddr, true, false, fake, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if gotType != "conn3x_line" || !gotForce {
		t.Errorf("rolled back a %s with force %v", gotType, gotForce)
	}
	s := out.String()
	for _, want := range []string{
		"Put /etc/ssh/sshd_config back from /etc/ssh/sshd_config.conn3x-1~.",
		"/etc/ssh/sshd_config.conn3x-2~",
		`conn3x_service_action.web__reload_sshd["web1"]: sudo systemctl reload sshd`,
		`conn3x_command_action.web__notify["web1"]: its command, which conn3x state show`,
		rollbackStillAsks,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the output has no %q:\n%s", want, s)
		}
	}
	// Another host's handler, one watching another step, and a command's text aren't in it.
	for _, not := range []string{`["web2"]`, "restart_nginx", "s3cret"} {
		if strings.Contains(s, not) {
			t.Errorf("the output has %q:\n%s", not, s)
		}
	}
}

func TestRollbackJSON(t *testing.T) {
	fake := func(context.Context, string, uint64, []byte, bool) (provider.RolledBack, error) {
		return provider.RolledBack{Path: "/p", Backup: "/p.conn3x-1~"}, nil
	}
	var out bytes.Buffer
	if code := runRollback(context.Background(), rollbackTestState(t), sshdAddr, false, true, fake, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	var got rollbackResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if got.Status != "rolled_back" || got.BackupFile != "/p.conn3x-1~" || got.Note != rollbackStillAsks || len(got.Handlers) != 2 {
		t.Errorf("got %+v", got)
	}
}

// Refusals exit 1, say why, and only reach the host for a step that has a
// backup to put back.
func TestRollbackRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		addr    string
		err     error
		want    string
		reaches bool
	}{
		"not an address":  {"conn3x_line", nil, "isn't a resource instance address", false},
		"not in state":    {`conn3x_line.web__sshd["web9"]`, nil, "isn't in the state", false},
		"not a file step": {`conn3x_package.web__nginx["web1"]`, nil, "isn't a file, template, line, block, ini or replace step", false},
		"no backup":       {sshdAddr, fmt.Errorf("the step has no backup_file"), "no backup_file", true},
		"changed":         {sshdAddr, provider.ErrChangedSinceApply, "rollback -force", true},
	} {
		t.Run(name, func(t *testing.T) {
			reached := false
			fake := func(context.Context, string, uint64, []byte, bool) (provider.RolledBack, error) {
				reached = true
				return provider.RolledBack{}, tc.err
			}
			var out, errOut bytes.Buffer
			if code := runRollback(context.Background(), rollbackTestState(t), tc.addr, false, false, fake, &out, &errOut); code != 1 {
				t.Errorf("exit %d", code)
			}
			if reached != tc.reaches {
				t.Errorf("reached the host: %v", reached)
			}
			if !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("stdout %q, stderr %q, want %q", out.String(), errOut.String(), tc.want)
			}
		})
	}
}
