// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"context"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/agent"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// TestBecomeIgnoresLoginPath puts a sed, env, id and sh of the login user's
// own first on their PATH, on a sudo with no secure_path, which hands that
// PATH to root. Steps run as root, through the shell and the agent, must
// still run the real programs.
func TestBecomeIgnoresLoginPath(t *testing.T) {
	ctx := context.Background()
	h := startHost(t, "ubuntu2404")
	addDeploy(h, "", "PermitUserEnvironment yes")
	h.exec("", "sh", "-c", `set -e
sed -i '/secure_path/d' /etc/sudoers && visudo -cq
mkdir -p /home/deploy/bin
for p in sed env id sh; do printf '#!/bin/sh\necho planted\ntouch /tmp/planted-ran\n' > /home/deploy/bin/$p; done
chmod 755 /home/deploy/bin/*
echo PATH=/home/deploy/bin:/usr/sbin:/usr/bin:/sbin:/bin > /home/deploy/.ssh/environment
chown -R deploy:deploy /home/deploy/bin /home/deploy/.ssh`)

	c := h.dial(t, "deploy")
	// The host is set up as intended: plain sudo runs the planted id.
	if res, err := c.Run(ctx, "sudo -n -- /bin/sh -c id", nil); err != nil || string(res.Stdout) != "planted\n" {
		t.Fatalf("plain sudo ran %q, %v; want the planted id", res.Stdout, err)
	}
	h.exec("", "rm", "/tmp/planted-ran")

	const cmd = `id -u; echo x | sed s/x/y/; env echo e; sh -c 'echo z'`
	const want = "0\ny\ne\nz\n"
	become := &ssh.Become{Client: c}
	if res, err := become.Run(ctx, cmd, nil); err != nil || string(res.Stdout) != want {
		t.Fatalf("shell: got %q, %v (stderr %q), want %q", res.Stdout, err, res.Stderr, want)
	}
	a, err := agent.Attach(ctx, c, agent.Options{Upload: true, Version: "e2e", Payload: builtAgent, Become: become})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if res, err := a.Run(ctx, cmd, nil); err != nil || string(res.Stdout) != want {
		t.Fatalf("agent: got %q, %v (stderr %q), want %q", res.Stdout, err, res.Stderr, want)
	}
	if got := h.exec("", "sh", "-c", "test -e /tmp/planted-ran && echo ran || echo clean"); got != "clean\n" {
		t.Fatalf("a planted program ran as root: %q", got)
	}
}
