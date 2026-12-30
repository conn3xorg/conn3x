// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sshconfig "github.com/kevinburke/ssh_config"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/agent"
	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/transport"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
	"github.com/opentofu/opentofu/internal/conn3x/version"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// connectionBlock is the "ssh" block every host resource carries. It is not
// called "connection" because OpenTofu reserves that name in resources for
// provisioners and strips it before the provider sees the configuration.
//
// There is deliberately no inline private key: resource attributes are
// stored in state, so a key would end up there. Point private_key_file at a
// key, or leave it unset to use the SSH agent.
func connectionBlock() *configschema.NestedBlock {
	return &configschema.NestedBlock{
		Nesting:  configschema.NestingSingle,
		MinItems: 1,
		MaxItems: 1,
		Block: configschema.Block{
			Description: "How to reach the host over SSH.",
			Attributes: map[string]*configschema.Attribute{
				"host": {Type: cty.String, Required: true, Description: "Hostname or IP address."},
				"controller": {
					Type:        cty.Bool,
					Optional:    true,
					Description: "Set by the circuit for a step with on = \"controller\": run on the machine Conn3x runs on, with /bin/sh, as whoever runs Conn3x, and no SSH.",
				},
				"port": {Type: cty.Number, Optional: true, Description: "SSH port. Defaults to 22."},
				"container": {
					Type:        cty.String,
					Optional:    true,
					Description: "Reach the host as this container, with container_engine's exec on the machine Conn3x runs on, instead of SSH. The other SSH settings aren't read, except user and become. Steps that need SSH itself, such as Windows and network device steps, ssh_tunnel and the agent, aren't available.",
				},
				"container_engine": {Type: cty.String, Optional: true, Description: "With container: \"podman\" (default), \"docker\" or \"kubectl\"."},
				"kube_namespace":   {Type: cty.String, Optional: true, Description: "With container_engine = \"kubectl\": the pod's namespace."},
				"kube_context":     {Type: cty.String, Optional: true, Description: "With container_engine = \"kubectl\": the kubeconfig context to use."},
				"user":             {Type: cty.String, Optional: true, Description: "User to log in as. Required unless ssh_config_file sets one."},
				"jump_hosts": {
					Type:        cty.List(cty.String),
					Optional:    true,
					Description: "Hosts to connect through first, in order, like ssh -J: [user@]host[:port]. Each is checked against known_hosts and uses the same key.",
				},
				"proxy_command": {
					Type:        cty.List(cty.String),
					Optional:    true,
					Description: "A command whose stdin and stdout carry the SSH connection, like OpenSSH's ProxyCommand, as a list of arguments: %h is the host, %p the port, %r the user and %% a percent sign. It runs directly, not through a shell, on the machine running Conn3x. For AWS Session Manager, [\"aws\", \"ssm\", \"start-session\", \"--target\", \"%h\", \"--document-name\", \"AWS-StartSSHSession\", \"--parameters\", \"portNumber=%p\"]. Can't be combined with jump_hosts.",
				},
				"ssh_config_file": {
					Type:        cty.String,
					Optional:    true,
					Description: "An OpenSSH config file, such as ~/.ssh/config, to read HostName, User, Port, IdentityFile, ProxyJump, ProxyCommand and UserKnownHostsFile from, with host as the Host alias. Each ProxyJump hop is looked up the same way. Anything set in this block wins. Nothing is read unless this is set.",
				},
				"private_key_file":  {Type: cty.String, Optional: true, Description: "Path to a private key. Defaults to the SSH agent."},
				"host_key":          {Type: cty.String, Optional: true, Description: "Pinned host public key, in authorized_keys format."},
				"known_hosts_file":  {Type: cty.String, Optional: true, Description: "known_hosts file to verify the host against. Defaults to ~/.ssh/known_hosts."},
				"legacy_algorithms": {Type: cty.Bool, Optional: true, Description: "true also offers this host, never a jump host, the SHA-1 algorithms an old device may need: ssh-rsa host key signatures, SHA-1 Diffie-Hellman key exchange and hmac-sha1, after the modern ones. Classic Cisco IOS 15 needs it. SHA-1 is weaker: set it only for the devices that can't do better, and upgrade them or reach them through a jump host when you can. Defaults to false."},
				"become":            {Type: cty.Bool, Optional: true, Description: "Run commands as root through sudo, or doas or su with become_method. Commands run as root with a fixed PATH, whatever sudoers or doas.conf set: /usr/local/sbin, /usr/local/bin, /usr/sbin, /usr/bin, /sbin, /bin, /run/wrappers/bin, /run/current-system/sw/bin, /nix/var/nix/profiles/default/bin, /run/current-system/profile/sbin, /run/current-system/profile/bin and /snap/bin. Call a tool anywhere else, such as under /opt or in a custom secure_path, by its full path, or set PATH in the command's environment. A sudo password used on a login account someone else controls is theirs too: if the login is compromised, change the password."},
				"become_method": {
					Type:        cty.String,
					Optional:    true,
					Description: "How become reaches root: \"sudo\", the default, \"doas\" or \"su\". doas uses a nopass rule in /etc/doas.conf (permit nopass <user> as root) where there is one, and otherwise the login user's password from become_password_file. su always needs root's password in become_password_file. doas and su read the password from a terminal, so each of their commands gets one; Conn3x answers only their own prompt, once per command, and once the password has gone to a host without the command starting there, rejected, timed out or cancelled, it isn't sent to that host again in the run. Through su, or doas with a password, the agent isn't used: commands run in the shell. With container, become runs the exec as root and this isn't read.",
				},
				"agent": {
					Type:        cty.Bool,
					Optional:    true,
					Description: "Run commands through the conn3x agent: a small program conn3x copies to the host and keeps running for the whole run, so each command costs one round trip instead of a new SSH session. An apply uploads it to ~/.cache/conn3x, checked by sha256; a plan only uses a copy already there. Hosts that can't run it fall back to plain shell commands. With become it runs as root, one agent per host and login user, cached in root's own directory. Commands through it get the PATH the same command would get over SSH: with become, the fixed root PATH become describes; without it, the login's. Overrides the CONN3X_AGENT environment variable: on, off, or require, which fails an apply rather than fall back to the shell. Defaults to off.",
				},
				"timeout": {
					Type:        cty.String,
					Optional:    true,
					Description: "How long to keep trying while the host isn't answering yet, such as a machine that is still booting. Defaults to \"3m\".",
				},
				"confirm_after": {
					Type:        cty.String,
					Optional:    true,
					Description: "Experimental, EOS steps only. How long to wait after committing a change before logging in again to confirm it. A change that cuts off SSH can take a few seconds to bite; confirming too soon would keep it. Defaults to \"30s\"; at least \"5s\" and under \"4m\", so the confirm lands before the switch's 5-minute revert timer.",
				},
				"become_password_file": {
					Type:        cty.String,
					Optional:    true,
					Description: "File holding the become password: sudo's or doas's, which is the login user's, when they need one, root's for su, or the enable password on Arista EOS. Outside Windows it must be a regular file you own, not a symlink, with no group or other permissions (chmod 600), and at most 4096 bytes. A file others can read, or a symlink, is refused. On Windows, restrict it with its ACL. The password itself never goes into configuration or state.",
				},
				"password_file": {
					Type:        cty.String,
					Optional:    true,
					Description: "File holding the login password, for a host or device that takes no key. Keys are tried first; the file is read only if the host still asks for a password, which is then sent once per connection, by the password method or as the answer to one keyboard-interactive password prompt, and never to a jump host, which logs in with a key. Until a host has accepted a user's password, Conn3x sends it to one host at a time, and once a host answers that it's wrong, it isn't sent again in the run, to any host; which host that is depends on the order Conn3x reaches them. A host that hangs up after the password instead of answering, as one starting up or shutting down does, or that asks for a code after the password, so Conn3x can't tell whether it was right, isn't taken to refuse it until that happens 3 times in a row, counted across all hosts until one accepts it: three hosts that ask for a code, reached first, stop the password for every host. So a wrong password costs a shared TACACS+ or RADIUS account one failed login where devices answer, and at most 3 where they hang up. Once a host has accepted it, a refusal from another host stops only that host, and hosts with different local passwords need a password_file each; a host that accepted it is stopped only by 3 refusals in a row, and its hang-ups don't count, so a reboot step gets through a long /run/nologin window. A host that takes passwords only by keyboard-interactive answers that the password is wrong during that window, so one with a long boot fails the reboot as refused after 3 polls: log in with a key to hosts you reboot. A host that accepted the password and then hangs up on every login for 15 minutes, with no gap of more than 2 minutes between them, or that hangs up in 5 separate runs of such hang-ups since it last accepted it, is taken to refuse it. Outside Windows the file must be a regular file you own, not a symlink, with no group or other permissions (chmod 600); on Windows, restrict it with its ACL. It may hold at most 4096 bytes. The password itself never goes into configuration or state.",
				},
				"retry_attempts": {
					Type:        cty.Number,
					Optional:    true,
					Description: "Set by the circuit from the step's retry block: how many times an apply tries the step before it fails. Plans never retry. Defaults to 1.",
				},
				"retry_delay": {
					Type:        cty.String,
					Optional:    true,
					Description: "Set by the circuit from the step's retry block: how long to wait after a failed try before the next. Defaults to \"5s\".",
				},
			},
		},
	}
}

// hostConn runs module commands on one host, through sudo when the ssh
// block asks for become. Connections are pooled: every resource that names
// the same host and login in one run shares a single SSH connection.
type hostConn struct {
	client   transport.Conn
	runner   modules.Runner
	useAgent bool
	require  bool        // CONN3X_AGENT=require: an apply fails rather than use the shell
	host     string      // for log messages
	become   *ssh.Become // set when commands run as root
	rootKey  string      // names the host in rootAgents

	famMu sync.Mutex
	fam   pkg.Family // the package family, read once per connection

	mu        sync.Mutex
	elevated  bool // Windows, with become: the login's token was checked
	agent     *agent.Client
	tried     [2]bool // attach tried without and with upload
	attachErr error   // why a required agent couldn't start
}

// packageFamily is the host's package family, read from /etc/os-release
// the first time a step asks and kept for the run: every package step
// would read the same file otherwise.
func (h *hostConn) packageFamily(ctx context.Context) (pkg.Family, error) {
	h.famMu.Lock()
	defer h.famMu.Unlock()
	if h.fam != "" {
		return h.fam, nil
	}
	f, err := pkg.DetectFamily(ctx, h)
	if err == nil {
		h.fam = f
	}
	return f, err
}

// Run sends cmd to the agent once one is attached, and through the shell
// otherwise. A command the agent fails to answer is never retried in the
// shell: it may already have run.
func (h *hostConn) Run(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a != nil {
		return a.Run(ctx, cmd, stdin)
	}
	return h.runner.Run(ctx, cmd, stdin)
}

// errNoAgent sends a native read to the shell: no agent is attached.
var errNoAgent = fmt.Errorf("no conn3x agent: %w", errors.ErrUnsupported)

// DialRemote opens a TCP connection from the host, for wait_for's url.
func (h *hostConn) DialRemote(ctx context.Context, addr string) (net.Conn, error) {
	d, ok := h.client.(transport.Dialer)
	if !ok {
		return nil, h.needsSSH("opening a connection from the host")
	}
	return d.DialRemote(ctx, addr)
}

// shellConn is a connection that also runs a raw command line, which
// Windows PowerShell and the network device CLIs need.
type shellConn interface {
	transport.Conn
	transport.Shell
}

// raw is the connection as a shellConn. Over a transport without one, its
// RunRaw and RunShell fail and say why.
func (h *hostConn) raw() shellConn {
	if s, ok := h.client.(shellConn); ok {
		return s
	}
	return noShell{h.client, h.needsSSH("a Windows or network device step")}
}

// needsSSH says a feature isn't there over the transport this host uses.
func (h *hostConn) needsSSH(what string) error {
	return fmt.Errorf("%s: %s needs an SSH connection, and this host isn't reached over SSH: %w", h.host, what, errors.ErrUnsupported)
}

type noShell struct {
	transport.Conn
	err error
}

func (n noShell) RunRaw(context.Context, string, []byte) (ssh.Result, error) {
	return ssh.Result{}, n.err
}

func (n noShell) RunShell(context.Context, []byte) (ssh.Result, error) {
	return ssh.Result{}, n.err
}

// ReadFile reads a file through the agent when one is attached. Without
// one, or where the agent can't match the shell, file.Read runs its shell
// command instead.
func (h *hostConn) ReadFile(ctx context.Context, path string) (modules.FileStat, error) {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a == nil {
		return modules.FileStat{}, errNoAgent
	}
	return a.ReadFile(ctx, path)
}

// ReadUnit reads a systemd unit through the agent, as ReadFile does.
func (h *hostConn) ReadUnit(ctx context.Context, unit string) (map[string]string, error) {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a == nil {
		return nil, errNoAgent
	}
	return a.ReadUnit(ctx, unit)
}

// attach starts the agent when this connection wants one, at most once
// without upload and once with it. When it can't, commands stay on the
// shell, unless the agent is required and this is an apply.
func (h *hostConn) attach(ctx context.Context, upload bool) error {
	if !h.useAgent {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	i := 0
	if upload {
		i = 1
	}
	if h.agent != nil {
		return nil
	}
	if h.tried[i] {
		return h.attachErr
	}
	h.tried[i] = true
	var a *agent.Client
	var err error
	start := time.Now()
	c, ok := h.client.(agent.Host)
	switch {
	case !ok:
		err = fmt.Errorf("%w: %w", agent.ErrUnavailable, h.needsSSH("the conn3x agent"))
	case h.become != nil:
		a, err = h.attachRoot(ctx, c, upload)
	default:
		a, err = agent.Attach(ctx, c, agent.Options{Upload: upload, Version: version.Version, Payload: agentPayload})
	}
	switch {
	case err == nil:
		h.agent = a
		log.Printf("[DEBUG] conn3x: agent on %s started in %s", h.host, time.Since(start).Round(time.Millisecond))
	case errors.Is(err, ssh.ErrBecome):
		h.attachErr = err // sudo refused; the shell would fail the same way
		return err
	case upload && h.require:
		h.attachErr = fmt.Errorf("CONN3X_AGENT=require, but the conn3x agent can't run on %s: %w", h.host, err)
		return h.attachErr
	case upload:
		log.Printf("[WARN] conn3x: running shell commands on %s: %v", h.host, err)
	default:
		log.Printf("[INFO] conn3x: running shell commands on %s until an apply: %v", h.host, err)
	}
	return nil
}

// rootAgents holds the one root agent each host runs for each login user.
var rootAgents = struct {
	sync.Mutex
	m map[string]*rootAgent
}{m: map[string]*rootAgent{}}

type rootAgent struct {
	mu sync.Mutex
	a  *agent.Client
}

// attachRoot returns the root agent already running for this host and
// login user, or starts one. Logins as other users never share it: sudo can
// give each user its own rules (NOEXEC, an SELinux role, logging), and a
// command run as root must carry the rules and the name of whoever ran it.
func (h *hostConn) attachRoot(ctx context.Context, c agent.Host, upload bool) (*agent.Client, error) {
	// sudo and doas apply different rules to the same login, so each has its own.
	key := h.rootKey
	if h.become != nil {
		key += "\x00" + h.become.Method
	}
	rootAgents.Lock()
	r := rootAgents.m[key]
	if r == nil {
		r = &rootAgent{}
		rootAgents.m[key] = r
	}
	rootAgents.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.a != nil && r.a.Err() == nil {
		return r.a, nil
	}
	a, err := agent.Attach(ctx, c, agent.Options{Upload: upload, Version: version.Version, Payload: agentPayload, Become: h.become})
	if err == nil {
		r.a = a
	}
	return a, err
}

// alive reports whether the connection, and its agent if it has one,
// still work.
func (h *hostConn) alive() bool {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a != nil && a.Err() != nil {
		return false
	}
	return h.client.Alive()
}

const defaultConnectWait = 3 * time.Minute

type pooledConn struct {
	ready chan struct{} // closed once the dial finished
	conn  *hostConn
	err   error
}

var pool = struct {
	sync.Mutex
	conns map[string]*pooledConn
	// ctx ends when ClosePool runs, so a dial still in flight stops:
	// DialWait would otherwise retry it and start another proxy_command.
	ctx    context.Context
	cancel context.CancelFunc
}{conns: map[string]*pooledConn{}}

func init() { pool.ctx, pool.cancel = context.WithCancel(context.Background()) }

// ClosePool closes every pooled connection, for when Conn3x is about to
// exit. A connection through proxy_command then takes the proxy's process
// tree with it, rather than leaving it to notice its stdin closed. Not on
// the provider's Close: apply closes the provider between its plan and
// apply walks, and the connections are worth keeping across that.
func ClosePool() {
	pool.Lock()
	open := pool.conns
	pool.conns = map[string]*pooledConn{}
	cancel := pool.cancel
	pool.ctx, pool.cancel = context.WithCancel(context.Background())
	pool.Unlock()
	cancel() // dials in flight stop, rather than retry
	for _, e := range open {
		select {
		case <-e.ready:
			if e.err == nil && e.conn != nil && e.conn.client != nil {
				_ = e.conn.client.Close()
			}
		default: // still dialing, so nothing to close yet
		}
	}
	// A dial still in flight has no connection to close yet, but its
	// proxy_command is already running, in its own process group.
	ssh.CloseProxies()
}

// defaultAgent is whether hosts run commands through the agent when
// neither the agent attribute nor CONN3X_AGENT says.
const defaultAgent = false

// wantAgent reads the agent attribute, then CONN3X_AGENT, then the default.
// CONN3X_AGENT=require is "on" where a host that can't run the agent fails
// the apply instead of falling back to the shell; tests use it to prove
// the agent ran. It also applies where the attribute is true.
func wantAgent(conn cty.Value) (use, require bool) {
	env := strings.ToLower(os.Getenv("CONN3X_AGENT"))
	if v := optional(conn, "agent"); !v.IsNull() && v.IsKnown() {
		return v.True(), v.True() && env == "require"
	}
	switch env {
	case "on":
		return true, false
	case "require":
		return true, true
	case "off":
		return false, false
	case "":
	default:
		log.Printf("[WARN] conn3x: CONN3X_AGENT=%q is not on, off or require; ignoring it", env)
	}
	return defaultAgent, false
}

// dialConnection returns a connection to the host an ssh block describes,
// reusing an open one when it is still alive. For reads: it uses an agent
// already cached on the host but never uploads one.
func dialConnection(ctx context.Context, conn cty.Value) (*hostConn, error) {
	return dial(ctx, conn, false)
}

// dialForApply is dialConnection for applies, which may upload the agent.
func dialForApply(ctx context.Context, conn cty.Value) (*hostConn, error) {
	return dial(ctx, conn, true)
}

func dial(ctx context.Context, conn cty.Value, upload bool) (*hostConn, error) {
	h, err := pooled(ctx, conn, 0)
	if err != nil {
		return nil, err
	}
	if err := h.attach(ctx, upload); err != nil {
		return nil, err
	}
	return h, nil
}

// pooled returns the pooled connection for conn, dialing it if need be.
// A dial waits for the host as long as conn's timeout says, or maxWait
// when that is shorter and not zero. A failure is noted in ctx for
// applyRetrying, which doesn't retry a step that couldn't connect.
func pooled(ctx context.Context, conn cty.Value, maxWait time.Duration) (*hostConn, error) {
	dialCtx, connected := beforeScript(ctx)
	h, err := dialPooled(dialCtx, conn, maxWait)
	connected(err == nil)
	if err != nil {
		if failed, ok := ctx.Value(connectFailedKey{}).(*atomic.Bool); ok {
			failed.Store(true)
		}
	}
	return h, err
}

// connectFailedKey holds, in an apply's context, an *atomic.Bool that
// pooled sets when it can't connect or log in.
type connectFailedKey struct{}

// connectStopKey holds, in an apply's context, a *connectStop: the first
// interrupt ends a step's connect, waits for an unreachable host
// included, since a step that hasn't connected has changed nothing. Once
// it has connected, the step runs on and gets the interrupt's grace, and
// a later connect, such as after a reboot, isn't cut short (#2338).
type connectStopKey struct{}

type connectStop struct {
	stopped   context.Context
	connected atomic.Bool
}

// beforeScript returns ctx, also cancelled by the first interrupt while
// the step hasn't connected yet, and a func to call with whether the
// connect worked.
func beforeScript(ctx context.Context) (context.Context, func(ok bool)) {
	cs, armed := ctx.Value(connectStopKey{}).(*connectStop)
	if !armed || cs.connected.Load() {
		return ctx, func(bool) {}
	}
	ctx, done := cancelAlso(ctx, cs.stopped)
	return ctx, func(ok bool) {
		done()
		if ok {
			cs.connected.Store(true)
		}
	}
}

func dialPooled(ctx context.Context, conn cty.Value, maxWait time.Duration) (*hostConn, error) {
	if onController(conn) {
		return controller(), nil
	}
	if inContainer(conn) {
		return containerHost(conn)
	}
	cfg, err := sshConfig(conn)
	if err != nil {
		return nil, err
	}
	become := conn.GetAttr("become")
	useSudo := !become.IsNull() && become.True()
	var password []byte
	if file := stringOr(conn.GetAttr("become_password_file"), ""); useSudo && file != "" {
		if password, err = readBecomePassword(file); err != nil {
			return nil, err
		}
	}
	method := stringOr(optional(conn, "become_method"), "")
	if method == "sudo" {
		method = "" // the default, so both share one connection
	}
	useAgent, require := wantAgent(conn)
	key := poolKey(cfg, useSudo, method, password, useAgent, require) + "\x00" + stringOr(optional(conn, "password_file"), "")

	pool.Lock()
	entry, ok := pool.conns[key]
	if ok {
		pool.Unlock()
		if err := waitReady(ctx, entry, cfg.Host, maxWait); err != nil {
			return nil, err
		}
		if entry.err == nil && entry.conn.alive() {
			return entry.conn, nil
		}
		pool.Lock()
		// Another caller may already have replaced the dead entry.
		if pool.conns[key] == entry {
			delete(pool.conns, key)
			if entry.err == nil {
				_ = entry.conn.client.Close() // its agent may have died alone
			}
		}
		if again, ok := pool.conns[key]; ok {
			pool.Unlock()
			if err := waitReady(ctx, again, cfg.Host, maxWait); err != nil {
				return nil, err
			}
			return again.conn, again.err
		}
	}
	entry = &pooledConn{ready: make(chan struct{})}
	pool.conns[key] = entry
	poolCtx := pool.ctx
	pool.Unlock()

	wait := defaultConnectWait
	if v := stringOr(conn.GetAttr("timeout"), ""); v != "" {
		if wait, err = time.ParseDuration(v); err != nil {
			wait = defaultConnectWait
		}
	}
	if maxWait > 0 && maxWait < wait {
		wait = maxWait
		if cfg.Timeout == 0 || cfg.Timeout > wait {
			cfg.Timeout = wait // or one attempt alone could outlast it
		}
	}
	start := time.Now()
	// The dial ends with the caller's context or the pool's, whichever
	// ends first. The client doesn't keep it, so a finished dial is safe.
	dialCtx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(poolCtx, stop)()
	client, err := ssh.DialWait(dialCtx, cfg, wait)
	if err != nil {
		entry.err = err
		pool.Lock()
		delete(pool.conns, key) // let the next caller retry
		pool.Unlock()
		close(entry.ready)
		return nil, err
	}
	h := &hostConn{client: client, runner: client, useAgent: useAgent, require: require, host: cfg.Host, rootKey: rootKey(cfg)}
	if useSudo {
		h.become = &ssh.Become{Client: client, Password: password, Method: method}
		h.runner = h.become
	}
	log.Printf("[DEBUG] conn3x: connected to %s in %s", cfg.Host, time.Since(start).Round(time.Millisecond))
	entry.conn = h
	close(entry.ready)
	return h, nil
}

// poolKey only keys the in-memory pool, so it joins the parts as they are:
// hashing would add nothing, and the key and password are already in memory.
func poolKey(cfg ssh.Config, become bool, method string, password []byte, useAgent, require bool) string {
	return strings.Join([]string{
		cfg.Host, strconv.Itoa(cfg.Port), cfg.User, string(cfg.PrivateKey),
		cfg.HostKey, cfg.KnownHostsFile, strconv.FormatBool(become), method, string(password),
		fmt.Sprint(cfg.Jumps), // the same host through another bastion is another connection
		strings.Join(cfg.ProxyCommand, "\x00"),
		strconv.FormatBool(useAgent), strconv.FormatBool(require), strconv.FormatBool(cfg.LegacyAlgorithms),
	}, "\x00")
}

// rootKey names the machine an ssh block reaches and the user it logs in
// as: the address, the bastions on the way, how its host key is checked
// and the user, but not the key or the password.
func rootKey(cfg ssh.Config) string {
	jumps := make([]ssh.Jump, len(cfg.Jumps))
	for i, j := range cfg.Jumps {
		jumps[i] = ssh.Jump{Host: j.Host, Port: j.Port, User: j.User}
	}
	return poolKey(ssh.Config{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Jumps: jumps, HostKey: cfg.HostKey, KnownHostsFile: cfg.KnownHostsFile}, true, "", nil, true, false)
}

// waitReady waits for another caller's dial of entry to finish, but no
// longer than ctx or maxWait allow, when maxWait isn't zero.
func waitReady(ctx context.Context, entry *pooledConn, addr string, maxWait time.Duration) error {
	var timeout <-chan time.Time
	if maxWait > 0 {
		t := time.NewTimer(maxWait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-entry.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timeout:
		return fmt.Errorf("ssh %s: %w", addr, os.ErrDeadlineExceeded)
	}
}

// optional reads an attribute added after v0.1, which older values lack.
func optional(v cty.Value, name string) cty.Value {
	if !v.Type().HasAttribute(name) {
		return cty.NullVal(cty.DynamicPseudoType)
	}
	return v.GetAttr(name)
}

func sshConfig(conn cty.Value) (ssh.Config, error) {
	if conn.IsNull() || !conn.IsWhollyKnown() {
		return ssh.Config{}, fmt.Errorf("the ssh block is not known yet")
	}
	cfg := ssh.Config{
		Host:           conn.GetAttr("host").AsString(),
		User:           stringOr(conn.GetAttr("user"), ""),
		HostKey:        stringOr(conn.GetAttr("host_key"), ""),
		KnownHostsFile: expandHome(stringOr(conn.GetAttr("known_hosts_file"), "")),
	}
	if l := optional(conn, "legacy_algorithms"); known(l) && l.True() {
		cfg.LegacyAlgorithms = true
	}
	if port := conn.GetAttr("port"); !port.IsNull() {
		p, acc := port.AsBigFloat().Int64()
		if acc != big.Exact || p < 1 || p > 65535 {
			return ssh.Config{}, fmt.Errorf("ssh port must be between 1 and 65535")
		}
		cfg.Port = int(p)
	}
	keyFile := expandHome(stringOr(conn.GetAttr("private_key_file"), ""))
	var jumps []string
	explicitJumps := !optional(conn, "jump_hosts").IsNull()
	if explicitJumps {
		for _, j := range optional(conn, "jump_hosts").AsValueSlice() {
			jumps = append(jumps, j.AsString())
		}
	}

	if p := optional(conn, "proxy_command"); known(p) {
		for _, a := range p.AsValueSlice() {
			cfg.ProxyCommand = append(cfg.ProxyCommand, a.AsString())
		}
		if len(cfg.ProxyCommand) == 0 || cfg.ProxyCommand[0] == "" {
			return ssh.Config{}, errors.New("proxy_command must name a command")
		}
		if explicitJumps {
			return ssh.Config{}, errors.New("proxy_command and jump_hosts can't both be set: each is a way to reach the host; use one")
		}
	}

	// An OpenSSH config only fills in what the block leaves out.
	if file := stringOr(optional(conn, "ssh_config_file"), ""); file != "" {
		f, err := os.Open(expandHome(file))
		if err != nil {
			return ssh.Config{}, fmt.Errorf("reading ssh_config_file: %w", err)
		}
		parsed, err := sshconfig.Decode(f)
		f.Close()
		if err != nil {
			return ssh.Config{}, fmt.Errorf("reading ssh_config_file: %w", err)
		}
		get := func(key string) string { v, _ := parsed.Get(cfg.Host, key); return v }
		if cfg.User == "" {
			cfg.User = get("User")
		}
		if cfg.Port == 0 {
			if p := get("Port"); p != "" {
				n, err := strconv.Atoi(p)
				if err != nil || n < 1 || n > 65535 {
					return ssh.Config{}, fmt.Errorf("ssh_config_file: Port %q for %s is not a port", p, cfg.Host)
				}
				cfg.Port = n
			}
		}
		if keyFile == "" {
			keyFile = expandHome(get("IdentityFile"))
		}
		if cfg.KnownHostsFile == "" {
			if kh := strings.Fields(get("UserKnownHostsFile")); len(kh) > 0 {
				cfg.KnownHostsFile = expandHome(kh[0])
			}
		}
		// OpenSSH uses whichever of ProxyJump and ProxyCommand comes first;
		// a file that sets both for one host is refused instead of guessed.
		if pc := get("ProxyCommand"); cfg.ProxyCommand == nil && !explicitJumps && pc != "" && pc != "none" {
			if pj := get("ProxyJump"); pj != "" && pj != "none" {
				return ssh.Config{}, fmt.Errorf("ssh_config_file sets both ProxyCommand and ProxyJump for %s; keep one", cfg.Host)
			}
			if cfg.ProxyCommand, err = ssh.SplitProxyCommand(pc); err != nil {
				return ssh.Config{}, fmt.Errorf("ssh_config_file: %w", err)
			}
		}
		if pj := get("ProxyJump"); !explicitJumps && cfg.ProxyCommand == nil && pj != "" && pj != "none" {
			if cfg.Jumps, err = proxyJumps(parsed, pj, 0); err != nil {
				return ssh.Config{}, err
			}
		}
		if name := get("HostName"); name != "" {
			cfg.Host = name
		}
	}
	if cfg.User == "" {
		return ssh.Config{}, fmt.Errorf("the ssh block needs a user, or an ssh_config_file that sets User for %s", cfg.Host)
	}
	for _, j := range jumps {
		jump, err := ssh.ParseJump(strings.TrimSpace(j))
		if err != nil {
			return ssh.Config{}, err
		}
		cfg.Jumps = append(cfg.Jumps, jump)
	}
	if keyFile != "" {
		key, err := os.ReadFile(keyFile)
		if err != nil {
			return ssh.Config{}, fmt.Errorf("reading private key %s: %w", keyFile, err)
		}
		cfg.PrivateKey = key
	}
	cfg.Keys = currentProviderKeys()
	if file := expandHome(stringOr(optional(conn, "password_file"), "")); file != "" {
		cfg.Password = func() ([]byte, error) { return readPasswordFile(file) }
	}
	return cfg, nil
}

// readPasswordFile reads a login password from a file only you can read,
// with one trailing line ending off, as become_password_file's is.
func readPasswordFile(file string) ([]byte, error) {
	raw, err := readSecretFile("password_file (or -password-file)", file)
	if err != nil {
		return nil, err
	}
	pw := bytes.TrimRight(raw, "\r\n")
	if len(pw) == 0 {
		return nil, fmt.Errorf("password_file %s is empty", file)
	}
	return pw, nil
}

// proxyJumps resolves a ProxyJump value the way OpenSSH does: each hop's
// alias is looked up in the same file for its HostName, User, Port and
// IdentityFile, and its own ProxyJump hops come before it. A user or port
// written in the hop itself wins.
func proxyJumps(parsed *sshconfig.Config, value string, depth int) ([]ssh.Jump, error) {
	if depth > 8 {
		return nil, fmt.Errorf("ssh_config_file: ProxyJump %q goes through too many hops; is there a loop?", value)
	}
	var out []ssh.Jump
	for _, spec := range strings.Split(value, ",") {
		spec = strings.TrimSpace(spec)
		jump, err := ssh.ParseJump(spec)
		if err != nil {
			return nil, err
		}
		alias := jump.Host
		get := func(key string) string { v, _ := parsed.Get(alias, key); return v }
		if pj := get("ProxyJump"); pj != "" && pj != "none" {
			before, err := proxyJumps(parsed, pj, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, before...)
		}
		if name := get("HostName"); name != "" {
			jump.Host = name
		}
		if jump.User == "" {
			jump.User = get("User")
		}
		_, after, _ := strings.Cut(spec, "@")
		if _, _, err := net.SplitHostPort(after); err != nil { // no port written in the hop
			if p := get("Port"); p != "" {
				n, err := strconv.Atoi(p)
				if err != nil || n < 1 || n > 65535 {
					return nil, fmt.Errorf("ssh_config_file: Port %q for %s is not a port", p, alias)
				}
				jump.Port = n
			}
		}
		if file := expandHome(get("IdentityFile")); file != "" {
			if jump.PrivateKey, err = os.ReadFile(file); err != nil {
				return nil, fmt.Errorf("reading private key %s for %s: %w", file, alias, err)
			}
		}
		out = append(out, jump)
	}
	return out, nil
}

func stringOr(v cty.Value, fallback string) string {
	if v.IsNull() || !v.IsKnown() {
		return fallback
	}
	return v.AsString()
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + path[1:]
		}
	}
	return path
}

// validateSSH checks the ssh block settings every resource shares.
func validateSSH(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !cfg.Type().IsObjectType() || !cfg.Type().HasAttribute("ssh") {
		return diags
	}
	conn := cfg.GetAttr("ssh")
	if conn.IsNull() || !conn.IsKnown() {
		return diags
	}
	if v := optional(conn, "confirm_after"); known(v) {
		if _, err := time.ParseDuration(v.AsString()); err != nil {
			diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Invalid ssh confirm_after",
				fmt.Sprintf("confirm_after must be a duration such as \"30s\", not %q.", v.AsString()),
				cty.GetAttrPath("ssh").GetAttr("confirm_after")))
		}
	}
	if v := conn.GetAttr("timeout"); known(v) {
		if d, err := time.ParseDuration(v.AsString()); err != nil || d < 0 {
			diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Invalid ssh timeout",
				fmt.Sprintf("timeout must be a duration such as \"90s\" or \"5m\", not %q.", v.AsString()),
				cty.GetAttrPath("ssh").GetAttr("timeout")))
		}
	}
	if _, _, err := stepRetry(conn); err != nil {
		diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Invalid retry", err.Error(), cty.GetAttrPath("ssh")))
	}
	if v := optional(conn, "become_method"); known(v) {
		path := cty.GetAttrPath("ssh").GetAttr("become_method")
		switch m := v.AsString(); m {
		case "sudo", "doas":
		case "su":
			// su asks for root's password, which Conn3x types on a
			// terminal; there's no su without one (#1961).
			b := conn.GetAttr("become")
			if f := optional(conn, "become_password_file"); known(b) && !b.IsNull() && b.True() && f.IsNull() {
				diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Invalid ssh become_method",
					"su asks for root's password. Put it on one line in a file only you can read (chmod 600) and set become_password_file to its path, or pass -become-password-file to conn3x run.",
					path))
			}
		default:
			diags = diags.Append(tfdiags.AttributeValue(tfdiags.Error, "Invalid ssh become_method",
				fmt.Sprintf("become_method is \"sudo\", \"doas\" or \"su\", not %q.", m), path))
		}
	}
	return diags
}

// defaultRetryDelay is Ansible's delay default, so a converted retries
// without delay waits as long as it did.
const defaultRetryDelay = 5 * time.Second

// stepRetry is how many tries an apply gives a step, and the wait between
// them, from its ssh block's retry_attempts and retry_delay. A value not
// known yet counts as unset.
func stepRetry(conn cty.Value) (int, time.Duration, error) {
	attempts, delay := 1, defaultRetryDelay
	if conn.IsNull() || !conn.IsKnown() || !conn.Type().IsObjectType() {
		return attempts, delay, nil
	}
	if v := optional(conn, "retry_attempts"); known(v) && v.Type() == cty.Number {
		n, acc := v.AsBigFloat().Int64()
		if acc != big.Exact || n < 1 {
			return attempts, delay, fmt.Errorf("retry attempts must be a whole number of at least 1, not %s", v.AsBigFloat().Text('g', -1))
		}
		attempts = int(n)
	}
	if v := optional(conn, "retry_delay"); known(v) && v.Type() == cty.String {
		d, err := time.ParseDuration(v.AsString())
		if err != nil || d < 0 {
			return attempts, delay, fmt.Errorf("retry delay must be a duration such as \"10s\", not %q", v.AsString())
		}
		delay = d
	}
	return attempts, delay, nil
}

// planID is a host resource's id: the host, its port when that isn't 22, then
// parts. The port keeps hosts behind one address apart. Ids in state written
// without it stay as they are, so upgrading plans no change.
func planID(req providers.PlanResourceChangeRequest, parts ...string) cty.Value {
	ssh := req.ProposedNewState.GetAttr("ssh")
	host, port := ssh.GetAttr("host"), ssh.GetAttr("port")
	if !host.IsKnown() || !port.IsKnown() {
		return cty.UnknownVal(cty.String)
	}
	legacy := strings.Join(append([]string{host.AsString()}, parts...), ":")
	id := strings.Join(append([]string{hostPort(ssh)}, parts...), ":")
	if !req.PriorState.IsNull() {
		if prior := req.PriorState.GetAttr("id"); prior.IsKnown() && prior.RawEquals(cty.StringVal(legacy)) {
			return prior
		}
	}
	return cty.StringVal(id)
}

// readWait is how long a refresh waits for a host that doesn't answer.
// Unlike an apply, a refresh can go on without it; see reachable.
const readWait = 10 * time.Second

// UnreachableSummary heads the warning reachable gives. drift treats it as
// an error, since a host it couldn't read can't be called unchanged.
const UnreachableSummary = "Host not reachable during refresh"

// unreachable holds the addresses a refresh couldn't reach, so the rest of
// a host's steps keep their state at once instead of each waiting again.
var unreachable sync.Map

// reachable dials the host a step's prior state names, for a refresh. When
// nothing answers there, as when sshd has moved to the port the
// configuration now names, it returns a warning instead, and the step
// keeps its state. Any other dial error is left for the read to report.
func reachable(ctx context.Context, conn cty.Value) tfdiags.Diagnostics {
	if inContainer(conn) {
		return nil // the read reports a container that's gone
	}
	cfg, err := sshConfig(conn)
	if err != nil {
		return nil
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(portOr22(cfg.Port)))
	if len(cfg.Jumps) > 0 {
		hops := make([]string, len(cfg.Jumps))
		for i, j := range cfg.Jumps {
			hops[i] = net.JoinHostPort(j.Host, strconv.Itoa(portOr22(j.Port)))
		}
		addr += " through jump hosts " + strings.Join(hops, ", ")
	}
	// The key is the path, not the address: another way to the same
	// address may still answer.
	key := rootKey(cfg)
	if _, down := unreachable.Load(key); !down {
		_, err := pooled(ctx, conn, readWait)
		if err == nil || !ssh.Unreachable(err) || ctx.Err() != nil {
			return nil
		}
		unreachable.Store(key, true)
	}
	return tfdiags.Diagnostics{tfdiags.Sourceless(tfdiags.Warning, UnreachableSummary, fmt.Sprintf(
		"Nothing answered at %s, so this step keeps what the last apply recorded. If sshd has moved to the address or port in your configuration, the plan uses that one. If the host is down, applying will fail to connect to it.", addr))}
}

// hostPort names a known ssh block's host: the address, plus the port when it isn't 22.
func hostPort(ssh cty.Value) string {
	if port := ssh.GetAttr("port"); !port.IsNull() && !port.RawEquals(cty.NumberIntVal(22)) {
		return ssh.GetAttr("host").AsString() + ":" + port.AsBigFloat().Text('f', 0)
	}
	return ssh.GetAttr("host").AsString()
}

// anotherMachine reports whether the same host address now reaches a
// different machine, as a new port can: the keys recorded for the old and
// new addresses have none in common. When either isn't recorded it can't
// tell, and the plan stays an update; connecting still checks the key.
func anotherMachine(prior, planned cty.Value) bool {
	if prior.IsNull() || planned.IsNull() || !planned.Type().HasAttribute("ssh") {
		return false
	}
	was, now := prior.GetAttr("ssh"), planned.GetAttr("ssh")
	if !was.IsWhollyKnown() || !now.IsWhollyKnown() || was.IsNull() || now.IsNull() || inContainer(was) || inContainer(now) ||
		!was.GetAttr("host").RawEquals(now.GetAttr("host")) { // a new host already replaces
		return false
	}
	before, err := sshConfig(was)
	if err != nil {
		return false
	}
	after, err := sshConfig(now)
	if err != nil || before.Host == after.Host && portOr22(before.Port) == portOr22(after.Port) {
		return false
	}
	old, _ := ssh.KnownKeys(before)
	cur, _ := ssh.KnownKeys(after)
	if len(old) == 0 || len(cur) == 0 {
		return false
	}
	for _, a := range old {
		for _, b := range cur {
			if bytes.Equal(a.Marshal(), b.Marshal()) {
				return false
			}
		}
	}
	return true
}

func portOr22(port int) int {
	if port == 0 {
		return 22
	}
	return port
}

// agentPayload is where attach gets the agent; tests swap it.
var agentPayload = agent.Embedded

// hostLocks lets changes of one kind on one host take turns. Run together,
// dnf fails a transaction whose dependency another install has just put on
// the host, and a service read back during another step's daemon-reload
// can look stopped.
var hostLocks sync.Map // rootKey and kind to *sync.Mutex

func lockHost(h *hostConn, kind string) (unlock func()) {
	m, _ := hostLocks.LoadOrStore(h.rootKey+"\x00"+kind, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
