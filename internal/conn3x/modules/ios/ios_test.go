// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// showRun is show running-config as IOS XE 17.18 (IOL-XE) printed it, cut down.
const showRun = `Building configuration...

Current configuration : 1520 bytes
!
! Last configuration change at 15:59:54 UTC Sat Nov 14 2026 by ops
!
version 17.18
hostname r2
!
interface Loopback1
 description shell-test
 no ip address
!
interface Ethernet0/0
 ip address dhcp
!
archive
 path unix:arch
 maximum 5
!
line vty 0 4
 transport input ssh
!
end
`

func TestRunningConfig(t *testing.T) {
	cfg, err := RunningConfig(context.Background(), &fakeIOS{show: map[string]string{"show running-config": showRun}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "Current configuration") || strings.HasSuffix(strings.TrimSpace(cfg), "end") || !strings.Contains(cfg, " description shell-test") {
		t.Errorf("config:\n%s", cfg)
	}
	if lines, ok := section(cfg, []string{"interface Loopback1"}); !ok || !slices.Equal(lines, []string{"description shell-test", "no ip address"}) {
		t.Errorf("section: %q %v", lines, ok)
	}
	if _, err := RunningConfig(context.Background(), &fakeIOS{show: map[string]string{"show running-config": "bash: show: not found"}}); err == nil {
		t.Error("read a shell as IOS")
	}
}

// TestRunningConfigBanners: banner text starting with % isn't a refusal
// (#2326), but a real one after the banner still is, and a banner that
// never closes is read as ordinary output.
func TestRunningConfigBanners(t *testing.T) {
	banners := "hostname r2\r\n!\r\nbanner exec ^C\r\n% Authorised staff only\r\n^ is not the end\r\n% nor is this\r\n^C\r\nbanner motd ^C\r\n%% maintenance tonight\r\nsee you^C\r\nbanner login ^C% one line^C\r\n!\r\n"
	withBanners := strings.Replace(showRun, "hostname r2\n!\n", banners, 1)
	cfg, err := RunningConfig(context.Background(), &fakeIOS{show: map[string]string{"show running-config": withBanners}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "% Authorised staff only") {
		t.Errorf("banner text left out of the config:\n%s", cfg)
	}
	for name, out := range map[string]string{
		"error after a banner":          strings.Replace(withBanners, "archive\n", "archive\n% Invalid input detected at '^' marker.\n", 1),
		"error after a one-line banner": strings.Replace(showRun, "hostname r2\n", "hostname r2\nbanner slip-ppp ^Cppp^C\n% Invalid input detected at '^' marker.\nbanner incoming #\nhi\n#\nbanner exec ^C\nhi\n^C\n", 1),
		"banner words in a description": strings.Replace(showRun, "hostname r2\n", "hostname r2\ninterface Loopback2\n description banner exec ^C\n% Invalid input detected at '^' marker.\nbanner exec ^C\nhi\n^C\n", 1),
		"single-character delimiter":    strings.Replace(showRun, "hostname r2\n", "hostname r2\nbanner motd #\n% Invalid input detected at '^' marker.\n#\n", 1),
		"unclosed banner":               strings.Replace(showRun, "hostname r2\n", "hostname r2\nbanner motd ^C\n% never closed\n", 1),
	} {
		if _, err := RunningConfig(context.Background(), &fakeIOS{show: map[string]string{"show running-config": out}}); err == nil {
			t.Errorf("%s: no refusal", name)
		}
	}
}

// TestSessionKeepsBanners: a session's transcript is read as it is. A
// line there that looks like a banner, from the login banner or a banner's
// text echoed as it's typed, must not hide a refusal after it.
func TestSessionKeepsBanners(t *testing.T) {
	transcript := "banner motd ^C\nr1(config)#hostname bad\n% Invalid input detected at '^' marker.\nr1#exit ^C\n"
	if cliErrors(transcript) == nil {
		t.Error("a refusal after a banner-like line in a session was missed")
	}

	// The same through ios_banner steps, with IOS echoing the banner text
	// with no prompt in front.
	f := &fakeIOS{show: map[string]string{"show running-config": showRun}, refuse: "hostname bad"}
	d := noPromptEcho{f}
	base, _ := RunningConfig(context.Background(), d)
	var cmds []string
	cmds = append(cmds, Banner{Type: "motd", Text: "banner motd ^C"}.Commands(base)...)
	cmds = append(cmds, "hostname bad")
	cmds = append(cmds, Banner{Type: "exec", Text: "^C bye"}.Commands(base)...)
	_, err := Apply(context.Background(), d, func(context.Context) (Device, error) { return d, nil }, base, cmds, time.Millisecond)
	if !errors.As(err, new(NotLiveError)) || !f.reverted {
		t.Errorf("a refused line between banners was applied: %v", err)
	}
}

// noPromptEcho echoes each line of a shell script with no prompt in front,
// as IOS does for a banner's text.
type noPromptEcho struct{ *fakeIOS }

func (n noPromptEcho) RunShell(ctx context.Context, stdin []byte) (ssh.Result, error) {
	res, err := n.fakeIOS.RunShell(ctx, stdin)
	res.Stdout = []byte(strings.ReplaceAll(string(res.Stdout), "r2#", ""))
	return res, err
}

func TestConfigCommandsAndWithLines(t *testing.T) {
	cfg, _ := RunningConfig(context.Background(), &fakeIOS{show: map[string]string{"show running-config": showRun}})
	lo := Config{Parents: []string{"interface Loopback1"}, Lines: []string{"description uplink", "no ip address"}, Match: MatchBlock}
	cmds := lo.Commands(cfg)
	if !slices.Equal(cmds, []string{"interface Loopback1", " no description shell-test", " description uplink"}) {
		t.Fatalf("commands %q", cmds)
	}
	after := WithLines(cfg, cmds)
	if !lo.InSync(after) {
		t.Errorf("not in sync after its own commands:\n%s", after)
	}
	// A second step works out its commands from the first's view.
	ntp := Config{Lines: []string{"ntp server 192.0.2.10"}}
	both := WithLines(after, ntp.Commands(after))
	if !ntp.InSync(both) || !lo.InSync(both) || !strings.Contains(both, "hostname r2") {
		t.Errorf("two steps staged:\n%s", both)
	}
	if !slices.Equal(lo.RemoveCommands(after), []string{"interface Loopback1", " no description uplink", " ip address"}) {
		t.Errorf("remove %q", lo.RemoveCommands(after))
	}
	newIf := Config{Parents: []string{"interface Loopback9"}, Lines: []string{"shutdown"}}
	if got := WithLines(cfg, newIf.Commands(cfg)); !newIf.InSync(got) {
		t.Errorf("a new block:\n%s", got)
	}
	shut := Config{Parents: []string{"interface Ethernet0/0"}, Lines: []string{"shutdown"}}
	if got := WithLines(WithLines(cfg, shut.Commands(cfg)), []string{"interface Ethernet0/0", " no shutdown"}); strings.Contains(got, " shutdown\n") {
		t.Errorf("no shutdown left shutdown:\n%s", got)
	}
}

func TestValidate(t *testing.T) {
	for _, ok := range []Config{
		{Lines: []string{"hostname r1"}},
		{Lines: []string{"enable secret 9 $9$abc"}},
		{Parents: []string{"router ospf 1", "address-family ipv4"}, Lines: []string{"exit-address-family"}},
	} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []Config{
		{},
		{Lines: []string{"end"}},
		{Lines: []string{"wr"}},
		{Lines: []string{"do show run"}},
		{Lines: []string{"conf t"}},
		{Lines: []string{" description x"}},
		{Lines: []string{"hostname a\nhostname b"}},
		{Lines: []string{"! a comment"}},
		{Lines: []string{"banner motd ^Who are you?^"}},
		{Parents: []string{"interface Loopback1"}, Lines: []string{"description why?"}},
		{Lines: []string{"x"}, Match: MatchBlock},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSession(t *testing.T) {
	got := session([]string{"interface Loopback1", " description x", "hostname r1"})
	want := []string{"configure terminal revert timer 5", "interface Loopback1", " description x", "end", "configure terminal", "hostname r1", "end"}
	if !slices.Equal(got, want) {
		t.Errorf("session %q", got)
	}
	// A blank line answers the [confirm] IOS XE can ask before dropping an
	// account, so "end" isn't taken as the answer.
	got = session([]string{"no username alice"})
	want = []string{"configure terminal revert timer 5", "no username alice", "", "end"}
	if !slices.Equal(got, want) {
		t.Errorf("session %q", got)
	}
}

// fakeIOS answers show commands from a map and shell scripts the way the
// lab's IOS XE did, with the running config changing only when told to.
type fakeIOS struct {
	show     map[string]string
	refuse   string // a line the shell refuses with % Invalid input
	refuseAs string // what it says instead, when set
	noTimer  bool   // configure terminal revert timer isn't taken
	pending  bool
	scripts  []string
	reverted bool
	noSave   bool
}

func (f *fakeIOS) RunRaw(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	switch {
	case cmd == "show archive config rollback timer" && f.pending:
		return ssh.Result{Stdout: []byte("Timer type: absolute timer\nTimer value: 5 min\nUser: ops\n")}, nil
	case cmd == "show archive config rollback timer":
		return ssh.Result{Stdout: []byte("%No Rollback Confirmed Change pending\n")}, nil
	case cmd == "show archive" && f.show["show archive"] == "":
		return ssh.Result{Stdout: []byte("The maximum archive configurations allowed is 5.\nThe next archive file will be named unix:arch-<timestamp>-0\n")}, nil
	}
	return ssh.Result{Stdout: []byte(f.show[cmd])}, nil
}

func (f *fakeIOS) RunShell(_ context.Context, stdin []byte) (ssh.Result, error) {
	s := string(stdin)
	f.scripts = append(f.scripts, s)
	var out strings.Builder
	for _, l := range strings.Split(s, "\n") {
		out.WriteString("r2#" + l + "\n")
		switch {
		case strings.HasPrefix(l, "configure terminal revert timer") && f.noTimer:
		case strings.HasPrefix(l, "configure terminal revert timer"):
			out.WriteString("Rollback Confirmed Change: Backing up current running config to unix:arch-Nov-14-15-59-51.797-0\n")
			f.pending = true
		case f.refuse != "" && strings.TrimSpace(l) == f.refuse && f.refuseAs != "":
			out.WriteString(f.refuseAs + "\n")
		case f.refuse != "" && strings.TrimSpace(l) == f.refuse:
			out.WriteString("                ^\n% Invalid input detected at '^' marker.\n")
		case l == "configure revert now":
			out.WriteString("Rollback Confirmed Change: rolling to:unix:arch\nTotal number of passes: 1\nRollback Done\n")
			f.pending, f.reverted = false, true
		case l == "configure confirm":
			f.pending = false
		case l == "show archive config rollback timer" && !f.pending:
			out.WriteString("%No Rollback Confirmed Change pending\n")
		case l == "write memory" && !f.noSave:
			out.WriteString("Building configuration...\n[OK]\n")
		}
	}
	return ssh.Result{Stdout: []byte(out.String())}, nil
}

func reconnectTo(f *fakeIOS) func(context.Context) (Device, error) {
	return func(context.Context) (Device, error) { return f, nil }
}

func TestApply(t *testing.T) {
	ctx := context.Background()
	f := &fakeIOS{show: map[string]string{"show running-config": showRun}}
	base, _ := RunningConfig(ctx, f)
	cmds := []string{"interface Loopback1", " description uplink"}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.scripts, "\n---\n")
	for _, want := range []string{"configure terminal revert timer 5\ninterface Loopback1\n description uplink\nend", "configure confirm", "write memory"} {
		if !strings.Contains(all, want) {
			t.Errorf("never sent %q:\n%s", want, all)
		}
	}
	if f.pending {
		t.Error("left the change unconfirmed")
	}

	// A refused line reverts everything at once.
	f = &fakeIOS{show: map[string]string{"show running-config": showRun}, refuse: "bogus-command"}
	_, err := Apply(ctx, f, reconnectTo(f), base, []string{"interface Loopback1", " bogus-command"}, time.Millisecond)
	if !errors.As(err, new(NotLiveError)) || !strings.Contains(err.Error(), "Invalid input") || !f.reverted {
		t.Errorf("refused line: %v, reverted %v", err, f.reverted)
	}

	// A change waiting for its confirm stops anything new.
	f = &fakeIOS{show: map[string]string{"show running-config": showRun}, pending: true}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); !errors.As(err, new(PendingError)) || len(f.scripts) != 0 {
		t.Errorf("pending: %v, %d scripts", err, len(f.scripts))
	}

	// No archive, no way back: nothing is typed.
	f = &fakeIOS{show: map[string]string{"show running-config": showRun, "show archive": "Archive feature not enabled\n"}}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); !errors.Is(err, ErrNoArchive) || len(f.scripts) != 0 {
		t.Errorf("no archive: %v, %d scripts", err, len(f.scripts))
	}

	// A change by hand since the plan: nothing is typed.
	f = &fakeIOS{show: map[string]string{"show running-config": strings.Replace(showRun, "hostname r2", "hostname r3", 1)}}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); !errors.As(err, new(NotLiveError)) || len(f.scripts) != 0 {
		t.Errorf("changed underneath: %v, %d scripts", err, len(f.scripts))
	}

	// A stamp in a "!" comment isn't a change.
	f = &fakeIOS{show: map[string]string{"show running-config": strings.Replace(showRun, "15:59:54", "16:30:00", 1)}}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); err != nil {
		t.Errorf("a new timestamp stopped the apply: %v", err)
	}

	// Not saved is an error, though the change stays.
	f = &fakeIOS{show: map[string]string{"show running-config": showRun}, noSave: true}
	if _, err := Apply(ctx, f, reconnectTo(f), base, cmds, time.Millisecond); err == nil || !strings.Contains(err.Error(), "write memory") {
		t.Errorf("unsaved: %v", err)
	}
}

func TestPending(t *testing.T) {
	says, err := Pending(context.Background(), &fakeIOS{pending: true})
	if err != nil || !strings.Contains(says, "absolute timer") {
		t.Errorf("pending %q %v", says, err)
	}
	if says, err := Pending(context.Background(), &fakeIOS{}); err != nil || says != "" {
		t.Errorf("none %q %v", says, err)
	}
}

type closingIOS struct {
	*fakeIOS
	closed *int
}

func (c closingIOS) Close() error { *c.closed++; return nil }

// IOS XE ends the connection with the session, so each command dials anew.
func TestPerCommand(t *testing.T) {
	dials, closed := 0, 0
	d := PerCommand(func(context.Context) (Device, error) {
		dials++
		return closingIOS{&fakeIOS{show: map[string]string{"show running-config": showRun}}, &closed}, nil
	})
	if _, err := RunningConfig(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if _, err := Pending(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if dials != 2 || closed != 2 {
		t.Errorf("%d dials, %d closes; want 2 each", dials, closed)
	}
}

// brokenIOS is a fakeIOS whose shell, or whose show command, fails.
type brokenIOS struct {
	*fakeIOS
	shell func(script string) (string, error) // nil: the fake's
	show  map[string]string                   // overrides, exit 0
}

func (b brokenIOS) RunRaw(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	if out, ok := b.show[cmd]; ok {
		return ssh.Result{Stdout: []byte(out)}, nil
	}
	return b.fakeIOS.RunRaw(ctx, cmd, stdin)
}

func (b brokenIOS) RunShell(ctx context.Context, stdin []byte) (ssh.Result, error) {
	if b.shell == nil {
		return b.fakeIOS.RunShell(ctx, stdin)
	}
	out, err := b.shell(string(stdin))
	return ssh.Result{Stdout: []byte(out)}, err
}

// Each way an apply can fail says whether anything is live.
func TestApplyFailures(t *testing.T) {
	ctx := context.Background()
	cmds := []string{"interface Loopback1", " description uplink"}
	fresh := func() *fakeIOS { return &fakeIOS{show: map[string]string{"show running-config": showRun}} }
	base, _ := RunningConfig(ctx, fresh())
	if diff, err := Apply(ctx, fresh(), reconnectTo(fresh()), base, nil, time.Millisecond); diff != "" || err != nil {
		t.Errorf("nothing to do: %q, %v", diff, err)
	}
	refused := "% Invalid input detected at '^' marker.\n"
	started := "Rollback Confirmed Change: Backing up current running config to unix:arch-0\n"
	lost := errors.New("connection reset")
	for name, c := range map[string]struct {
		d       Device
		again   Device
		notLive bool
		want    string
	}{
		"rollback timer refused": {brokenIOS{fakeIOS: fresh(), show: map[string]string{"show archive config rollback timer": refused}}, nil, true, "refused \"show archive config rollback timer\""},
		"running-config refused": {brokenIOS{fakeIOS: fresh(), show: map[string]string{"show running-config": refused}}, nil, true, "the device refused \"show running-config\""},
		"not IOS":                {brokenIOS{fakeIOS: fresh(), show: map[string]string{"show running-config": "hostname r2\n"}}, nil, true, "is this Cisco IOS?"},
		"session lost": {brokenIOS{fakeIOS: fresh(), shell: func(string) (string, error) { return "", lost }}, nil, false,
			"session ended before IOS said"},
		"no revert timer": {brokenIOS{fakeIOS: fresh(), shell: func(string) (string, error) { return "a\nb\nc\nd\ne\nf\n", nil }}, nil, true,
			"didn't start the revert timer: b | c | d | e | f"},
		"revert not done": {brokenIOS{fakeIOS: fresh(), shell: func(s string) (string, error) {
			if strings.Contains(s, "revert now") {
				return "", lost
			}
			return started + refused, nil
		}}, nil, false, "reverting at once didn't say it was done (connection reset)"},
		"confirm refused": {fresh(), brokenIOS{fakeIOS: fresh(), shell: func(string) (string, error) { return refused, nil }}, false,
			"the confirm wasn't taken"},
		"confirm lost": {fresh(), brokenIOS{fakeIOS: fresh(), shell: func(string) (string, error) { return "", lost }}, false,
			"couldn't confirm it over a new connection, so the device rolls the change back on its own: connection reset"},
	} {
		reconnect := func(context.Context) (Device, error) { return c.again, nil }
		if c.again == nil {
			reconnect = func(context.Context) (Device, error) { return fresh(), nil }
		}
		_, err := Apply(ctx, c.d, reconnect, base, cmds, time.Millisecond)
		if err == nil || errors.As(err, new(NotLiveError)) != c.notLive || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	f := fresh()
	if _, err := Apply(ctx, f, func(context.Context) (Device, error) { return nil, lost }, base, cmds, time.Millisecond); err == nil || !strings.Contains(err.Error(), "couldn't confirm") || !f.pending {
		t.Errorf("no new login: %v, pending %v", err, f.pending)
	}
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := Apply(short, fresh(), reconnectTo(fresh()), base, cmds, time.Hour); err == nil || !strings.Contains(err.Error(), "stopped before confirming") {
		t.Errorf("canceled: %v", err)
	}
}

func TestPerCommandDialFailsAndConfirmAfter(t *testing.T) {
	d := PerCommand(func(context.Context) (Device, error) { return nil, errors.New("no route to host") })
	if _, err := Show(context.Background(), d, "show version"); err == nil || !strings.Contains(err.Error(), "no route to host") {
		t.Errorf("RunRaw: %v", err)
	}
	if _, err := d.RunShell(context.Background(), script("show version")); err == nil {
		t.Error("RunShell dialled nothing and still answered")
	}
	if err := Check(context.Background(), d, nil); !errors.As(err, new(NotLiveError)) {
		t.Errorf("Check: %v", err)
	}
	if _, err := Pending(context.Background(), d); err == nil {
		t.Error("Pending dialled nothing and still answered")
	}
	for d, ok := range map[time.Duration]bool{time.Second: false, 30 * time.Second: true, 4 * time.Minute: false} {
		if (CheckConfirmAfter(d) == nil) != ok {
			t.Errorf("CheckConfirmAfter(%s)", d)
		}
	}
}
