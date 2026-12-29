// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package kernelargs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var ctx = context.Background()

// fakeHost answers the read script from its fields, runs grubby on its
// lines the way grubby 8.40 does, takes a file write as the new
// /etc/default/grub, and writes grub.cfg on update-grub. Every script is
// kept.
type fakeHost struct {
	id          string
	nonRoot     bool
	noGrubby    bool
	proc        string
	entries     []string // each entry's args, root= included
	kernelLine  *string
	grub        *string // /etc/default/grub
	link        bool    // which is a symbolic link
	dropIn      string  // shell a grub.d file runs
	mkconfig    string
	mkFails     bool
	grubCfg     []string // linux lines of grub.cfg
	cfgExtra    string   // a linux line update-grub adds, as os-prober would
	grubbyNoop  bool     // grubby that exits 0 and changes nothing
	mangle      func(string) string
	grubbyFail  bool
	links       []string  // boot files grubby rewrites that are links
	snapPath    string    // what the snapshot prints, if not the usual
	linkOnWrite bool      // a link appears between the read and the write
	snap        *fakeHost // what the snapshot copied
	restored    bool
	cmds        []string
}

func (f *fakeHost) family() string {
	switch f.id {
	case "rocky", "fedora", "rhel":
		return "redhat"
	case "debian", "ubuntu":
		return "debian"
	}
	return ""
}

var quoted = regexp.MustCompile(`'--(args|remove-args)=([^']*)'`)

// grubbyUpdate is grubby 8.40's update_args: sed -E
// "s/(^|[[:space:]])NAME(([[:space:]]|$)|([=][^ ]*([$]*)))/ /g" over the
// joined line for each removed name, then each added one's, which is then
// appended. Like sed, a match eats the space a next copy would need.
func (f *fakeHost) grubbyUpdate(tokens, add, remove []string) []string {
	line := strings.Join(tokens, " ")
	for _, n := range append(slices.Clone(remove), add...) {
		re := regexp.MustCompile(`(^|[[:space:]])` + strings.ReplaceAll(regexp.QuoteMeta(key(n)), `\.`, ".") + `(([[:space:]]|$)|([=][^ ]*([$]*)))`)
		re.Longest()
		line = re.ReplaceAllString(line, " ")
	}
	tokens = append(strings.Fields(line), add...)
	if f.mangle != nil {
		for i := range tokens {
			tokens[i] = f.mangle(tokens[i])
		}
	}
	return tokens
}

func (f *fakeHost) Run(_ context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	f.cmds = append(f.cmds, cmd)
	fam := f.family()
	switch {
	case strings.Contains(cmd, "/etc/os-release") && fam == "":
		return ssh.Result{Stdout: []byte(f.id), ExitCode: 3}, nil
	case strings.Contains(cmd, "/etc/os-release") && f.nonRoot:
		return ssh.Result{Stderr: []byte("boot arguments are root's to read and change"), ExitCode: 1}, nil
	case strings.Contains(cmd, "/etc/os-release") && fam == "redhat" && f.noGrubby:
		return ssh.Result{Stderr: []byte("grubby is not installed"), ExitCode: 1}, nil
	case strings.Contains(cmd, `echo "f $fam"`):
		return ssh.Result{Stdout: []byte(f.read())}, nil
	case strings.Contains(cmd, "mktemp -d /var/tmp/conn3x-kernel-args"):
		c := *f
		c.entries = slices.Clone(f.entries)
		f.snap = &c
		if f.snapPath != "" {
			return ssh.Result{Stdout: []byte(f.snapPath + "\n")}, nil
		}
		return ssh.Result{Stdout: []byte("/var/tmp/conn3x-kernel-args.Ab12Cd\n")}, nil
	case strings.Contains(cmd, "b='/var/tmp/conn3x-kernel-args.Ab12Cd'") && strings.Contains(cmd, "cp -p"):
		f.entries, f.kernelLine, f.grub, f.restored = f.snap.entries, f.snap.kernelLine, f.snap.grub, true
		return ssh.Result{}, nil
	case cmd == "set -e\nrm -rf -- '/var/tmp/conn3x-kernel-args.Ab12Cd'\n":
		return ssh.Result{}, nil
	case strings.Contains(cmd, "grubby --update-kernel=ALL"):
		if f.grubbyFail {
			return ssh.Result{Stderr: []byte("grubby: boom"), ExitCode: 1}, nil
		}
		if f.grubbyNoop {
			return ssh.Result{}, nil
		}
		var add, remove []string
		for _, m := range quoted.FindAllStringSubmatch(cmd, -1) {
			if m[1] == "args" {
				add = strings.Fields(m[2])
			} else {
				remove = strings.Fields(m[2])
			}
		}
		for i, e := range f.entries {
			f.entries[i] = strings.Join(f.grubbyUpdate(strings.Fields(e), add, remove), " ")
		}
		if f.kernelLine == nil {
			l := f.entries[len(f.entries)-1]
			f.kernelLine = &l
		}
		l := strings.Join(f.grubbyUpdate(strings.Fields(*f.kernelLine), add, remove), " ")
		f.kernelLine = &l
		if v, _ := f.sourced(false); f.grub != nil && v[0] != "" {
			opts := strings.Join(f.grubbyUpdate(strings.Fields(v[0]), add, remove), " ")
			lines := strings.Split(*f.grub, "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, "GRUB_CMDLINE_LINUX=") {
					lines[i] = `GRUB_CMDLINE_LINUX="` + opts + `"`
				}
			}
			g := strings.Join(lines, "\n")
			f.grub = &g
		}
		return ssh.Result{}, nil
	case strings.Contains(cmd, `cat > "$tmp"`) && f.linkOnWrite && strings.Contains(cmd, "[ ! -L /etc/default/grub ]"):
		return ssh.Result{Stderr: []byte("/etc/default/grub became a symbolic link"), ExitCode: 1}, nil
	case strings.Contains(cmd, `cat > "$tmp"`):
		g := string(stdin)
		f.grub = &g
		return ssh.Result{}, nil
	case strings.HasPrefix(cmd, "set -e\nupdate-grub") || strings.HasPrefix(cmd, "set -e\ngrub-mkconfig"):
		if f.mkFails {
			return ssh.Result{Stderr: []byte("grub-probe: error: failed to get canonical path of `overlay'."), ExitCode: 1}, nil
		}
		v, _ := f.sourced(true)
		f.grubCfg = []string{"\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro " + v[0] + " " + v[1], "\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro single " + v[0], "\tlinux\t/boot/memtest86+x64.efi"}
		if f.id == "ubuntu" {
			// Ubuntu 24.04's 10_linux, as update-grub wrote it there.
			f.grubCfg = []string{
				"menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'gnulinux-simple-2b' {",
				"\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro " + v[0] + " " + v[1] + " $vt_handoff",
				"\tmenuentry 'Ubuntu, with Linux 6.12 (recovery mode)' --class ubuntu $menuentry_id_option 'gnulinux-6.12-recovery-2b' {",
				"\t\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro single nomodeset dis_ucode_ldr " + v[0],
			}
		}
		if f.cfgExtra != "" {
			f.grubCfg = append(f.grubCfg, f.cfgExtra)
		}
		return ssh.Result{}, nil
	}
	return ssh.Result{Stderr: []byte("unexpected script"), ExitCode: 99}, nil
}

// ReadFile answers file.Read for /etc/default/grub.
func (f *fakeHost) ReadFile(_ context.Context, p string) (modules.FileStat, error) {
	if p != defaultGrub || f.grub == nil {
		return modules.FileStat{}, nil
	}
	return modules.FileStat{Exists: true, Regular: true, Mode: 0o644, Owner: "root", Group: "root", Content: []byte(*f.grub)}, nil
}

var assignLine = regexp.MustCompile(`^[[:space:]]*(export[[:space:]]+)?GRUB_CMDLINE_LINUX[+]?=`)

func (f *fakeHost) read() string {
	var b strings.Builder
	fmt.Fprintf(&b, "f %s\np %s\n", f.family(), f.proc)
	if f.link {
		b.WriteString("l\n")
	}
	if f.grub != nil {
		for i, l := range strings.Split(*f.grub, "\n") {
			if assignLine.MatchString(l) {
				fmt.Fprintf(&b, "r %d:%s\n", i+1, l)
			}
		}
	}
	if f.family() == "redhat" {
		for i, e := range f.entries {
			var root string
			var rest []string
			for _, t := range strings.Fields(e) {
				if v, ok := strings.CutPrefix(t, "root="); ok && root == "" {
					root = v
					continue
				}
				rest = append(rest, t)
			}
			fmt.Fprintf(&b, "g index=%d\ng kernel=\"/boot/vmlinuz-%d\"\ng args=\"%s\"\n", i, i, strings.Join(rest, " "))
			if root != "" {
				fmt.Fprintf(&b, "g root=\"%s\"\n", root)
			}
		}
		for _, e := range f.entries {
			fmt.Fprintf(&b, "o %s\n", e)
		}
		for _, l := range f.links {
			fmt.Fprintf(&b, "L %s\n", l)
		}
		if f.kernelLine != nil {
			fmt.Fprintf(&b, "k %s\n", *f.kernelLine)
		}
		if f.grub != nil {
			v, _ := f.sourced(false)
			fmt.Fprintf(&b, "d %s\n", v[0])
		}
		return b.String()
	}
	if f.grub != nil {
		v0, _ := f.sourced(false)
		v, _ := f.sourced(true)
		fmt.Fprintf(&b, "d0 %s\nD0 %s\nd %s\nD %s\n", v0[0], v0[1], v[0], v[1])
	}
	b.WriteString("v vmlinuz-6.12\n")
	if f.grubCfg != nil {
		b.WriteString("C\n")
	}
	for i, l := range f.grubCfg {
		fmt.Fprintf(&b, "c %d:%s\n", i+10, l)
	}
	if f.mkconfig != "" {
		fmt.Fprintf(&b, "m %s\n", f.mkconfig)
	}
	return b.String()
}

// sourced is GRUB_CMDLINE_LINUX and _DEFAULT as sh sources
// /etc/default/grub, and with the drop-in after it.
func (f *fakeHost) sourced(dropIn bool) ([2]string, error) {
	script := *f.grub
	if dropIn {
		script += "\n" + f.dropIn
	}
	out, err := exec.Command("sh", "-c", `eval "$1" >/dev/null 2>&1; printf '%s\n%s' "$GRUB_CMDLINE_LINUX" "$GRUB_CMDLINE_LINUX_DEFAULT"`, "sh", script).Output()
	if err != nil {
		panic(err)
	}
	a, b, _ := strings.Cut(string(out), "\n")
	return [2]string{a, b}, nil
}

func ptr(s string) *string { return &s }

func grubbyCmd(h *fakeHost) string {
	for _, c := range h.cmds {
		if i := strings.LastIndex(c, "grubby --update-kernel=ALL"); i >= 0 {
			return c[i:]
		}
	}
	return ""
}

func ranGrubby(h *fakeHost) bool {
	return slices.ContainsFunc(h.cmds, func(c string) bool { return strings.Contains(c, "grubby --update-kernel") })
}

var cgroups = Spec{Args: map[string]string{"systemd.unified_cgroup_hierarchy": "1", "quiet": ""}, Remove: []string{"rhgb"}}

func TestValidate(t *testing.T) {
	for _, good := range []Spec{
		cgroups,
		{Remove: []string{"quiet"}},
		{Args: map[string]string{"console": "ttyS0,115200n8", "crashkernel": "1G-4G:192M,4G-64G:256M", "resume": "UUID=0a1b", "8250.nr_uarts": "4", "video": "1920x1080@60", "isolcpus": "nohz,domain,2-7", "rd.lvm.lv": "rl/root"}},
	} {
		if err := good.Validate(); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	for name, bad := range map[string]Spec{
		"nothing":        {},
		"both":           {Args: map[string]string{"quiet": ""}, Remove: []string{"quiet"}},
		"both, - and _":  {Args: map[string]string{"intel-iommu": "on"}, Remove: []string{"intel_iommu"}},
		"twice":          {Args: map[string]string{"intel-iommu": "on", "intel_iommu": "off"}},
		"root":           {Args: map[string]string{"root": "/dev/mapper/rl-root"}},
		"remove root":    {Remove: []string{"root"}},
		"BOOT_IMAGE":     {Remove: []string{"BOOT_IMAGE"}},
		"BOOT-IMAGE":     {Remove: []string{"BOOT-IMAGE"}},
		"empty name":     {Args: map[string]string{"": "1"}},
		"option":         {Args: map[string]string{"-c": "/etc/passwd"}},
		"dot first":      {Remove: []string{".x"}},
		"name with =":    {Remove: []string{"a=b"}},
		"name with ;":    {Remove: []string{"quiet;reboot"}},
		"name with *":    {Remove: []string{"a*"}},
		"name with +":    {Remove: []string{"a+b"}},
		"name with [":    {Remove: []string{"a[b]"}},
		"space":          {Args: map[string]string{"a": "b c"}},
		"double quote":   {Args: map[string]string{"a": `"b"`}},
		"single quote":   {Args: map[string]string{"a": `b'`}},
		"newline":        {Args: map[string]string{"a": "b\nGRUB_TIMEOUT=0"}},
		"dollar":         {Args: map[string]string{"memmap": "64M$0x1000000"}},
		"backtick":       {Args: map[string]string{"a": "`reboot`"}},
		"subshell":       {Args: map[string]string{"a": "$(reboot)"}},
		"NUL":            {Args: map[string]string{"a": "b\x00"}},
		"NUL in name":    {Args: map[string]string{"a\x00": ""}},
		"glob":           {Args: map[string]string{"a": "*"}},
		"sed &":          {Args: map[string]string{"a": "b&c"}},
		"backslash":      {Args: map[string]string{"a": `b\c`}},
		"semicolon":      {Args: map[string]string{"a": "b;reboot"}},
		"space in name":  {Args: map[string]string{"a b": ""}},
		"unicode letter": {Args: map[string]string{"a": "é"}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSatisfiedAndUpdate(t *testing.T) {
	line := strings.Fields("ro rhgb console=tty0 quiet console=ttyS0 systemd.unified_cgroup_hierarchy=0 crashkernel=auto")
	if cgroups.Satisfied(line) {
		t.Error("a line with rhgb and hierarchy=0 is satisfied")
	}
	got := cgroups.Update(line)
	want := strings.Fields("ro console=tty0 quiet console=ttyS0 systemd.unified_cgroup_hierarchy=1 crashkernel=auto")
	if !slices.Equal(got, want) {
		t.Errorf("Update = %q, want %q", got, want)
	}
	if !cgroups.Satisfied(got) {
		t.Errorf("%q isn't satisfied", got)
	}
	// An owned name keeps one value.
	c := Spec{Args: map[string]string{"console": "ttyS1"}}
	if got := c.Update(line); !slices.Equal(got, strings.Fields("ro rhgb console=ttyS1 quiet systemd.unified_cgroup_hierarchy=0 crashkernel=auto")) {
		t.Errorf("Update = %q", got)
	}
	if c.Satisfied(strings.Fields("console=ttyS1 console=tty0")) {
		t.Error("a second console value is satisfied")
	}
	q := Spec{Args: map[string]string{"quiet": ""}}
	if !q.Satisfied([]string{"quiet"}) || q.Satisfied([]string{"quiet=1"}) || q.Satisfied([]string{"quiet="}) {
		t.Error("a bare flag matches only itself")
	}
	if got := cgroups.Update(nil); !slices.Equal(got, []string{"quiet", "systemd.unified_cgroup_hierarchy=1"}) {
		t.Errorf("Update(nil) = %q", got)
	}
	// The kernel takes - and _ alike.
	i := Spec{Args: map[string]string{"intel_iommu": "on"}, Remove: []string{"nvme_core.default-ps-max-latency-us"}}
	l := strings.Fields("intel-iommu=off nvme-core.default_ps_max_latency_us=0 ro")
	if i.Satisfied(l) {
		t.Error("intel-iommu=off satisfies intel_iommu=on")
	}
	if got := i.Update(l); !slices.Equal(got, strings.Fields("intel_iommu=on ro")) {
		t.Errorf("Update = %q", got)
	}
	if !i.Satisfied(strings.Fields("intel-iommu=on")) {
		t.Error("intel-iommu=on doesn't satisfy intel_iommu=on")
	}
	if (Spec{Remove: []string{"intel_iommu"}}).absent(strings.Fields("intel-iommu=on")) {
		t.Error("intel-iommu=on is absent for remove intel_iommu")
	}
}

func rockyHost() *fakeHost {
	return &fakeHost{
		id:      "rocky",
		proc:    "BOOT_IMAGE=(hd0,gpt2)/vmlinuz root=UUID=1f1c ro rhgb quiet",
		entries: []string{"root=UUID=1f1c ro rhgb quiet", "root=UUID=1f1c ro rhgb quiet"},
		grub:    ptr("GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"rhgb quiet\"\nGRUB_ENABLE_BLSCFG=true\n"),
	}
}

func TestRedHatReadAndApply(t *testing.T) {
	h := rockyHost()
	got, err := Read(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if got.Family != RedHat || got.Entries != 2 || got.InSync(cgroups) || !got.RebootRequired(cgroups) {
		t.Fatalf("read %+v", got)
	}
	// root= comes back from grubby's own line.
	if !slices.Contains(got.Configured[0].Tokens, "root=UUID=1f1c") || got.Configured[0].Where != "boot entry 0 (/boot/vmlinuz-0)" {
		t.Errorf("entry 0 = %+v", got.Configured[0])
	}
	if !strings.Contains(got.Configured[len(got.Configured)-1].Where, "missing") {
		t.Errorf("a missing /etc/kernel/cmdline isn't a line to fix: %+v", got.Configured)
	}

	got, err = Apply(ctx, h, cgroups)
	if err != nil {
		t.Fatal(err)
	}
	if !got.InSync(cgroups) || !got.RebootRequired(cgroups) {
		t.Errorf("after apply %+v", got)
	}
	grubby := grubbyCmd(h)
	if !strings.Contains(grubby, `grubby --update-kernel=ALL '--args=quiet systemd.unified_cgroup_hierarchy=1' '--remove-args=rhgb' >/dev/null`) {
		t.Errorf("grubby ran as:\n%s", grubby)
	}
	if *h.kernelLine != "root=UUID=1f1c ro quiet systemd.unified_cgroup_hierarchy=1" {
		t.Errorf("/etc/kernel/cmdline = %q", *h.kernelLine)
	}
	if !strings.Contains(*h.grub, `GRUB_CMDLINE_LINUX="quiet systemd.unified_cgroup_hierarchy=1"`) {
		t.Errorf("/etc/default/grub = %q", *h.grub)
	}

	// In sync: no second grubby.
	n := len(h.cmds)
	if _, err := Apply(ctx, h, cgroups); err != nil || len(h.cmds) != n+1 {
		t.Errorf("an in-sync apply ran %q, %v", h.cmds[n:], err)
	}

	// After a reboot into them.
	h.proc = "BOOT_IMAGE=/vmlinuz root=UUID=1f1c ro quiet systemd.unified_cgroup_hierarchy=1"
	if got, _ := Read(ctx, h); got.RebootRequired(cgroups) {
		t.Error("reboot still required")
	}
}

// grubby's own /etc/default/grub edit is checked too: a value it can't
// rewrite fails rather than reading as done.
func TestRedHatChecksWhatGrubbyDid(t *testing.T) {
	h := rockyHost()
	h.grubbyNoop = true
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), `boot entry 0 (/boot/vmlinuz-0) holds ["rhgb" "quiet"]`) || !strings.Contains(err.Error(), "grubby reported success") {
		t.Errorf("got %v", err)
	}

	// An empty GRUB_CMDLINE_LINUX is left alone, as grubby leaves it.
	h = rockyHost()
	h.grub = ptr("GRUB_CMDLINE_LINUX=\"\"\n")
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	if got, _ := Read(ctx, h); !got.InSync(cgroups) {
		t.Errorf("not in sync: %+v", got)
	}

	h = rockyHost()
	h.entries = nil
	if _, err := Apply(ctx, h, cgroups); err == nil || !strings.Contains(err.Error(), "no boot entries") {
		t.Errorf("no entries: %v", err)
	}
	if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"x"}}) {
		t.Error("a host with no entries is in sync")
	}
	// New kernels take /proc/cmdline without /etc/kernel/cmdline.
	if got, _ := Read(ctx, rockyHost()); got.InSync(Spec{Remove: []string{"x"}}) {
		t.Error("a missing /etc/kernel/cmdline is in sync")
	}
}

// grubby passes every argument through an unquoted echo and sed, so
// arguments the step doesn't own with \ or & in them would change. The
// scan's two repros.
func TestRedHatRefusesWhatGrubbyWouldMangle(t *testing.T) {
	for _, c := range []struct{ entry, kernel, grub, want string }{
		{entry: `root=LABEL=my\x20disk ro rhgb`, want: `"root=LABEL=my\\x20disk"`},
		{entry: "root=UUID=1 ro rhgb inst.ks=http://h/ks?a=1&b=2", want: `"inst.ks=http://h/ks?a=1&b=2"`},
		{entry: "root=UUID=1 ro", kernel: "root=UUID=1 ro x=a&b", want: `/etc/kernel/cmdline holds "x=a&b"`},
		{entry: "root=UUID=1 ro", grub: `GRUB_CMDLINE_LINUX='y=[a]'`, want: `GRUB_CMDLINE_LINUX holds "y=[a]"`},
	} {
		h := rockyHost()
		h.entries = []string{c.entry}
		if c.kernel != "" {
			h.kernelLine = &c.kernel
		}
		if c.grub != "" {
			h.grub = &c.grub
		}
		_, err := Apply(ctx, h, cgroups)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "by hand") {
			t.Errorf("%q: got %v", c.entry, err)
		}
		if ranGrubby(h) {
			t.Errorf("%q: grubby ran", c.entry)
		}
	}
}

// Whatever else grubby changes, the apply sees and says so.
func TestRedHatCatchesUnownedChanges(t *testing.T) {
	h := rockyHost()
	h.mangle = func(t string) string {
		if t == "ro" {
			return "rw"
		}
		return t
	}
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), "changed arguments the step doesn't own in boot entry 0") || !strings.Contains(err.Error(), `"rw"`) {
		t.Errorf("got %v", err)
	}
}

// grubby reads a . in a name as any character.
func TestRedHatRegexpNames(t *testing.T) {
	for _, tok := range []string{"aXb=1", "a-b", "a_b=2"} {
		h := rockyHost()
		h.entries = []string{"root=UUID=1 ro a.b " + tok}
		_, err := Apply(ctx, h, Spec{Remove: []string{"a.b"}})
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q, which grubby would take for a.b", tok)) {
			t.Errorf("%s: got %v", tok, err)
		}
		if ranGrubby(h) {
			t.Errorf("%s: grubby ran", tok)
		}
	}
	// The name itself, with any value, is what it's meant to match.
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro a.b=2 ab.c"}
	if _, err := Apply(ctx, h, Spec{Args: map[string]string{"a.b": "1"}}); err != nil {
		t.Fatal(err)
	}
	if h.entries[0] != "root=UUID=1 ro ab.c a.b=1" {
		t.Errorf("entry %q", h.entries[0])
	}
}

// The kernel takes intel-iommu for intel_iommu; grubby doesn't, so the
// other spelling is removed by name.
func TestRedHatOtherSpelling(t *testing.T) {
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro intel-iommu=off"}
	if _, err := Apply(ctx, h, Spec{Args: map[string]string{"intel_iommu": "on"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(grubbyCmd(h), `'--args=intel_iommu=on' '--remove-args=intel-iommu'`) || h.entries[0] != "root=UUID=1 ro intel_iommu=on" {
		t.Errorf("entry %q after %s", h.entries[0], grubbyCmd(h))
	}
}

// grubby rewrites only lines that start GRUB_CMDLINE_LINUX=.
func TestRedHatAssignForms(t *testing.T) {
	for _, g := range []string{"export GRUB_CMDLINE_LINUX=\"rhgb\"\n", "if true; then\n  GRUB_CMDLINE_LINUX=\"rhgb\"\nfi\n"} {
		h := rockyHost()
		h.grub = ptr(g)
		_, err := Apply(ctx, h, cgroups)
		if err == nil || !strings.Contains(err.Error(), "only rewrites a line that starts GRUB_CMDLINE_LINUX=") {
			t.Errorf("%q: got %v", g, err)
		}
		if ranGrubby(h) {
			t.Errorf("%q: grubby ran", g)
		}
	}
}

// A link at /etc/default/grub is never written through or replaced.
func TestSymlinkRefused(t *testing.T) {
	for _, h := range []*fakeHost{rockyHost(), debianHost()} {
		h.link = true
		was := *h.grub
		_, err := Apply(ctx, h, cgroups)
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("%s: got %v", h.id, err)
		}
		if *h.grub != was || ranGrubby(h) || len(h.cmds) != 1 {
			t.Errorf("%s: ran %d scripts", h.id, len(h.cmds))
		}
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		h    *fakeHost
		want string
	}{
		"alpine":    {&fakeHost{id: "alpine"}, `os-release ID is "alpine"`},
		"non-root":  {&fakeHost{id: "rocky", nonRoot: true}, "root's"},
		"no grubby": {&fakeHost{id: "fedora", noGrubby: true}, "grubby is not installed"},
		"no grub":   {&fakeHost{id: "debian", mkconfig: "update-grub"}, "/etc/default/grub doesn't exist"},
		"no update": {&fakeHost{id: "ubuntu", grub: ptr("")}, "neither update-grub nor grub-mkconfig"},
	} {
		_, err := Apply(ctx, c.h, cgroups)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
		var ue *UnsupportedError
		if name == "alpine" && !errors.As(err, &ue) {
			t.Errorf("alpine: %T", err)
		}
	}
	h := rockyHost()
	if _, err := Apply(ctx, h, Spec{Args: map[string]string{"a": "$(reboot)"}}); err == nil || len(h.cmds) != 0 {
		t.Errorf("a bad spec ran %q: %v", h.cmds, err)
	}
}

func debianHost() *fakeHost {
	return &fakeHost{
		id:       "debian",
		proc:     "BOOT_IMAGE=/boot/vmlinuz root=UUID=2b ro quiet",
		mkconfig: "update-grub",
		grub:     ptr("# If you change this file, run 'update-grub'\nGRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"splash\"\nGRUB_CMDLINE_LINUX=\"rhgb console=ttyS0\"  # serial\n"),
		grubCfg:  []string{"\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro rhgb console=ttyS0 splash"},
	}
}

func TestDebianApply(t *testing.T) {
	h := debianHost()
	got, err := Read(ctx, h)
	if err != nil || got.Family != Debian || got.InSync(cgroups) || got.DropIn {
		t.Fatalf("read %+v, %v", got, err)
	}
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	want := "# If you change this file, run 'update-grub'\nGRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"splash\"\nGRUB_CMDLINE_LINUX=\"console=ttyS0 quiet systemd.unified_cgroup_hierarchy=1\"  # serial\n"
	if *h.grub != want {
		t.Errorf("/etc/default/grub =\n%s\nwant\n%s", *h.grub, want)
	}
	if !slices.Contains(h.cmds, "set -e\nupdate-grub >/dev/null\n") {
		t.Errorf("update-grub didn't run: %q", h.cmds)
	}
	n := len(h.cmds)
	if _, err := Apply(ctx, h, cgroups); err != nil || len(h.cmds) != n+1 {
		t.Errorf("an in-sync apply ran %q, %v", h.cmds[n:], err)
	}

	h = debianHost()
	h.mkconfig = "grub-mkconfig"
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.cmds, "set -e\ngrub-mkconfig -o /boot/grub/grub.cfg >/dev/null\n") {
		t.Errorf("no grub-mkconfig in %q", h.cmds)
	}
}

// GRUB_CMDLINE_LINUX_DEFAULT is on the same command line: a name the step
// owns comes out of it.
func TestDebianDefaultLine(t *testing.T) {
	for _, c := range []struct {
		dflt, wantDflt string
		s              Spec
	}{
		{`"quiet"`, `""`, Spec{Remove: []string{"quiet"}}},
		{`"console=tty0 quiet"`, `"quiet"`, Spec{Args: map[string]string{"console": "ttyS0"}}},
		{`'splash quiet'`, `"splash"`, Spec{Args: map[string]string{"quiet": ""}}},
	} {
		h := debianHost()
		h.grub = ptr("GRUB_CMDLINE_LINUX_DEFAULT=" + c.dflt + "\nGRUB_CMDLINE_LINUX=\"\"\n")
		if got, _ := Read(ctx, h); got.InSync(c.s) {
			t.Errorf("%s: in sync before", c.dflt)
		}
		if _, err := Apply(ctx, h, c.s); err != nil {
			t.Errorf("%s: %v", c.dflt, err)
			continue
		}
		if !strings.Contains(*h.grub, "GRUB_CMDLINE_LINUX_DEFAULT="+c.wantDflt+"\n") {
			t.Errorf("%s: /etc/default/grub =\n%s", c.dflt, *h.grub)
		}
	}
}

// grub.cfg is what GRUB boots: one that update-grub never wrote again is
// out of sync, and an apply runs update-grub without touching the file.
func TestDebianStaleGrubCfg(t *testing.T) {
	h := debianHost()
	h.grub = ptr("GRUB_CMDLINE_LINUX=\"quiet systemd.unified_cgroup_hierarchy=1\"\n")
	got, _ := Read(ctx, h)
	if got.InSync(cgroups) {
		t.Fatal("a stale grub.cfg is in sync")
	}
	// One with no linux line, or none, is out of sync too.
	for _, cfg := range [][]string{{}, nil} {
		h := debianHost()
		h.grub = ptr("GRUB_CMDLINE_LINUX=\"quiet systemd.unified_cgroup_hierarchy=1\"\n")
		h.grubCfg = cfg
		if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"rhgb"}}) {
			t.Errorf("grub.cfg %v is in sync", cfg)
		}
	}
	was := *h.grub
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	if *h.grub != was || !slices.Contains(h.cmds, "set -e\nupdate-grub >/dev/null\n") || slices.ContainsFunc(h.cmds, func(c string) bool { return strings.Contains(c, `cat > "$tmp"`) }) {
		t.Errorf("ran %q", h.cmds)
	}
	if got, _ := Read(ctx, h); !got.InSync(cgroups) {
		t.Errorf("not in sync after: %+v", got.Configured)
	}
}

func TestDebianMkconfigFailsPutsTheFileBack(t *testing.T) {
	h := debianHost()
	was := *h.grub
	h.mkFails = true
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), "canonical path") || !strings.Contains(err.Error(), "as it was") {
		t.Errorf("got %v", err)
	}
	if *h.grub != was {
		t.Errorf("/etc/default/grub left as\n%s", *h.grub)
	}
}

func TestDebianDropInOverrides(t *testing.T) {
	h := debianHost()
	was := *h.grub
	h.dropIn = `GRUB_CMDLINE_LINUX="console=ttyS0"`
	if got, _ := Read(ctx, h); !got.DropIn {
		t.Error("the drop-in isn't seen")
	}
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), "a file in /etc/default/grub.d sets it again") || !strings.Contains(err.Error(), "as it was") {
		t.Errorf("got %v", err)
	}
	if *h.grub != was {
		t.Errorf("/etc/default/grub left as\n%s", *h.grub)
	}
	// update-grub ran for the change, then again for the file put back.
	if n := len(slices.DeleteFunc(slices.Clone(h.cmds), func(c string) bool { return c != "set -e\nupdate-grub >/dev/null\n" })); n != 2 {
		t.Errorf("update-grub ran %d times", n)
	}

	// A drop-in that sets _DEFAULT with an owned name, which the file
	// doesn't set.
	h = debianHost()
	h.grub = ptr("GRUB_CMDLINE_LINUX=\"\"\n")
	h.dropIn = `GRUB_CMDLINE_LINUX_DEFAULT="console=tty1 console=ttyS0"`
	_, err = Apply(ctx, h, Spec{Args: map[string]string{"console": "ttyS1"}})
	if err == nil || !strings.Contains(err.Error(), "a file in /etc/default/grub.d does") {
		t.Errorf("got %v", err)
	}
}

// A failed read-back that isn't a drop-in's doing says so, and the file is
// put back. Another system's entry and memtest86+ don't count.
func TestDebianReadBackFails(t *testing.T) {
	h := debianHost()
	h.cfgExtra = "\tlinuxefi\t/vmlinuz-5.10.0-other root=/dev/sdb1 ro rhgb"
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Errorf("another system's entry: %v", err)
	}

	h = debianHost()
	was := *h.grub
	h.cfgExtra = "\tlinuxefi\t/boot/vmlinuz-6.12 root=/dev/sdb1 ro rhgb"
	_, err := Apply(ctx, h, cgroups)
	if err == nil || strings.Contains(err.Error(), "/etc/default/grub.d") || !strings.Contains(err.Error(), "a script in /etc/grub.d") || !strings.Contains(err.Error(), "the linuxefi line on line 13 of /boot/grub/grub.cfg") {
		t.Errorf("got %v", err)
	}
	if *h.grub != was {
		t.Errorf("/etc/default/grub left as\n%s", *h.grub)
	}
}

func TestEditDefaultGrub(t *testing.T) {
	s := Spec{Args: map[string]string{"quiet": "", "iommu": "pt"}, Remove: []string{"splash"}}
	for in, want := range map[string]string{
		"":                                     "GRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n",
		"GRUB_TIMEOUT=5":                       "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n",
		"GRUB_CMDLINE_LINUX=\n":                "GRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n",
		"GRUB_CMDLINE_LINUX=''\n":              "GRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n",
		"GRUB_CMDLINE_LINUX=splash\n":          "GRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n",
		"GRUB_CMDLINE_LINUX='a splash b'\n":    "GRUB_CMDLINE_LINUX=\"a b iommu=pt quiet\"\n",
		"export GRUB_CMDLINE_LINUX=\"x\" #c\n": "export GRUB_CMDLINE_LINUX=\"x iommu=pt quiet\" #c\n",
		// The shell keeps the last one; _DEFAULT is another variable.
		"GRUB_CMDLINE_LINUX=\"a\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"splash\"\nGRUB_CMDLINE_LINUX=\"b quiet iommu=on\"\n": "GRUB_CMDLINE_LINUX=\"a\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"splash\"\nGRUB_CMDLINE_LINUX=\"b quiet iommu=pt\"\n",
	} {
		got, err := EditDefaultGrub(in, s, false)
		if err != nil || got != want {
			t.Errorf("%q:\n got %q, %v\nwant %q", in, got, err, want)
		}
	}
	got, err := EditDefaultGrub("GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash x\"\nGRUB_CMDLINE_LINUX=\"\"\n", s, true)
	if want := "GRUB_CMDLINE_LINUX_DEFAULT=\"x\"\nGRUB_CMDLINE_LINUX=\"iommu=pt quiet\"\n"; err != nil || got != want {
		t.Errorf("with _DEFAULT: %q, %v", got, err)
	}
	for _, bad := range []string{
		`GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX quiet"`,
		"GRUB_CMDLINE_LINUX=\"`cat /etc/x`\"",
		`GRUB_CMDLINE_LINUX="a \"b\""`,
		`GRUB_CMDLINE_LINUX='a "b"'`,
		`GRUB_CMDLINE_LINUX='$x'`,
		`GRUB_CMDLINE_LINUX="a`,
		`GRUB_CMDLINE_LINUX=a b`,
		`GRUB_CMDLINE_LINUX=a;reboot`,
		`GRUB_CMDLINE_LINUX="a" ; reboot`,
		`GRUB_CMDLINE_LINUX=$(cat /x)`,
		`GRUB_CMDLINE_LINUX=a\`,
		`GRUB_CMDLINE_LINUX+="quiet"`,
	} {
		if got, err := EditDefaultGrub(bad+"\n", s, false); err == nil {
			t.Errorf("%s: rewrote it to %q", bad, got)
		}
	}
	// _DEFAULT is refused only when it has to change.
	if _, err := EditDefaultGrub("GRUB_CMDLINE_LINUX_DEFAULT=\"$X\"\n", s, false); err != nil {
		t.Errorf("an untouched _DEFAULT: %v", err)
	}
	if _, err := EditDefaultGrub("GRUB_CMDLINE_LINUX_DEFAULT=\"$X quiet\"\n", s, true); err == nil {
		t.Error("a _DEFAULT with $X was rewritten")
	}
}

// What EditDefaultGrub writes, sh reads back as the arguments it meant,
// with the rest of the file unchanged, for values an attacker might pick.
func TestEditDefaultGrubThroughTheShell(t *testing.T) {
	inject := []string{"a;reboot", "$(id)", "`id`", "a\"b", "a'b", "a\nb", "a\\", "*", "a b", "a&b", "a|b", "#", "a\x00"}
	for _, v := range inject {
		if err := (Spec{Args: map[string]string{"x": v}}).Validate(); err == nil {
			t.Errorf("value %q accepted", v)
		}
		if err := (Spec{Args: map[string]string{v: ""}}).Validate(); err == nil {
			t.Errorf("name %q accepted", v)
		}
	}
	s := Spec{Args: map[string]string{"console": "ttyS0,115200n8", "crashkernel": "1G-4G:192M", "rd.lvm.lv": "rl/root", "x": "a=b+c@d%e~f"}}
	in := "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX='keep=1 console=tty0'\nGRUB_DISABLE_RECOVERY=\"true\"\n"
	out, err := EditDefaultGrub(in, s, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := exec.Command("sh", "-c", `eval "$1"; printf '%s|%s|%s' "$GRUB_CMDLINE_LINUX" "$GRUB_TIMEOUT" "$GRUB_DISABLE_RECOVERY"`, "sh", out).Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := "keep=1 console=ttyS0,115200n8 crashkernel=1G-4G:192M rd.lvm.lv=rl/root x=a=b+c@d%e~f|5|true"; string(got) != want {
		t.Errorf("sh reads %q, want %q", got, want)
	}
}

// The scripts quote what they pass on: the only argument text in grubby's
// line is inside single quotes.
func TestGrubbyArgumentsAreQuoted(t *testing.T) {
	h := rockyHost()
	s := Spec{Args: map[string]string{"a": "1", "b.c-d": "x,y:z/w"}, Remove: []string{"rhgb", "quiet"}}
	if _, err := Apply(ctx, h, s); err != nil {
		t.Fatal(err)
	}
	if line := grubbyCmd(h); line != "grubby --update-kernel=ALL '--args=a=1 b.c-d=x,y:z/w' '--remove-args=rhgb quiet' >/dev/null\n" {
		t.Errorf("grubby line %q", line)
	}
}

// fakeRoot is a directory the read script runs against, through sh, with
// its absolute paths moved under it and id -u answering uid.
func runReadScript(t *testing.T, root, uid string) (ssh.Result, string) {
	t.Helper()
	return runScript(t, root, strings.ReplaceAll(readScript, "$(id -u)", uid))
}

// hostPath is an absolute path a script names on the host.
var hostPath = regexp.MustCompile(`(^|[\s=<'"])(/(?:etc|proc|boot|vmlinu|var/tmp)[^\s"';]*)`)

// runScript runs a script through sh with its host paths moved under root.
func runScript(t *testing.T, root, script string) (ssh.Result, string) {
	t.Helper()
	script = hostPath.ReplaceAllString(script, "${1}"+root+"${2}")
	cmd := exec.Command("sh", "-c", "set -e\n"+script)
	cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return ssh.Result{Stdout: []byte(stdout.String()), Stderr: []byte(stderr.String()), ExitCode: code}, script
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The preamble refuses what it should, run through sh.
func TestPreambleThroughTheShell(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"/etc/os-release": "ID=alpine\n", "/proc/cmdline": "ro\n"})
	res, _ := runReadScript(t, root, "0")
	if res.ExitCode != unsupported || string(res.Stdout) != "alpine" {
		t.Errorf("alpine: %+v", res)
	}
	writeFiles(t, root, map[string]string{"/etc/os-release": "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"})
	res, _ = runReadScript(t, root, "1000")
	if res.ExitCode != 1 || !strings.Contains(string(res.Stderr), "root's to read and change") {
		t.Errorf("non-root: %+v", res)
	}
	res, _ = runReadScript(t, root, "0")
	if res.ExitCode != 0 || !strings.HasPrefix(string(res.Stdout), "f debian\np ro \n") {
		t.Errorf("root: %+v", res)
	}
	// The PATH the test runs with has no grubby.
	writeFiles(t, root, map[string]string{"/etc/os-release": "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n"})
	res, _ = runReadScript(t, root, "0")
	if res.ExitCode != 1 || !strings.Contains(string(res.Stderr), "grubby is not installed") {
		t.Errorf("no grubby: %+v", res)
	}
}

// The Debian read, through sh: both variables, before and after the
// drop-ins, grub.cfg's linux lines, a link, and a file that fails.
func TestDebianReadThroughTheShell(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/os-release":                     "ID=debian\n",
		"/proc/cmdline":                       "BOOT_IMAGE=/vmlinuz root=UUID=2b ro quiet\n",
		"/etc/default/grub":                   "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\nGRUB_CMDLINE_LINUX=\"console=tty0\"\n",
		"/etc/default/grub.d/50-cloudimg.cfg": "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT console=ttyS0\"\n",
		"/etc/default/grub.d/README":          "GRUB_CMDLINE_LINUX=ignored\n",
		"/boot/grub/grub.cfg":                 "menuentry 'Debian' {\n\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro console=tty0 quiet console=ttyS0\n\tinitrd\t/boot/initrd.img\n}\nmenuentry 'Debian (recovery mode)' $menuentry_id_option 'gnulinux-6.12-recovery-2b' {\n\tlinux\t/boot/vmlinuz-6.12 root=UUID=2b ro single console=tty0\n}\nmenuentry 'Memory test' {\n\tlinux\t/boot/memtest86+x64.efi\n}\n",
		"/boot/vmlinuz-6.12":                  "",
	})
	res, _ := runReadScript(t, root, "0")
	if res.ExitCode != 0 {
		t.Fatalf("%+v", res)
	}
	h, err := parse(string(res.Stdout))
	if err != nil {
		t.Fatal(err)
	}
	want := []Line{
		{Where: whereLinux, Tokens: []string{"console=tty0"}},
		{Where: whereDefault, Tokens: []string{"quiet", "console=ttyS0"}, Absent: true},
		{Where: "the linux line on line 2 of /boot/grub/grub.cfg", Tokens: strings.Fields("root=UUID=2b ro console=tty0 quiet console=ttyS0")},
		{Where: "the linux line on line 6 of /boot/grub/grub.cfg", Tokens: strings.Fields("root=UUID=2b ro single console=tty0"), Recovery: true},
	}
	if !h.DropIn || !h.DefaultSet || h.DefaultLink || fmt.Sprint(h.Configured) != fmt.Sprint(want) {
		t.Errorf("read %+v\nfrom %s", h, res.Stdout)
	}
	if len(h.Assigns) != 1 || h.Assigns[0] != `2:GRUB_CMDLINE_LINUX="console=tty0"` {
		t.Errorf("assigns %q", h.Assigns)
	}

	// A drop-in that fails fails the read, as update-grub would, even
	// with a command that succeeds after it.
	writeFiles(t, root, map[string]string{"/etc/default/grub.d/60-bad.cfg": "false\nGRUB_X=1\n"})
	res, _ = runReadScript(t, root, "0")
	if res.ExitCode == 0 || !strings.Contains(string(res.Stderr), "/etc/default/grub.d failed") {
		t.Errorf("failing drop-in: %+v", res)
	}
	if err := os.Remove(root + "/etc/default/grub.d/60-bad.cfg"); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(root + "/etc/default/grub")
	writeFiles(t, root, map[string]string{"/etc/default/grub": "false\n" + string(good)})
	res, _ = runReadScript(t, root, "0")
	if res.ExitCode == 0 || !strings.Contains(string(res.Stderr), "/etc/default/grub failed, as it would") {
		t.Errorf("failing /etc/default/grub: %+v", res)
	}
	writeFiles(t, root, map[string]string{"/etc/default/grub": string(good)})

	// Without a kernel in /boot, grub.cfg has no line that counts.
	if err := os.Remove(root + "/boot/vmlinuz-6.12"); err != nil {
		t.Fatal(err)
	}
	res, _ = runReadScript(t, root, "0")
	if h, _ := parse(string(res.Stdout)); !h.Configured[len(h.Configured)-1].Missing {
		t.Errorf("no kernel: %+v", h.Configured)
	}

	// A link is reported.
	if err := os.Rename(root+"/etc/default/grub", root+"/etc/default/grub.real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root+"/etc/default/grub.real", root+"/etc/default/grub"); err != nil {
		t.Fatal(err)
	}
	res, _ = runReadScript(t, root, "0")
	if h, err := parse(string(res.Stdout)); err != nil || !h.DefaultLink {
		t.Errorf("link: %+v, %v", h, err)
	}
}

// A host with no boot entries isn't in sync, however its other lines read.
func TestRedHatNoEntriesNotInSync(t *testing.T) {
	h := rockyHost()
	h.entries = nil
	h.kernelLine = ptr("root=UUID=1 ro quiet systemd.unified_cgroup_hierarchy=1")
	h.grub = ptr("GRUB_CMDLINE_LINUX=\"\"\n")
	if got, err := Read(ctx, h); err != nil || got.InSync(cgroups) {
		t.Errorf("read %+v, %v", got, err)
	}
}

// grubby makes a missing /etc/kernel/cmdline from the last entry, which
// is what it's compared with.
func TestRedHatNewKernelCmdlineFromTheLastEntry(t *testing.T) {
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro rhgb", "root=UUID=2 ro rhgb debug"}
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	if *h.kernelLine != "root=UUID=2 ro debug quiet systemd.unified_cgroup_hierarchy=1" {
		t.Errorf("/etc/kernel/cmdline = %q", *h.kernelLine)
	}
}

// Emptying GRUB_CMDLINE_LINUX leaves no line to read back, which is right.
func TestRedHatEmptiesGrubCmdline(t *testing.T) {
	for _, c := range []struct {
		grub string
		s    Spec
	}{
		{"GRUB_CMDLINE_LINUX=\"rhgb\"\n", Spec{Remove: []string{"rhgb"}}},
		{"GRUB_CMDLINE_LINUX=\"intel-iommu=off\"\n", Spec{Remove: []string{"intel_iommu"}}},
	} {
		h := rockyHost()
		h.entries = []string{"root=UUID=1 ro rhgb intel-iommu=off"}
		h.grub = &c.grub
		if _, err := Apply(ctx, h, c.s); err != nil {
			t.Errorf("%q: %v", c.grub, err)
		}
		if !strings.Contains(*h.grub, `GRUB_CMDLINE_LINUX=""`) {
			t.Errorf("%q: left %q", c.grub, *h.grub)
		}
	}
}

// grubby's sed runs over the whole line, where a . in a name matches = or
// a space too. The scan's repros.
func TestRedHatDotMatchesAcrossArguments(t *testing.T) {
	for _, c := range []struct {
		entry, want string
		s           Spec
	}{
		{"root=UUID=1 ro a=b", `"a=b"`, Spec{Remove: []string{"a.b"}}},
		{"root=UUID=1 ro rd rhgb", `"rd rhgb"`, Spec{Remove: []string{"rd.rhgb"}}},
		{"root=UUID=1 ro a=b=c", `"a=b=c"`, Spec{Args: map[string]string{"a.b": "1"}}},
		// After a.b goes, a later run would take aXb=1 too.
		{"root=UUID=1 ro a.b aXb=1", `"aXb=1"`, Spec{Remove: []string{"a.b"}}},
	} {
		h := rockyHost()
		h.entries = []string{c.entry}
		_, err := Apply(ctx, h, c.s)
		if err == nil || !strings.Contains(err.Error(), c.want+", which grubby would take") {
			t.Errorf("%q: got %v", c.entry, err)
		}
		if ranGrubby(h) {
			t.Errorf("%q: grubby ran", c.entry)
		}
	}
}

// grubby writes GRUB_CMDLINE_LINUX back in double quotes, so what single
// quotes kept literal would run on the next read. Boot entries keep them.
func TestRedHatQuotesInGrubCmdline(t *testing.T) {
	for _, g := range []string{
		"GRUB_CMDLINE_LINUX='rhgb x=$(touch /tmp/pwn-sub)'\n",
		"GRUB_CMDLINE_LINUX='rhgb x=`id`'\n",
		"GRUB_CMDLINE_LINUX='rhgb home=$HOME'\n",
		"GRUB_CMDLINE_LINUX='rhgb dyndbg=\"file\"'\n",
	} {
		h := rockyHost()
		h.grub = ptr(g)
		_, err := Apply(ctx, h, Spec{Args: map[string]string{"quiet": ""}})
		if err == nil || !strings.Contains(err.Error(), "inside double quotes") {
			t.Errorf("%q: got %v", g, err)
		}
		if ranGrubby(h) {
			t.Errorf("%q: grubby ran", g)
		}
	}
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro rhgb $tuned_params"}
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Errorf("$tuned_params in an entry: %v", err)
	}
}

// When grubby fails, or changes what the step doesn't own, the files it
// can change are put back.
func TestRedHatRestores(t *testing.T) {
	for _, name := range []string{"fails", "mangles"} {
		h := rockyHost()
		if name == "fails" {
			h.grubbyFail = true
		} else {
			h.mangle = func(t string) string { return strings.ReplaceAll(t, "ro", "rw") }
		}
		was := slices.Clone(h.entries)
		wasGrub := *h.grub
		_, err := Apply(ctx, h, cgroups)
		if err == nil || !strings.Contains(err.Error(), "back as they were") || !h.restored {
			t.Errorf("%s: got %v", name, err)
		}
		if !slices.Equal(h.entries, was) || *h.grub != wasGrub || h.kernelLine != nil {
			t.Errorf("%s: left %q, %q, %v", name, h.entries, *h.grub, h.kernelLine)
		}
	}
	h := rockyHost()
	if _, err := Apply(ctx, h, cgroups); err != nil || h.restored {
		t.Errorf("a good run: %v, restored %v", err, h.restored)
	}
}

// grubby's sed eats the space before a second copy of a name, so the copy
// next to it survives a run; grubby runs again until it's gone.
func TestRedHatAdjacentCopies(t *testing.T) {
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro rhgb rhgb rhgb"}
	if _, err := Apply(ctx, h, Spec{Remove: []string{"rhgb"}}); err != nil {
		t.Fatal(err)
	}
	if h.entries[0] != "ro root=UUID=1" && h.entries[0] != "root=UUID=1 ro" {
		t.Errorf("entry %q", h.entries[0])
	}
}

// A spelling with a leading - is never passed to grubby.
func TestRedHatLeadingDash(t *testing.T) {
	h := rockyHost()
	h.entries = []string{"root=UUID=1 ro -x"}
	_, err := Apply(ctx, h, Spec{Remove: []string{"_x"}})
	if strings.Contains(grubbyCmd(h), "-x") || err == nil {
		t.Errorf("ran %q: %v", grubbyCmd(h), err)
	}
}

// A link that appears after the read is caught by the write itself.
func TestDebianLinkBeforeWrite(t *testing.T) {
	h := debianHost()
	was := *h.grub
	h.linkOnWrite = true
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || *h.grub != was {
		t.Errorf("got %v, file %q", err, *h.grub)
	}
}

// The snapshot copies regular boot files, not links, and notes a missing
// /etc/kernel/cmdline; the restore puts them back, removes a cmdline
// grubby made and the copies, and fails, keeping them, when a copy
// can't go back. Run through sh in a temp dir.
func TestSnapshotAndRestoreThroughTheShell(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"/boot/loader/entries/a.conf": "options ro rhgb\n",
		"/boot/loader/entries/b.conf": "options ro quiet\n",
		"/etc/default/grub":           "GRUB_CMDLINE_LINUX=\"rhgb\"\n",
		"/boot/grub2/grubenv":         "# GRUB Environment Block\n",
	}
	writeFiles(t, root, files)
	if err := os.MkdirAll(root+"/var/tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root+"/etc/default/grub", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.conf", root+"/boot/loader/entries/c.conf"); err != nil {
		t.Fatal(err)
	}
	res, _ := runScript(t, root, snapshotScript)
	dir := strings.TrimSpace(string(res.Stdout))
	if res.ExitCode != 0 || !strings.HasPrefix(dir, root+"/var/tmp/conn3x-kernel-args.") {
		t.Fatalf("snapshot: %+v", res)
	}
	for p := range files {
		// The snapshot keeps each file's full path, here under root.
		if _, err := os.Stat(dir + "/files" + root + p); err != nil {
			t.Errorf("%s wasn't copied: %v", p, err)
		}
	}
	if _, err := os.Lstat(dir + "/files" + root + "/boot/loader/entries/c.conf"); err == nil {
		t.Error("the link was copied")
	}
	if _, err := os.Stat(dir + "/no-kernel-cmdline"); err != nil {
		t.Error("the missing /etc/kernel/cmdline isn't noted")
	}

	// What grubby would do, then the restore.
	writeFiles(t, root, map[string]string{"/boot/loader/entries/a.conf": "options rw\n", "/etc/default/grub": "GRUB_CMDLINE_LINUX=\"\"\n", "/etc/kernel/cmdline": "rw\n"})
	restore := fmt.Sprintf(restoreScript, ssh.Quote(dir))
	if res, _ := runScript(t, root, restore); res.ExitCode != 0 {
		t.Fatalf("restore: %+v", res)
	}
	for p, c := range files {
		if got, _ := os.ReadFile(root + p); string(got) != c {
			t.Errorf("%s = %q after the restore", p, got)
		}
	}
	if st, _ := os.Stat(root + "/etc/default/grub"); st.Mode().Perm() != 0o600 {
		t.Errorf("/etc/default/grub is %v", st.Mode())
	}
	if _, err := os.Stat(root + "/etc/kernel/cmdline"); err == nil {
		t.Error("the cmdline grubby made is still there")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the copies are still there")
	}

	// A copy that can't go back fails the restore, and the copies stay.
	res, _ = runScript(t, root, snapshotScript)
	dir = strings.TrimSpace(string(res.Stdout))
	if err := os.RemoveAll(root + "/boot/loader/entries"); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, root, map[string]string{"/boot/loader/entries": "not a directory"})
	restore = fmt.Sprintf(restoreScript, ssh.Quote(dir))
	if res, _ := runScript(t, root, restore); res.ExitCode == 0 {
		t.Error("a failed copy passed")
	}
	if _, err := os.Stat(dir + "/files" + root + "/etc/default/grub"); err != nil {
		t.Errorf("the copies went: %v", err)
	}

	// A snapshot that fails part-way leaves nothing behind.
	if err := os.RemoveAll(root + "/var/tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root+"/var/tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if res, _ := runScript(t, root, strings.Replace(snapshotScript, `cp -p -- "$f" "$b/files$f"`, "false", 1)); res.ExitCode == 0 {
		t.Error("a failing snapshot passed")
	}
	if left, _ := filepath.Glob(root + "/var/tmp/*"); len(left) != 0 {
		t.Errorf("left %q", left)
	}
}

// A snapshot that prints anything but its own kind of path stops the
// apply before grubby.
func TestRedHatSnapshotPath(t *testing.T) {
	h := rockyHost()
	h.snapPath = "/etc"
	if _, err := Apply(ctx, h, cgroups); err == nil || ranGrubby(h) {
		t.Errorf("got %v", err)
	}
}

// grubby's sed -i replaces a link with a file.
func TestRedHatLinksRefused(t *testing.T) {
	for _, l := range []string{"/boot/loader/entries/x.conf", "/etc/kernel/cmdline", "/boot/grub2/grubenv"} {
		h := rockyHost()
		h.links = []string{l}
		if _, err := Apply(ctx, h, cgroups); err == nil || !strings.Contains(err.Error(), l+" is a symbolic link") || ranGrubby(h) {
			t.Errorf("%s: %v", l, err)
		}
	}
}

// The matcher sees each line as grubby does: root= where it stands, and
// one byte to a dot.
func TestRedHatMatcherAsGrubbySeesIt(t *testing.T) {
	for _, c := range []struct {
		entry string
		s     Spec
	}{
		{"ro rd root=/dev/vda1 rhgb", Spec{Remove: []string{"rd.root"}}},
		{"root=UUID=1 ro aéb=1", Spec{Remove: []string{"a..b"}}},
		// a is the step's, but a.b would take b with it.
		{"root=UUID=1 ro a b", Spec{Remove: []string{"a", "a.b"}}},
	} {
		h := rockyHost()
		h.entries = []string{c.entry}
		if _, err := Apply(ctx, h, c.s); err == nil || !strings.Contains(err.Error(), "which grubby would take") || ranGrubby(h) {
			t.Errorf("%q: %v", c.entry, err)
		}
	}
}

// A host with no entries fails the apply, whatever else it holds.
func TestRedHatNoEntriesApply(t *testing.T) {
	h := rockyHost()
	h.entries = nil
	h.kernelLine = ptr("root=UUID=1 ro quiet systemd.unified_cgroup_hierarchy=1")
	h.grub = ptr("GRUB_CMDLINE_LINUX=\"\"\n")
	if _, err := Apply(ctx, h, cgroups); err == nil || !strings.Contains(err.Error(), "no boot entries") {
		t.Errorf("got %v", err)
	}
}

// The images 10_linux lists, and only those on this host, count; an
// unversioned vmlinuz alone says why it doesn't.
func TestDebianKernelImagesThroughTheShell(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/os-release":      "ID=debian\n",
		"/proc/cmdline":        "ro\n",
		"/etc/default/grub":    "GRUB_CMDLINE_LINUX=\"quiet\"\n",
		"/boot/vmlinux-6.1":    "",
		"/boot/kernel-genkern": "",
		"/vmlinuz-6.2":         "",
		"/boot/grub/grub.cfg": "\tlinux\t/boot/vmlinux-6.1 ro quiet\n\tlinuxefi\t/boot/kernel-genkern ro quiet\n\tlinux\t/vmlinuz-6.2 ro quiet\n" +
			"\tlinux\t/boot/vmlinuz-9.9 ro\n\tlinux\t/boot/memtest86+x64.efi\n",
	})
	res, _ := runReadScript(t, root, "0")
	h, err := parse(string(res.Stdout))
	if err != nil {
		t.Fatal(err)
	}
	var where []string
	for _, l := range h.Configured[2:] {
		where = append(where, l.Where)
	}
	want := []string{"the linux line on line 1 of /boot/grub/grub.cfg", "the linuxefi line on line 2 of /boot/grub/grub.cfg", "the linux line on line 3 of /boot/grub/grub.cfg"}
	if !slices.Equal(where, want) || !h.InSync(Spec{Args: map[string]string{"quiet": ""}}) {
		t.Errorf("lines %q", where)
	}

	for _, k := range []string{"/boot/vmlinux-6.1", "/boot/kernel-genkern", "/vmlinuz-6.2"} {
		if err := os.Remove(root + k); err != nil {
			t.Fatal(err)
		}
	}
	writeFiles(t, root, map[string]string{"/boot/vmlinuz": ""})
	res, _ = runReadScript(t, root, "0")
	h, _ = parse(string(res.Stdout))
	if l := h.Configured[len(h.Configured)-1]; !l.Missing || !strings.Contains(l.Where, "only an unversioned vmlinuz") {
		t.Errorf("unversioned: %+v", h.Configured)
	}
}

func ubuntuHost(linux string) *fakeHost {
	h := debianHost()
	h.id = "ubuntu"
	h.grub = ptr("GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"" + linux + "\"\n")
	h.grubCfg = nil
	return h
}

// Ubuntu's recovery entries add nomodeset after GRUB_CMDLINE_LINUX_RECOVERY,
// so a removed name may stay there; the owned ones still have to be on
// them, since 10_linux copies GRUB_CMDLINE_LINUX in.
func TestUbuntuRecoveryEntries(t *testing.T) {
	h := ubuntuHost("nomodeset console=tty0")
	if _, err := Apply(ctx, h, Spec{Remove: []string{"nomodeset"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(*h.grub, `GRUB_CMDLINE_LINUX="console=tty0"`) || !strings.Contains(h.grubCfg[3], "single nomodeset") {
		t.Errorf("file %q, cfg %q", *h.grub, h.grubCfg)
	}

	// on_remove = "delete" of a step that owned nomodeset removes it the
	// same way.
	h = ubuntuHost("console=tty0")
	if _, err := Apply(ctx, h, Spec{Args: map[string]string{"nomodeset": ""}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(ctx, h, Spec{Remove: []string{"nomodeset"}}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, _ := Read(ctx, h); !got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Errorf("not in sync after delete: %+v", got.Configured)
	}

	// A recovery line without an owned argument isn't in sync, and a
	// normal line holding a removed one isn't either.
	h = ubuntuHost("quiet")
	h.grubCfg = []string{
		"menuentry 'Ubuntu' $menuentry_id_option 'gnulinux-simple-2b' {",
		"\tlinux\t/boot/vmlinuz-6.12 ro quiet",
		"\tmenuentry 'Ubuntu (recovery mode)' $menuentry_id_option 'gnulinux-6.12-recovery-2b' {",
		"\t\tlinux\t/boot/vmlinuz-6.12 ro single nomodeset",
	}
	if got, _ := Read(ctx, h); got.InSync(Spec{Args: map[string]string{"quiet": ""}}) {
		t.Error("a recovery line without quiet is in sync")
	}
	h.grubCfg[1] = "\tlinux\t/boot/vmlinuz-6.12 ro quiet nomodeset"
	h.grubCfg[3] = "\t\tlinux\t/boot/vmlinuz-6.12 ro single nomodeset quiet"
	if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Error("a normal line with nomodeset is in sync")
	}
	// The recovery mark is the menuentry id, not the title or the text.
	h.grubCfg[1] = "\tlinux\t/boot/vmlinuz-6.12 ro quiet"
	h.grubCfg[2] = "\tmenuentry 'Ubuntu (recovery mode)' $menuentry_id_option 'gnulinux-6.12-advanced-2b' {"
	if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Error("an advanced entry with nomodeset is in sync")
	}
	// A kernel version containing -recovery- makes an advanced entry whose
	// id also holds -recovery-, so -advanced- after it must not mark recovery.
	h.grubCfg[2] = "\tmenuentry 'Ubuntu, with Linux 6.12-recovery-x' $menuentry_id_option 'gnulinux-6.12-recovery-x-advanced-2b' {"
	if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Error("an advanced entry for a -recovery- kernel with nomodeset is in sync")
	}
	h.grubCfg[2] = "\tmenuentry 'Ubuntu, with Linux 6.12-recovery' $menuentry_id_option 'gnulinux-6.12-recovery-advanced-2b' {"
	if got, _ := Read(ctx, h); got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Error("an advanced entry for a -recovery kernel with nomodeset is in sync")
	}
	// The recovery entry for that same kernel is still recognized.
	h.grubCfg[2] = "\tmenuentry 'Ubuntu, with Linux 6.12-recovery-x (recovery mode)' $menuentry_id_option 'gnulinux-6.12-recovery-x-recovery-2b' {"
	if got, _ := Read(ctx, h); !got.InSync(Spec{Remove: []string{"nomodeset"}}) {
		t.Error("a recovery entry for a -recovery- kernel is not recognized")
	}
}

// The kernel hands everything after a bare -- to init.
func TestDoubleDashRefused(t *testing.T) {
	d := debianHost()
	d.grub = ptr("GRUB_CMDLINE_LINUX=\"quiet -- single\"\n")
	r := rockyHost()
	r.entries = []string{"root=UUID=1 ro quiet -- single"}
	// Everything else in sync, so only the -- keeps it out.
	r.kernelLine = ptr("root=UUID=1 ro quiet -- single")
	r.grub = ptr("GRUB_CMDLINE_LINUX=\"\"\n")
	for _, h := range []*fakeHost{d, r} {
		was := *h.grub
		got, err := Read(ctx, h)
		if err != nil || got.InSync(Spec{Args: map[string]string{"quiet": ""}}) {
			t.Errorf("%s: in sync: %v", h.id, err)
		}
		_, err = Apply(ctx, h, Spec{Args: map[string]string{"iommu": "pt"}})
		if err == nil || !strings.Contains(err.Error(), "holds a bare --") {
			t.Errorf("%s: got %v", h.id, err)
		}
		if *h.grub != was || ranGrubby(h) || len(h.cmds) != 2 {
			t.Errorf("%s: ran %q", h.id, h.cmds)
		}
	}
}
