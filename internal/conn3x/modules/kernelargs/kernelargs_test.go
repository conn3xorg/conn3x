// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package kernelargs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var ctx = context.Background()

// fakeHost answers the read script from its fields, runs grubby on its
// entries the way grubby does, and takes a file write as the new
// /etc/default/grub. Every script is kept.
type fakeHost struct {
	id         string
	nonRoot    bool
	noGrubby   bool
	proc       string
	entries    []string // each entry's args, root= included
	kernelLine *string
	grub       *string // /etc/default/grub
	dropIn     string  // a GRUB_CMDLINE_LINUX a grub.d file sets
	mkconfig   string
	mkFails    bool
	grubbyNoop bool // grubby that exits 0 and changes nothing
	cmds       []string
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
	case strings.Contains(cmd, "grubby --update-kernel=ALL"):
		if f.grubbyNoop {
			return ssh.Result{}, nil
		}
		var s Spec
		s.Args = map[string]string{}
		for _, m := range quoted.FindAllStringSubmatch(cmd, -1) {
			for _, a := range strings.Fields(m[2]) {
				if m[1] == "args" {
					k, v, _ := strings.Cut(a, "=")
					s.Args[k] = v
				} else {
					s.Remove = append(s.Remove, a)
				}
			}
		}
		for i, e := range f.entries {
			f.entries[i] = strings.Join(s.Update(strings.Fields(e)), " ")
		}
		if f.kernelLine == nil {
			l := f.entries[len(f.entries)-1]
			f.kernelLine = &l
		}
		l := strings.Join(s.Update(strings.Fields(*f.kernelLine)), " ")
		f.kernelLine = &l
		if f.grub != nil && f.effective() != "" {
			g, err := EditDefaultGrub(*f.grub, s)
			if err != nil {
				return ssh.Result{}, err
			}
			f.grub = &g
		}
		return ssh.Result{}, nil
	case strings.Contains(cmd, `cat > "$tmp"`):
		g := string(stdin)
		f.grub = &g
		return ssh.Result{}, nil
	case strings.HasPrefix(cmd, "set -e\nupdate-grub") || strings.HasPrefix(cmd, "set -e\ngrub-mkconfig"):
		if f.mkFails {
			return ssh.Result{Stderr: []byte("grub-probe: error: failed to get canonical path of `overlay'."), ExitCode: 1}, nil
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

func (f *fakeHost) read() string {
	var b strings.Builder
	fmt.Fprintf(&b, "f %s\np %s\n", f.family(), f.proc)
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
		if f.kernelLine != nil {
			fmt.Fprintf(&b, "k %s\n", *f.kernelLine)
		}
	}
	if f.grub != nil {
		fmt.Fprintf(&b, "d %s\n", f.effective())
	}
	if f.mkconfig != "" {
		fmt.Fprintf(&b, "m %s\n", f.mkconfig)
	}
	return b.String()
}

// effective is GRUB_CMDLINE_LINUX as sh sources it.
func (f *fakeHost) effective() string {
	if f.dropIn != "" {
		return f.dropIn
	}
	out, err := exec.Command("sh", "-c", `eval "$1" >/dev/null 2>&1; printf %s "$GRUB_CMDLINE_LINUX"`, "sh", *f.grub).Output()
	if err != nil {
		panic(err)
	}
	return string(out)
}

func ptr(s string) *string { return &s }

var cgroups = Spec{Args: map[string]string{"systemd.unified_cgroup_hierarchy": "1", "quiet": ""}, Remove: []string{"rhgb"}}

func TestValidate(t *testing.T) {
	for _, good := range []Spec{
		cgroups,
		{Remove: []string{"quiet"}},
		{Args: map[string]string{"console": "ttyS0,115200n8", "crashkernel": "1G-4G:192M,4G-64G:256M", "root": "/dev/mapper/rl-root", "resume": "UUID=0a1b", "8250.nr_uarts": "4", "video": "1920x1080@60", "isolcpus": "nohz,domain,2-7"}},
	} {
		if err := good.Validate(); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	for name, bad := range map[string]Spec{
		"nothing":        {},
		"both":           {Args: map[string]string{"quiet": ""}, Remove: []string{"quiet"}},
		"empty name":     {Args: map[string]string{"": "1"}},
		"option":         {Args: map[string]string{"-c": "/etc/passwd"}},
		"dot first":      {Remove: []string{".x"}},
		"name with =":    {Remove: []string{"a=b"}},
		"name with ;":    {Remove: []string{"quiet;reboot"}},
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
	// An owned name keeps one value, as grubby leaves it.
	c := Spec{Args: map[string]string{"console": "ttyS1"}}
	if got := c.Update(line); !slices.Equal(got, strings.Fields("ro rhgb console=ttyS1 quiet systemd.unified_cgroup_hierarchy=0 crashkernel=auto")) {
		t.Errorf("Update = %q", got)
	}
	if c.Satisfied(strings.Fields("console=ttyS1 console=tty0")) {
		t.Error("a second console value is satisfied")
	}
	if !(Spec{Args: map[string]string{"quiet": ""}}).Satisfied([]string{"quiet"}) || (Spec{Args: map[string]string{"quiet": ""}}).Satisfied([]string{"quiet=1"}) {
		t.Error("a bare flag matches only itself")
	}
	if got := cgroups.Update(nil); !slices.Equal(got, []string{"quiet", "systemd.unified_cgroup_hierarchy=1"}) {
		t.Errorf("Update(nil) = %q", got)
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
	grubby := h.cmds[2]
	if !strings.Contains(grubby, `grubby --update-kernel=ALL '--args=quiet systemd.unified_cgroup_hierarchy=1' '--remove-args=rhgb' >/dev/null`) {
		t.Errorf("grubby ran as:\n%s", grubby)
	}
	if *h.kernelLine != "root=UUID=1f1c ro quiet systemd.unified_cgroup_hierarchy=1" {
		t.Errorf("/etc/kernel/cmdline = %q", *h.kernelLine)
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
	if err == nil || !strings.Contains(err.Error(), "boot entry 0") || !strings.Contains(err.Error(), "grubby reported success") {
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
		grub:     ptr("# If you change this file, run 'update-grub'\nGRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\nGRUB_CMDLINE_LINUX=\"rhgb console=ttyS0\"  # serial\n"),
	}
}

func TestDebianApply(t *testing.T) {
	h := debianHost()
	got, err := Read(ctx, h)
	if err != nil || got.Family != Debian || got.InSync(cgroups) {
		t.Fatalf("read %+v, %v", got, err)
	}
	if _, err := Apply(ctx, h, cgroups); err != nil {
		t.Fatal(err)
	}
	want := "# If you change this file, run 'update-grub'\nGRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\nGRUB_CMDLINE_LINUX=\"console=ttyS0 quiet systemd.unified_cgroup_hierarchy=1\"  # serial\n"
	if *h.grub != want {
		t.Errorf("/etc/default/grub =\n%s\nwant\n%s", *h.grub, want)
	}
	if last := h.cmds[len(h.cmds)-2]; last != "set -e\nupdate-grub >/dev/null\n" {
		t.Errorf("update-grub ran as %q", last)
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
	h.dropIn = "console=ttyS0"
	_, err := Apply(ctx, h, cgroups)
	if err == nil || !strings.Contains(err.Error(), "/etc/default/grub.d") {
		t.Errorf("got %v", err)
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
		got, err := EditDefaultGrub(in, s)
		if err != nil || got != want {
			t.Errorf("%q:\n got %q, %v\nwant %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		`GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX quiet"`,
		"GRUB_CMDLINE_LINUX=\"`cat /etc/x`\"",
		`GRUB_CMDLINE_LINUX="a \"b\""`,
		`GRUB_CMDLINE_LINUX='a "b"'`,
		`GRUB_CMDLINE_LINUX='$x'`,
		`GRUB_CMDLINE_LINUX="a`,
		`GRUB_CMDLINE_LINUX=a b`,
		`GRUB_CMDLINE_LINUX="a" ; reboot`,
		`GRUB_CMDLINE_LINUX=$(cat /x)`,
		`GRUB_CMDLINE_LINUX=a\`,
	} {
		if got, err := EditDefaultGrub(bad+"\n", s); err == nil {
			t.Errorf("%s: rewrote it to %q", bad, got)
		}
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
	out, err := EditDefaultGrub(in, s)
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
	line := h.cmds[1][strings.LastIndex(h.cmds[1], "grubby --update-kernel=ALL"):]
	if line != "grubby --update-kernel=ALL '--args=a=1 b.c-d=x,y:z/w' '--remove-args=rhgb quiet' >/dev/null\n" {
		t.Errorf("grubby line %q", line)
	}
}
