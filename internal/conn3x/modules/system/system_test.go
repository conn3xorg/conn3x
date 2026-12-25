// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

func TestSysctl(t *testing.T) {
	s := Sysctl{Key: "net.ipv4.ip_local_port_range", Value: "1024   65000"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := s.Path(); got != "/etc/sysctl.d/90-conn3x-net.ipv4.ip_local_port_range.conf" {
		t.Fatalf("path = %s", got)
	}
	if got := s.Content(); got != "# Managed by Conn3x.\nnet.ipv4.ip_local_port_range = 1024 65000\n" {
		t.Fatalf("content = %q", got)
	}
	// sysctl -n separates multi-value settings with tabs.
	if !s.Matches("1024\t65000\n") || s.Matches("32768\t60999\n") {
		t.Fatal("Matches compares the wrong thing")
	}
	if got := (Sysctl{Key: "net.ipv4.conf.eth0/100.rp_filter", Value: "1"}).Path(); strings.Count(got, "/") != 3 {
		t.Fatalf("a / in the key leaked into the file name: %s", got)
	}
	for _, bad := range []Sysctl{
		{Key: "", Value: "1"},
		{Key: "ip_forward", Value: "1"},
		{Key: "net.ipv4.ip_forward; reboot", Value: "1"},
		{Key: "net/../../etc", Value: "1"},
		{Key: "net.ipv4.ip_forward", Value: ""},
		{Key: "net.ipv4.ip_forward", Value: "1\nkernel.panic = 1"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestValidateHostname(t *testing.T) {
	for _, ok := range []string{"web1", "web-1.example.com", "a", strings.Repeat("a", 63)} {
		if err := ValidateHostname(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-web", "web-", "web_1", "web 1", "web..example", strings.Repeat("a", 64), strings.Repeat("a.", 33)} {
		if ValidateHostname(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTimezone(t *testing.T) {
	for _, ok := range []string{"UTC", "Europe/Dublin", "America/Argentina/Buenos_Aires", "Etc/GMT+5"} {
		if err := ValidateTimezone(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../etc/passwd", "Europe/../../etc", "/UTC", "Europe/", "Europe Dublin"} {
		if ValidateTimezone(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for link, want := range map[string]string{
		"/usr/share/zoneinfo/Europe/Dublin\n": "Europe/Dublin",
		"../usr/share/zoneinfo/Etc/UTC\n":     "Etc/UTC",
		"":                                    "",
	} {
		if got := zoneFromLink(link); got != want {
			t.Errorf("zoneFromLink(%q) = %q, want %q", link, got, want)
		}
	}
}

func TestSysctlKeyIsNotAFlag(t *testing.T) {
	if (Sysctl{Key: "-p/etc/shadow", Value: "1"}).Validate() == nil {
		t.Fatal("accepted a key that sysctl reads as a flag")
	}
}

// sysctlHost answers sysctl -n with live and every other command with
// success, as Ubuntu 24.04 does when the kernel refuses a key.
type sysctlHost struct {
	live string
	ran  []string
}

func (h *sysctlHost) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	h.ran = append(h.ran, cmd)
	if strings.HasPrefix(cmd, "sysctl -n ") {
		return ssh.Result{Stdout: []byte(h.live)}, nil
	}
	return ssh.Result{}, nil
}

func TestApplySysctlChecksTheKernelTookTheValue(t *testing.T) {
	s := Sysctl{Key: "net.ipv4.ip_local_port_range", Value: "20000 60999"}
	h := &sysctlHost{live: "32768\t60999\n"}
	err := ApplySysctl(context.Background(), h, s)
	if err == nil || !strings.Contains(err.Error(), `kept "32768 60999"`) {
		t.Fatalf("apply = %v, want it to fail and name the value the kernel kept", err)
	}

	// sysctl -n separates multi-value settings with tabs.
	h = &sysctlHost{live: "20000\t60999\n"}
	if err := ApplySysctl(context.Background(), h, s); err != nil {
		t.Fatal(err)
	}
	if last := h.ran[len(h.ran)-1]; !strings.HasPrefix(last, "sysctl -n ") || !strings.HasPrefix(h.ran[len(h.ran)-2], "sysctl -p ") {
		t.Fatalf("want sysctl -p, then the read-back, last; ran %q", h.ran)
	}
}

func TestLocale(t *testing.T) {
	for _, ok := range []string{"C", "C.UTF-8", "POSIX", "en_US.UTF-8", "en_GB.utf8", "de_DE", "sr_RS@latin", "ast_ES.UTF-8"} {
		if err := ValidateLocale(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "en US", "en_US.UTF-8;rm -rf /", "../etc", "LANG=en_US"} {
		if ValidateLocale(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// locale -a spells the same locale differently from LANG.
	for a, b := range map[string]string{"en_US.UTF-8": "en_US.utf8", "C.UTF-8": "C.utf8", "de_DE": "de_DE"} {
		if NormalizeLocale(a) != NormalizeLocale(b) {
			t.Errorf("%q and %q should match", a, b)
		}
	}
	if NormalizeLocale("en_US.UTF-8") == NormalizeLocale("en_GB.UTF-8") {
		t.Error("different locales matched")
	}
}

func TestReadLocale(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "locale.conf"), []byte("# set by hand\nLANG=\"en_GB.UTF-8\"\nLC_TIME=C\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := langFrom(readFileString(t, filepath.Join(dir, "locale.conf"))); got != "en_GB.UTF-8" {
		t.Fatalf("langFrom = %q", got)
	}
	if got := langFrom("LC_ALL=C\n"); got != "" {
		t.Fatalf("no LANG gives %q", got)
	}
}

func readFileString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestApplyLocaleBuildsOnlyThatLocale guards #2272: a bare locale-gen
// deletes every compiled locale /etc/locale.gen doesn't list.
func TestApplyLocaleBuildsOnlyThatLocale(t *testing.T) {
	h := &localeGenHost{
		locales:    []string{"C", "C.utf8", "POSIX"},
		localeGen:  "/usr/sbin/locale-gen",
		fileExists: true,
	}
	if err := ApplyLocale(context.Background(), h, "sr_RS.UTF-8@latin"); err != nil {
		t.Fatal(err)
	}
	var buildScript string
	for _, cmd := range h.ran {
		if strings.Contains(cmd, "%!") {
			t.Fatalf("format error in script:\n%s", cmd)
		}
		if regexp.MustCompile(`(?m)^\s*locale-gen\b`).MatchString(cmd) {
			t.Fatalf("script still runs locale-gen:\n%s", cmd)
		}
		if strings.Contains(cmd, "localedef -i ") {
			buildScript = cmd
		}
	}
	if buildScript == "" {
		t.Fatalf("no localedef build script ran: %v", h.ran)
	}
	if !strings.Contains(buildScript, "\nwant='sr_RS.UTF-8@latin'\n") {
		t.Fatalf("locale not quoted into the script:\n%s", buildScript)
	}
	if !strings.Contains(buildScript, "charset='UTF-8'") {
		t.Fatalf("charset not quoted into the script:\n%s", buildScript)
	}
	if !strings.Contains(buildScript, `localedef -i "$input" -c -f "$charset" ${alias:+-A "$alias"} "$want"`) {
		t.Fatalf("no localedef for just the one locale:\n%s", buildScript)
	}
	if !strings.Contains(buildScript, "I18NPATH=") || !strings.Contains(buildScript, "/usr/local/share/i18n/locales") {
		t.Fatalf("missing I18NPATH or /usr/local/share/i18n/locales lookup:\n%s", buildScript)
	}
	ranBefore := len(h.ran)
	if ApplyLocale(context.Background(), h, "de_DE.UTF-8'; rm -rf /'") == nil || len(h.ran) != ranBefore {
		t.Fatal("an unsafe locale name reached the host")
	}
}

func TestLocaleListHas(t *testing.T) {
	out := "C\nC.utf8\nPOSIX\nde_DE.utf8\nde_DE.iso88591\nde_DE.utf8@euro\nsr_RS@latin\n"
	for _, want := range []string{
		"C", "C.UTF-8", "C.utf8", "POSIX",
		"de_DE.UTF-8", "de_DE.utf8", "de_DE.UTF8",
		"de_DE.ISO-8859-1", "de_DE.iso88591",
		"de_DE.UTF-8@euro", "sr_RS@latin",
	} {
		if !LocaleListHas(out, want) {
			t.Errorf("LocaleListHas missed %q", want)
		}
	}
	for _, missing := range []string{"en_US.UTF-8", "en_GB.UTF-8", "de_DE", "de_DE@euro", "fr_FR.UTF-8"} {
		if LocaleListHas(out, missing) {
			t.Errorf("LocaleListHas matched missing %q", missing)
		}
	}
}

func TestEditLocaleGen(t *testing.T) {
	const base = "# de_DE.UTF-8 is a German locale\n# de_DE.UTF-8 UTF-8\n# de_DE ISO-8859-1\n# de_DE@euro ISO-8859-15\nen_US.UTF-8 UTF-8\n"

	// Uncommenting finds the real entry, not the prose comment above it.
	got, changed, _ := editLocaleGen(base, "de_DE.UTF-8", false)
	if !changed {
		t.Fatal("expected change uncommenting de_DE.UTF-8")
	}
	want := "# de_DE.UTF-8 is a German locale\nde_DE.UTF-8 UTF-8\n# de_DE ISO-8859-1\n# de_DE@euro ISO-8859-15\nen_US.UTF-8 UTF-8\n"
	if got != want {
		t.Fatalf("uncommented =\n%s\nwant:\n%s", got, want)
	}

	// Normalized spelling (de_DE.utf8) matches the commented canonical line.
	gotNorm, changed, _ := editLocaleGen(base, "de_DE.utf8", false)
	if !changed || gotNorm != want {
		t.Fatalf("normalized uncomment changed=%v got:\n%s", changed, gotNorm)
	}

	// Already enabled is a no-op.
	if gotSame, changed, _ := editLocaleGen(want, "de_DE.UTF-8", false); changed || gotSame != want {
		t.Fatalf("already enabled changed=%v", changed)
	}

	// Explicit codeset matches an entry whose codeset is in column 2.
	gotISOEnable, changed, _ := editLocaleGen(base, "de_DE.ISO-8859-1", false)
	if !changed || !strings.Contains(gotISOEnable, "\nde_DE ISO-8859-1\n") {
		t.Fatalf("ISO-8859-1 uncomment changed=%v got:\n%s", changed, gotISOEnable)
	}
	gotISODisable, changed, matched := editLocaleGen(gotISOEnable, "de_DE.ISO-8859-1", true)
	if !changed || gotISODisable != base {
		t.Fatalf("ISO-8859-1 absent changed=%v got:\n%s", changed, gotISODisable)
	}
	if !slices.Contains(matched, "de_DE") || !slices.Contains(matched, "de_DE.iso88591") {
		t.Fatalf("ISO-8859-1 matched = %v, want de_DE and de_DE.iso88591", matched)
	}

	// Modifier + implicit codeset (de_DE@euro ISO-8859-15) also matches.
	gotEuro, changed, _ := editLocaleGen(base, "de_DE.ISO-8859-15@euro", false)
	if !changed || !strings.Contains(gotEuro, "\nde_DE@euro ISO-8859-15\n") {
		t.Fatalf("euro uncomment changed=%v got:\n%s", changed, gotEuro)
	}
	gotEuroOff, changed, matchedEuro := editLocaleGen(gotEuro, "de_DE.ISO-8859-15@euro", true)
	if !changed || gotEuroOff != base || !slices.Contains(matchedEuro, "de_DE@euro") || !slices.Contains(matchedEuro, "de_DE.iso885915@euro") {
		t.Fatalf("euro absent changed=%v matched=%v got:\n%s", changed, matchedEuro, gotEuroOff)
	}

	// Missing entry is appended with its charset.
	gotAdd, changed, _ := editLocaleGen(base, "fr_FR.UTF-8", false)
	if !changed || !strings.HasSuffix(gotAdd, "fr_FR.UTF-8 UTF-8\n") {
		t.Fatalf("append changed=%v got:\n%s", changed, gotAdd)
	}
	gotISO, changed, _ := editLocaleGen(base, "fr_FR.ISO-8859-1", false)
	if !changed || !strings.HasSuffix(gotISO, "fr_FR.ISO-8859-1 ISO-8859-1\n") {
		t.Fatalf("append ISO changed=%v got:\n%s", changed, gotISO)
	}

	// Absent comments out an active line and leaves already-commented lines alone.
	gotOff, changed, _ := editLocaleGen(want, "de_DE.UTF-8", true)
	if !changed || gotOff != base {
		t.Fatalf("absent changed=%v got:\n%s\nwant:\n%s", changed, gotOff, base)
	}
	if _, changed, _ := editLocaleGen(base, "de_DE.UTF-8", true); changed {
		t.Fatal("absent on already-commented locale should not change")
	}
}

// localeGenHost fakes a host for ApplyLocaleGen and ApplyLocale unit tests.
type localeGenHost struct {
	locales     []string
	archive     []string
	localeDirs  []string
	supportedD  map[string]string // path -> content
	pkgOwners   map[string]string // path -> package name
	localeGen   string            // empty simulates Red Hat (no locale-gen)
	symlink     bool
	fileExists  bool
	fileContent string
	// ignoreGen simulates locale-gen exiting 0 without changing locale -a.
	ignoreGen bool
	ran       []string
}

func (h *localeGenHost) ReadFile(_ context.Context, p string) (modules.FileStat, error) {
	if p != localeGenPath || !h.fileExists {
		return modules.FileStat{}, nil
	}
	return modules.FileStat{
		Exists:  true,
		Regular: true,
		Mode:    0o644,
		Owner:   "root",
		Group:   "root",
		Content: []byte(h.fileContent),
	}, nil
}

func (h *localeGenHost) Run(_ context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	h.ran = append(h.ran, cmd)
	switch {
	case cmd == "locale -a":
		return ssh.Result{Stdout: []byte(strings.Join(h.locales, "\n") + "\n")}, nil
	case strings.Contains(cmd, "command -v locale-gen"):
		if h.symlink {
			return ssh.Result{Stdout: []byte("symlink\n")}, nil
		}
		if h.localeGen == "" {
			return ssh.Result{}, nil
		}
		return ssh.Result{Stdout: []byte(h.localeGen + "\n")}, nil
	case strings.Contains(cmd, "localedef -i "):
		if h.ignoreGen {
			return ssh.Result{}, nil
		}
		for _, line := range strings.Split(cmd, "\n") {
			if raw, ok := strings.CutPrefix(line, "want="); ok {
				name := NormalizeLocale(strings.Trim(raw, "'"))
				if !slices.Contains(h.archive, name) {
					h.archive = append(h.archive, name)
				}
				if !slices.Contains(h.locales, name) {
					h.locales = append(h.locales, name)
				}
			}
		}
		return ssh.Result{}, nil
	case strings.Contains(cmd, supportedDFileMarker):
		var b strings.Builder
		for p, c := range h.supportedD {
			b.WriteString(supportedDFileMarker + p + "\n")
			b.WriteString(c + "\n")
		}
		return ssh.Result{Stdout: []byte(b.String())}, nil
	case strings.Contains(cmd, "dpkg-query -S"):
		for p, pkg := range h.pkgOwners {
			if strings.Contains(cmd, p) {
				return ssh.Result{Stdout: []byte(pkg + ": " + p + "\n")}, nil
			}
		}
		return ssh.Result{}, nil
	case strings.Contains(cmd, "for d in /usr/lib/locale/*"):
		return ssh.Result{Stdout: []byte(strings.Join(h.localeDirs, "\n") + "\n")}, nil
	case strings.Contains(cmd, "localedef --list-archive"):
		return ssh.Result{Stdout: []byte(strings.Join(h.archive, "\n") + "\n")}, nil
	case strings.HasPrefix(cmd, "localedef --delete-from-archive "):
		args := strings.TrimPrefix(cmd, "localedef --delete-from-archive ")
		del := map[string]bool{}
		for _, tok := range strings.Fields(args) {
			del[strings.Trim(tok, "'")] = true
		}
		var keptArchive, keptLocales []string
		for _, e := range h.archive {
			if !del[e] {
				keptArchive = append(keptArchive, e)
			}
		}
		for _, l := range h.locales {
			if !del[l] {
				keptLocales = append(keptLocales, l)
			}
		}
		h.archive = keptArchive
		h.locales = keptLocales
		return ssh.Result{}, nil
	case strings.HasPrefix(cmd, "rm -rf -- "):
		args := strings.TrimPrefix(cmd, "rm -rf -- ")
		del := map[string]bool{}
		for _, tok := range strings.Fields(args) {
			p := strings.Trim(tok, "'")
			del[strings.TrimPrefix(p, "/usr/lib/locale/")] = true
		}
		var keptDirs, keptLocales []string
		for _, d := range h.localeDirs {
			if !del[d] {
				keptDirs = append(keptDirs, d)
			}
		}
		for _, l := range h.locales {
			if !del[l] {
				keptLocales = append(keptLocales, l)
			}
		}
		h.localeDirs = keptDirs
		h.locales = keptLocales
		return ssh.Result{}, nil
	case strings.Contains(cmd, `cat > "$tmp"`):
		h.fileExists = true
		h.fileContent = string(stdin)
		return ssh.Result{}, nil
	case strings.HasPrefix(cmd, "rm -f "):
		h.fileExists = false
		h.fileContent = ""
		return ssh.Result{}, nil
	}
	return ssh.Result{}, nil
}

func TestApplyLocaleGen(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid name rejected before running commands", func(t *testing.T) {
		h := &localeGenHost{}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE;rm -rf /"}); err == nil {
			t.Fatal("accepted invalid locale name")
		}
		if len(h.ran) != 0 {
			t.Fatalf("ran commands for invalid name: %v", h.ran)
		}
	})

	t.Run("already present is a no-op", func(t *testing.T) {
		h := &localeGenHost{locales: []string{"C", "C.utf8", "de_DE.utf8"}}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8"}); err != nil {
			t.Fatal(err)
		}
		if len(h.ran) != 1 {
			t.Fatalf("expected only locale -a, ran: %v", h.ran)
		}
	})

	t.Run("debian builds single locale with localedef and removes only target", func(t *testing.T) {
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX", "en_US.utf8"},
			archive:     []string{"en_US.utf8"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: "# de_DE.UTF-8 UTF-8\n",
		}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8"}); err != nil {
			t.Fatal(err)
		}
		if h.fileContent != "de_DE.UTF-8 UTF-8\n" {
			t.Fatalf("fileContent = %q", h.fileContent)
		}
		if !LocaleListHas(strings.Join(h.locales, "\n"), "de_DE.UTF-8") || !LocaleListHas(strings.Join(h.locales, "\n"), "en_US.UTF-8") {
			t.Fatalf("locales = %v, want both de_DE.utf8 and preserved en_US.utf8", h.locales)
		}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8", Absent: true}); err != nil {
			t.Fatal(err)
		}
		if h.fileContent != "# de_DE.UTF-8 UTF-8\n" {
			t.Fatalf("after absent fileContent = %q", h.fileContent)
		}
		if LocaleListHas(strings.Join(h.locales, "\n"), "de_DE.UTF-8") {
			t.Fatalf("locale still present: %v", h.locales)
		}
		if !LocaleListHas(strings.Join(h.locales, "\n"), "en_US.UTF-8") {
			t.Fatalf("unrelated en_US.utf8 was removed: %v", h.locales)
		}
	})

	t.Run("absent removes ISO-8859-1 entry and both archive names without touching UTF-8", func(t *testing.T) {
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX", "de_DE", "de_DE.iso88591", "de_DE.utf8"},
			archive:     []string{"de_DE", "de_DE.iso88591", "de_DE.utf8"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: "de_DE ISO-8859-1\nde_DE.UTF-8 UTF-8\n",
		}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.ISO-8859-1", Absent: true}); err != nil {
			t.Fatal(err)
		}
		if h.fileContent != "# de_DE ISO-8859-1\nde_DE.UTF-8 UTF-8\n" {
			t.Fatalf("fileContent = %q", h.fileContent)
		}
		if LocaleListHas(strings.Join(h.locales, "\n"), "de_DE.ISO-8859-1") || LocaleListHas(strings.Join(h.locales, "\n"), "de_DE") {
			t.Fatalf("ISO-8859-1 locale still present: %v", h.locales)
		}
		if !LocaleListHas(strings.Join(h.locales, "\n"), "de_DE.UTF-8") {
			t.Fatalf("de_DE.utf8 was removed: %v", h.locales)
		}
	})

	t.Run("absent refuses language-pack locale without editing supported.d", func(t *testing.T) {
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX", "de_AT.utf8", "de_BE.utf8"},
			archive:     []string{"de_AT.utf8", "de_BE.utf8"},
			supportedD:  map[string]string{"/var/lib/locales/supported.d/de": "de_AT.UTF-8 UTF-8\nde_BE.UTF-8 UTF-8\n"},
			pkgOwners:   map[string]string{"/var/lib/locales/supported.d/de": "language-pack-de-base"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: "# de_AT.UTF-8 UTF-8\n",
		}
		// Match normalized spelling (de_AT.utf8 against de_AT.UTF-8 in supported.d).
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_AT.utf8", Absent: true})
		if err == nil || !strings.Contains(err.Error(), "language-pack-de-base") {
			t.Fatalf("err = %v, want language-pack-de-base hint", err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "sed") || strings.Contains(cmd, "delete-from-archive") {
				t.Fatalf("modified host when refusing package-owned locale: %s", cmd)
			}
		}
	})

	t.Run("absent refuses locales-all directory without deleting anything", func(t *testing.T) {
		h := &localeGenHost{
			locales:    []string{"C", "C.utf8", "POSIX", "de_BE.utf8"},
			localeDirs: []string{"C.utf8", "de_BE.utf8"},
			pkgOwners:  map[string]string{"/usr/lib/locale/de_BE.utf8": "locales-all"},
			localeGen:  "/usr/sbin/locale-gen",
			fileExists: true,
		}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_BE.UTF-8", Absent: true})
		if err == nil || !strings.Contains(err.Error(), "locales-all") {
			t.Fatalf("err = %v, want locales-all hint", err)
		}
		if len(h.localeDirs) != 2 {
			t.Fatalf("localeDirs modified: %v", h.localeDirs)
		}
	})

	t.Run("present refuses /etc/locale.gen line with no charset", func(t *testing.T) {
		const orig = "de_DE.UTF-8\n"
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: orig,
		}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8"})
		if err == nil || !strings.Contains(err.Error(), "de_DE.UTF-8") || !strings.Contains(err.Error(), "no charset") {
			t.Fatalf("err = %v, want refusal naming de_DE.UTF-8 with no charset", err)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "localedef -i ") {
				t.Fatalf("ran localedef for line with no charset: %s", cmd)
			}
		}
		if h.fileContent != orig {
			t.Fatalf("/etc/locale.gen modified: %q", h.fileContent)
		}
	})

	t.Run("absent built-in C.UTF-8 fails cleanly even on Red Hat", func(t *testing.T) {
		h := &localeGenHost{locales: []string{"C", "C.utf8", "POSIX"}}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "C.UTF-8", Absent: true})
		if err == nil || !errors.Is(err, ErrBuiltinLocale) || !strings.Contains(err.Error(), "built in") || strings.Contains(err.Error(), "glibc-langpack-C") {
			t.Fatalf("err = %v, want built-in refusal wrapping ErrBuiltinLocale without glibc-langpack-C", err)
		}
	})

	t.Run("absent comments out uncompiled entry in /etc/locale.gen without running localedef", func(t *testing.T) {
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: "de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n",
		}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8", Absent: true}); err != nil {
			t.Fatal(err)
		}
		if h.fileContent != "# de_DE.UTF-8 UTF-8\nen_US.UTF-8 UTF-8\n" {
			t.Fatalf("fileContent = %q", h.fileContent)
		}
		for _, cmd := range h.ran {
			if strings.Contains(cmd, "localedef") {
				t.Fatalf("ran localedef when locale was not compiled: %s", cmd)
			}
		}
	})

	t.Run("absent on missing locale without locale-gen is a no-op", func(t *testing.T) {
		h := &localeGenHost{locales: []string{"C", "C.utf8", "POSIX"}}
		if err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8", Absent: true}); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	})

	t.Run("redhat missing locale names glibc-langpack package and wraps ErrNoLocaleGen", func(t *testing.T) {
		h := &localeGenHost{locales: []string{"C", "C.utf8", "POSIX"}}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8"})
		if err == nil || !strings.Contains(err.Error(), "glibc-langpack-de") || !errors.Is(err, ErrNoLocaleGen) {
			t.Fatalf("err = %v, want glibc-langpack-de hint wrapping ErrNoLocaleGen", err)
		}
	})

	t.Run("redhat absent names glibc-langpack package and wraps ErrNoLocaleGen", func(t *testing.T) {
		h := &localeGenHost{locales: []string{"C", "C.utf8", "de_DE.utf8"}}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8", Absent: true})
		if err == nil || !strings.Contains(err.Error(), "glibc-langpack-de") || !errors.Is(err, ErrNoLocaleGen) {
			t.Fatalf("err = %v, want glibc-langpack-de hint wrapping ErrNoLocaleGen", err)
		}
	})

	t.Run("read-back failure restores /etc/locale.gen", func(t *testing.T) {
		const orig = "# zz_ZZ.UTF-8 UTF-8\n"
		h := &localeGenHost{
			locales:     []string{"C", "C.utf8", "POSIX"},
			localeGen:   "/usr/sbin/locale-gen",
			fileExists:  true,
			fileContent: orig,
			ignoreGen:   true,
		}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "zz_ZZ.UTF-8"})
		if err == nil || !strings.Contains(err.Error(), "still isn't listed") {
			t.Fatalf("err = %v, want read-back failure", err)
		}
		if h.fileContent != orig {
			t.Fatalf("/etc/locale.gen was not restored: %q", h.fileContent)
		}
	})

	t.Run("refuses symlink /etc/locale.gen", func(t *testing.T) {
		h := &localeGenHost{
			locales:   []string{"C", "C.utf8", "POSIX"},
			localeGen: "/usr/sbin/locale-gen",
			symlink:   true,
		}
		err := ApplyLocaleGen(ctx, h, LocaleGen{Name: "de_DE.UTF-8"})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("err = %v, want symbolic link error", err)
		}
	})
}

func TestApplyLocaleRefusesSymlinkLocaleGen(t *testing.T) {
	h := &localeGenHost{
		locales:   []string{"C", "C.utf8", "POSIX"},
		localeGen: "/usr/sbin/locale-gen",
		symlink:   true,
	}
	err := ApplyLocale(context.Background(), h, "de_DE.UTF-8")
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("ApplyLocale err = %v, want symbolic link error", err)
	}
	for _, cmd := range h.ran {
		if strings.Contains(cmd, "update-locale") || strings.Contains(cmd, "localectl") {
			t.Fatalf("ApplyLocale set LANG after refusing symlink: %s", cmd)
		}
	}
}
