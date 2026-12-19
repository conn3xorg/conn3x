// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

var (
	productCode = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Public MSI properties are upper case; this also keeps = and spaces out.
	msiProperty = regexp.MustCompile(`^[A-Z_][A-Z0-9_.]{0,71}$`)
	// What an Uninstall key's msiexec command removes: /X or /I and a product code.
	msiUninstall = regexp.MustCompile(`(?i)^/[ix]\s*(\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\})`)
)

// Package is an MSI or an EXE installer. Present needs SHA256 and one of
// Source, a file already on the host, or URL. Properties and Arguments go on
// the installer's command line, so no secrets.
type Package struct {
	ProductCode        string // an MSI's ProductCode, or the name of an EXE's Uninstall key
	Type               string // "msi" or "exe"; empty reads it from the file's extension
	Absent             bool
	Source             string
	URL                string
	SHA256             string
	Properties         map[string]string // MSI only
	Arguments          []string          // EXE only: its silent switches
	UninstallArguments []string          // EXE only: added to an UninstallString with no QuietUninstallString
	SuccessExitCodes   []int             // nil is [0]; 3010 and 1641 always count, and ask for a reboot
	AllowHTTP          bool              // url may be, or redirect to, plain http
	MaxSizeMB          int               // largest download; 0 is DefaultMaxSizeMB
}

// EXE reports whether the package is an EXE installer: type says so, or the
// file's name ends in .exe.
func (p Package) EXE() bool {
	if p.Type != "" {
		return p.Type == "exe"
	}
	name := p.Source
	if u, err := url.Parse(p.URL); err == nil && p.URL != "" {
		name = u.Path
	}
	return strings.HasSuffix(strings.ToLower(name), ".exe")
}

// key is the Uninstall key's name: a product code in upper case, or an EXE's
// as given.
func (p Package) key() string {
	if p.EXE() {
		return p.ProductCode
	}
	return strings.ToUpper(p.ProductCode)
}

// maxLine leaves room for the program's path in the 32,767 characters
// CreateProcess takes.
const maxLine = 30000

// DefaultMaxSizeMB is the largest download unless max_size_mb says otherwise.
const DefaultMaxSizeMB = 2048

// refusedProperties change what msiexec does rather than what it installs: a
// transform or patch isn't covered by sha256 and can add actions that run as
// SYSTEM, REBOOT=Force overrides /norestart, and the rest turn an install
// into something else.
var refusedProperties = map[string]bool{
	"TRANSFORMS": true, "PATCH": true, "MSIPATCHREMOVE": true, "REBOOT": true, "REMOVE": true,
	"ACTION": true, "REINSTALL": true, "REINSTALLMODE": true,
	// These point Windows Installer at another folder for cabinets and later
	// repairs, which run as SYSTEM from files sha256 never saw.
	"SOURCEDIR": true, "SOURCELIST": true,
}

// Validate checks a package before anything reaches a host.
func (p Package) Validate() error {
	if p.Type != "" && p.Type != "msi" && p.Type != "exe" {
		return fmt.Errorf("type must be \"msi\" or \"exe\", not %q", p.Type)
	}
	exe := p.EXE()
	if exe {
		if err := validKeyName(p.ProductCode); err != nil {
			return err
		}
		if len(p.Properties) > 0 {
			return errors.New("properties are for an MSI; an EXE installer takes arguments")
		}
		if _, err := commandLine("arguments", p.Arguments); err != nil {
			return err
		}
		if _, err := commandLine("uninstall_arguments", p.UninstallArguments); err != nil {
			return err
		}
	} else {
		if !productCode.MatchString(strings.ToUpper(p.ProductCode)) {
			return fmt.Errorf("product_code %q must be a GUID in braces, such as {23170F69-40C1-2702-2409-000001000000}, or set type = \"exe\" for an EXE installer's Uninstall key", p.ProductCode)
		}
		if len(p.Arguments) > 0 || len(p.UninstallArguments) > 0 {
			return errors.New("arguments and uninstall_arguments are for an EXE installer; an MSI takes properties")
		}
	}
	for _, c := range p.SuccessExitCodes {
		if int64(c) != int64(int32(c)) {
			return fmt.Errorf("success_exit_codes has %d, which isn't an exit code Windows reports", c)
		}
	}
	if p.Absent {
		return nil
	}
	if (p.Source == "") == (p.URL == "") {
		return errors.New("set exactly one of source and url")
	}
	if p.Source != "" {
		if _, err := CleanLocalPath("source", p.Source); err != nil {
			return err
		}
	}
	if p.URL != "" {
		if err := validDownloadURL(p.URL, p.AllowHTTP); err != nil {
			return err
		}
	}
	if p.MaxSizeMB < 0 {
		return errors.New("max_size_mb must be positive")
	}
	if !sha256Hex.MatchString(strings.ToLower(p.SHA256)) {
		return errors.New("sha256 must be the package's SHA-256, as 64 hex characters")
	}
	_, err := msiProperties(p.Properties)
	return err
}

// validKeyName checks an EXE's product_code as the name of one key under
// Uninstall: no backslash, which would reach another key, no control
// characters, and no longer than Windows allows a key name.
func validKeyName(name string) error {
	n := 0
	for _, r := range name {
		n += utf16Len(r)
	}
	if n == 0 || n > 255 || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return r == '\\' || unicode.IsControl(r) }) {
		return fmt.Errorf("product_code %q must be the name of the program's Uninstall key, such as 7-Zip: 1 to 255 characters, with no backslash or control characters", name)
	}
	return nil
}

func utf16Len(r rune) int {
	if r >= 0x10000 {
		return 2
	}
	return 1
}

// commandLine joins args the way CommandLineToArgvW and the C runtime split
// them again, so each arrives whole, whatever quotes, backslashes or spaces it
// holds. No shell reads the line: $ ` ; & | and % are only characters. A
// control character, a newline among them, has no safe form and is refused.
func commandLine(attr string, args []string) (string, error) {
	var b strings.Builder
	for i, a := range args {
		if !utf8.ValidString(a) || strings.ContainsFunc(a, unicode.IsControl) {
			return "", fmt.Errorf("%s has a control character, such as a newline, in %q", attr, a)
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		if a != "" && !strings.ContainsAny(a, " \t\"") {
			b.WriteString(a)
			continue
		}
		// Backslashes count only before a quote: doubled there, and at the
		// end, before the closing one.
		b.WriteByte('"')
		n := 0
		for j := 0; j < len(a); j++ {
			switch a[j] {
			case '\\':
				n++
			case '"':
				b.WriteString(strings.Repeat(`\`, n+1))
				n = 0
			default:
				n = 0
			}
			b.WriteByte(a[j])
		}
		b.WriteString(strings.Repeat(`\`, n))
		b.WriteByte('"')
	}
	if b.Len() > maxLine {
		return "", fmt.Errorf("%s is longer than Windows allows a command line", attr)
	}
	return b.String(), nil
}

// uninstallCommand reads the command an EXE's Uninstall key gives for its
// removal: QuietUninstallString as it is, or else UninstallString with extra
// after it. It returns the program and the rest of its line, which run with
// no shell; or, for msiexec, only the product code, for Conn3x's own msiexec.
// Every match is ASCII on s itself: a lowered copy can differ in length, and
// its offsets would cut s in the wrong place.
func uninstallCommand(quiet, uninstall string, extra []string) (program, line, msi string, err error) {
	s := quiet
	if s == "" {
		if len(extra) == 0 {
			return "", "", "", errors.New("its Uninstall key has no QuietUninstallString; set uninstall_arguments to the switches that make its UninstallString silent")
		}
		s = uninstall
	}
	if strings.ContainsFunc(s, unicode.IsControl) {
		return "", "", "", errors.New("its uninstall command has a control character in it")
	}
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", "", "", errors.New("its Uninstall key has no UninstallString")
	case s[0] == '"':
		end := strings.IndexByte(s[1:], '"')
		if end < 0 || (end+2 < len(s) && s[end+2] != ' ' && s[end+2] != '\t') {
			return "", "", "", fmt.Errorf("its uninstall command %q has a quote out of place", short(s))
		}
		program, line = s[1:end+1], s[end+2:]
	case len(s) > 7 && asciiFold(s[:7], "msiexec") && (s[7] == ' ' || s[7] == '/'):
		program, line = "msiexec", s[7:]
	default:
		// Unquoted, the program ends at the first .exe before a space or the
		// end, never at an earlier space: that's how C:\Program.exe runs in
		// place of C:\Program Files\...
		i := 4
		for ; i <= len(s); i++ {
			if asciiFold(s[i-4:i], ".exe") && (i == len(s) || s[i] == ' ' || s[i] == '\t') {
				break
			}
		}
		if i > len(s) {
			return "", "", "", fmt.Errorf("can't tell where the program ends in its uninstall command %q", short(s))
		}
		program, line = s[:i], s[i:]
	}
	line = strings.TrimSpace(line)
	// Windows drops a trailing space or dot, so msiexec.exe. is msiexec.exe.
	if strings.HasSuffix(program, " ") || strings.HasSuffix(program, ".") {
		return "", "", "", fmt.Errorf("its uninstall program %q ends in a space or a dot", short(program))
	}
	if base := program[strings.LastIndexAny(program, `\/`)+1:]; asciiFold(base, "msiexec") || asciiFold(base, "msiexec.exe") {
		m := msiUninstall.FindStringSubmatch(line)
		if m == nil {
			return "", "", "", fmt.Errorf("its uninstall command %q runs msiexec with no /X or /I and product code", short(s))
		}
		return "", "", strings.ToUpper(m[1]), nil
	}
	if ValidatePath("", program) != nil {
		return "", "", "", fmt.Errorf("its uninstall program %q must be an absolute path on a local drive, with none of < > \" | ? *", short(program))
	}
	// Only an .exe starts with no shell: CreateProcess runs a .bat or .cmd
	// through cmd.exe, where & | and % mean something. A : past the drive
	// would name a stream.
	if len(program) < 4 || !asciiFold(program[len(program)-4:], ".exe") || strings.Contains(program[2:], ":") {
		return "", "", "", fmt.Errorf("its uninstall program %q must be an .exe", short(program))
	}
	if quiet == "" {
		more, _ := commandLine("uninstall_arguments", extra)
		line = strings.TrimSpace(line + " " + more)
	}
	return program, line, "", nil
}

// asciiFold reports whether s is lower, an ASCII string, ignoring ASCII
// case only: no other letter, such as the Kelvin sign, matches k.
func asciiFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// short keeps a value from the host short enough to quote in an error.
func short(s string) string {
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return s
}

// validDownloadURL checks a URL a download starts from: https, or http
// with allowHTTP, with a host and nothing a command line could split on.
// Save-Download checks each redirect against the same rule on the host.
func validDownloadURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || !allowHTTP)) || u.Host == "" || strings.ContainsFunc(raw, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
		return fmt.Errorf("url %q must be an https address, or http with allow_http = true", raw)
	}
	return nil
}

// msiProperties renders properties the way msiexec reads them: NAME="value",
// with a quote in a value doubled. msiexec parses its own command line, so
// these are its rules, not the C runtime's.
func msiProperties(props map[string]string) (string, error) {
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []string
	for _, k := range names {
		v := props[k]
		if !msiProperty.MatchString(k) {
			return "", fmt.Errorf("property %q must be a public property name: upper-case letters, digits, _ and .", k)
		}
		if refusedProperties[k] {
			return "", fmt.Errorf("property %s changes what msiexec does, not what it installs, and isn't allowed", k)
		}
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", fmt.Errorf("property %s has a control character in its value", k)
		}
		out = append(out, k+`="`+strings.ReplaceAll(v, `"`, `""`)+`"`)
	}
	return strings.Join(out, " "), nil
}

// uninstallEntry is what a program's Uninstall key says.
type uninstallEntry struct {
	Installed bool   `json:"installed"`
	Quiet     string `json:"quiet"`
	Uninstall string `json:"uninstall"`
}

func readUninstall(ctx context.Context, r ps.Runner, code string) (uninstallEntry, error) {
	if productCode.MatchString(strings.ToUpper(code)) {
		code = strings.ToUpper(code)
	}
	var e uninstallEntry
	res, err := ps.Read(ctx, r, script("read_package.ps1"), map[string]any{"code": code})
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(res.Value, &e); err != nil {
		return e, fmt.Errorf("reading package %s: the host's answer wasn't valid", code)
	}
	return e, nil
}

// PackageInstalled reports whether Windows lists the product as installed,
// from the Uninstall keys in both registry views. It never asks Win32_Product,
// which can start a repair of every MSI on the host.
func PackageInstalled(ctx context.Context, r ps.Runner, code string) (bool, error) {
	e, err := readUninstall(ctx, r, code)
	return e.Installed, err
}

// PackageRemovable says why an installed EXE can't be removed as configured,
// so a plan can refuse it: nil when it can be, or isn't installed.
func PackageRemovable(ctx context.Context, r ps.Runner, p Package) error {
	if !p.EXE() {
		return nil
	}
	e, err := readUninstall(ctx, r, p.ProductCode)
	if err != nil || !e.Installed {
		return err
	}
	_, _, _, err = uninstallCommand(e.Quiet, e.Uninstall, p.UninstallArguments)
	return err
}

// installerWait is how long the script lets the installer, and the wait
// for its key, run: the timeout less a fifth of it, kept between 15 seconds
// and a minute, which leaves time to stop the installer's processes and say
// so before the connection's own deadline. A timeout too short for that
// leaves none, and the script refuses to start anything.
func installerWait(timeout time.Duration) time.Duration {
	return max(0, timeout-min(max(timeout/5, 15*time.Second), time.Minute))
}

// ApplyPackage installs or removes a package and reports whether Windows
// wants a reboot for it. It never reboots: a reboot it needs is recorded on
// the host, where windows_reboot finds it, even if this run stops before then.
func ApplyPackage(ctx context.Context, r ps.Runner, p Package, timeout time.Duration) (restart bool, err error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	success := p.SuccessExitCodes
	if success == nil {
		success = []int{0}
	}
	args := map[string]any{"present": !p.Absent, "product_code": p.key(), "exe": p.EXE(), "success": success, "wait_ms": installerWait(timeout).Milliseconds()}
	switch {
	case p.Absent && p.EXE():
		e, err := readUninstall(ctx, r, p.ProductCode)
		if err != nil || !e.Installed {
			return false, err
		}
		program, line, msi, err := uninstallCommand(e.Quiet, e.Uninstall, p.UninstallArguments)
		if err != nil {
			return false, err
		}
		args["program"], args["line"], args["msi"] = program, line, msi
	case p.Absent:
		args["msi"] = p.key()
	default:
		// Per machine unless asked otherwise: a per-user install lands in this
		// login's profile, where the Uninstall keys Conn3x reads don't list it.
		withAll := map[string]string{"ALLUSERS": "1"}
		for k, v := range p.Properties {
			withAll[k] = v
		}
		maxMB := p.MaxSizeMB
		if maxMB == 0 {
			maxMB = DefaultMaxSizeMB
		}
		args["source"], args["url"], args["sha256"], args["allow_http"], args["max_bytes"] = p.Source, p.URL, strings.ToLower(p.SHA256), p.AllowHTTP, int64(maxMB)<<20
		if p.EXE() {
			args["line"], _ = commandLine("arguments", p.Arguments)
		} else {
			args["properties"], _ = msiProperties(withAll)
		}
	}
	res, err := ps.Apply(ctx, r, script("apply_package.ps1"), args, timeout)
	if err != nil {
		return false, err
	}
	var a struct {
		Restart bool `json:"restart"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil {
		return false, fmt.Errorf("reading the result for package %s: %w", p.ProductCode, err)
	}
	return a.Restart, nil
}
