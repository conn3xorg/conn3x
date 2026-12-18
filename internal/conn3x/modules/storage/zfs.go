// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// The kinds of dataset a zfs_dataset step makes.
const (
	ZFSFilesystem = "filesystem"
	ZFSVolume     = "volume"
)

// Dataset is a ZFS file system or volume in a pool that's already there.
// Only the properties it names are compared or set; one it stops naming
// keeps the value the host has. Nothing here destroys a dataset unless
// Force is set and the step is removed.
type Dataset struct {
	Name, Type string
	Volsize    string // for a volume only
	Properties map[string]string
	Force      bool
}

var (
	// zfsComponent is one part of a dataset name: zfs_namecheck.c's
	// characters, less the space, and never starting with -.
	zfsComponent = regexp.MustCompile(`^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$`)
	zfsNative    = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	// zfsUserProp is zfsprops(7)'s user property: lowercase letters,
	// digits and : - . _, with a colon, not starting with -.
	zfsUserProp = regexp.MustCompile(`^[a-z0-9_.:][a-z0-9_.:-]*$`)
	zfsSize     = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)(?:([KMGTPEZ])(?:i?B)?|B)?$`)
)

// zfsCreateOnly are the properties zfs set refuses once a dataset exists:
// PROP_ONETIME and PROP_ONETIME_DEFAULT in OpenZFS's zfs_prop.c (2.2).
// keyformat and pbkdf2iters change only with zfs change-key.
var zfsCreateOnly = []string{"casesensitivity", "encryption", "keyformat", "normalization", "pbkdf2iters", "pbkdf2salt", "utf8only", "volblocksize"}

func (d Dataset) kind() string {
	if d.Type == "" {
		return ZFSFilesystem
	}
	return d.Type
}

// validDatasetName checks a name before it reaches a shell or zfs.
func validDatasetName(n string) error {
	if strings.ContainsAny(n, "@#") {
		return fmt.Errorf("name %q has an @ or a #, which name a snapshot or a bookmark; a zfs_dataset step manages a file system or a volume", n)
	}
	parts := strings.Split(n, "/")
	ok := len(n) <= 255 && len(parts) >= 2 && parts[0] != "" && (parts[0][0] >= 'A' && parts[0][0] <= 'Z' || parts[0][0] >= 'a' && parts[0][0] <= 'z')
	for _, p := range parts {
		ok = ok && zfsComponent.MatchString(p) && p != "." && p != ".."
	}
	if !ok {
		return fmt.Errorf("name %q must be pool/dataset, such as tank/data: letters, digits and _ . : -, no part starting with -, the pool's name starting with a letter, at most 255 characters", n)
	}
	return nil
}

// validProperty checks a property's name and value before either reaches
// a shell.
// zfsAliases are the short names zfs takes for a property: the lowercased
// column heading, as propname_match in zprop_common.c matches it, from the
// zfs_prop.c registrations of OpenZFS 2.1 to 2.3. zfs get prints the full
// name, so a step that set an alias would read as drift on every plan.
var zfsAliases = map[string]string{
	"avail": "available", "case": "casesensitivity", "compress": "compression", "dnsize": "dnodesize",
	"encroot": "encryptionroot", "fscount": "filesystem_count", "fslimit": "filesystem_limit",
	"lrefer": "logicalreferenced", "lused": "logicalused", "ratio": "compressratio", "rdonly": "readonly",
	"recsize": "recordsize", "redund_md": "redundant_metadata", "refer": "referenced",
	"refratio": "refcompressratio", "refreserv": "refreservation", "reserv": "reservation",
	"resumetok": "receive_resume_token", "rsnaps": "redact_snaps", "sscount": "snapshot_count",
	"sslimit": "snapshot_limit", "usedchild": "usedbychildren", "usedds": "usedbydataset",
	"usedrefreserv": "usedbyrefreservation", "usedsnap": "usedbysnapshots", "volblock": "volblocksize",
}

// validProperty checks a property's name and value before either reaches
// a shell. A name must be shorter than ZAP_MAXNAMELEN (256) and a value
// than ZAP_MAXVALUELEN (8192), both counting the NUL.
func validProperty(k, v string) error {
	user := strings.Contains(k, ":") && zfsUserProp.MatchString(k)
	if len(k) >= 256 || !user && !zfsNative.MatchString(k) {
		return fmt.Errorf("properties: %q isn't a ZFS property name: lowercase letters, digits and _ for a native one, and a user property also takes : . - and must have a colon, in under 256 bytes", k)
	}
	if full, ok := zfsAliases[k]; ok {
		return fmt.Errorf("properties: %s is zfs's short name for %s; use %s, the name zfs get prints", k, full, full)
	}
	if v == "" || strings.ContainsAny(v, "\n\r\x00") || len(v) >= 8192 {
		return fmt.Errorf("properties: %s must be set to 1 to 8191 bytes with no newline or NUL", k)
	}
	return nil
}

// Validate checks a Dataset before anything reaches the host.
func (d Dataset) Validate() error {
	if err := validDatasetName(d.Name); err != nil {
		return err
	}
	switch d.kind() {
	case ZFSFilesystem:
		if d.Volsize != "" {
			return fmt.Errorf("volsize is only for type = %q", ZFSVolume)
		}
	case ZFSVolume:
		if n, ok := zfsBytes(d.Volsize); !ok || n == 0 {
			return fmt.Errorf("volsize %q must be a size such as 10G or 512M; a volume needs one", d.Volsize)
		}
	default:
		return fmt.Errorf("type %q must be %q or %q", d.Type, ZFSFilesystem, ZFSVolume)
	}
	for k, v := range d.Properties {
		if err := validProperty(k, v); err != nil {
			return err
		}
	}
	if _, ok := d.Properties["volsize"]; ok {
		return fmt.Errorf("properties: set a volume's size with volsize, not in properties")
	}
	// Nothing Conn3x runs can type a key, and a key on argv would show in
	// ps, so an encryption root reads its key from a file on the host.
	loc, hasLoc := d.Properties["keylocation"]
	enc := d.Properties["encryption"]
	_, hasFormat := d.Properties["keyformat"]
	if hasLoc && (!strings.HasPrefix(loc, "file:///") || strings.ContainsAny(loc, " \t")) {
		return fmt.Errorf("properties: keylocation %q must be file:///path/to/key. Conn3x never answers a prompt or puts a key on a command line", loc)
	}
	if (enc != "" && enc != "off" || hasFormat) && (!hasLoc || !hasFormat) {
		return fmt.Errorf("properties: an encrypted dataset needs keyformat and keylocation = \"file:///path/to/key\", so zfs reads the key from a file on the host; Conn3x never answers zfs's prompt for one")
	}
	return nil
}

// zfsBytes reads a size as zfs does, in binary units; a fraction is
// rounded down, as zfs_nicestrtonum does. A size past math.MaxInt64 is
// refused, so nothing it's compared with can wrap.
func zfsBytes(s string) (int64, bool) {
	m := zfsSize.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	shift := uint(strings.IndexByte("BKMGTPEZ", strings.ToUpper(m[2] + "B")[0])) * 10
	if !strings.Contains(m[1], ".") {
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || shift >= 63 || n > math.MaxInt64>>shift {
			return 0, false
		}
		return n << shift, true
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if f *= math.Pow(2, float64(shift)); err != nil || f >= math.MaxInt64 {
		return 0, false
	}
	return int64(f), true
}

// ZFSProp is one property as zfs get reports it.
type ZFSProp struct{ Value, Source string }

// DatasetActual is what the host has.
type DatasetActual struct {
	Exists  bool
	Type    string
	Props   map[string]ZFSProp
	Volsize int64 // a volume's size in bytes
}

// needZFS stops a script on a host without zfs.
const needZFS = `command -v zfs >/dev/null 2>&1 || { echo "zfs isn't installed; add a package step for zfsutils-linux, or your distribution's ZFS package, before this one" >&2; exit 1; }
export LC_ALL=C
`

// ReadDataset reads every property of the dataset. Only zfs saying the
// dataset doesn't exist, in exactly its words, reads as absent: a missing
// zfs, an unloaded module or any other failure fails the read, so it never
// turns into a create. zfs says the same of a dataset in a pool that isn't
// imported; a create then fails with zfs's own error, as the pool is
// missing, and a forced destroy finds nothing to do.
func ReadDataset(ctx context.Context, r modules.Runner, d Dataset) (DatasetActual, error) {
	if err := d.Validate(); err != nil {
		return DatasetActual{}, err
	}
	res, err := r.Run(ctx, modules.GuardRoot(needZFS+"exec zfs get -H -p -o property,value,source all -- "+ssh.Quote(d.Name)), nil)
	if err != nil {
		return DatasetActual{}, err
	}
	if res.ExitCode == 1 && len(res.Stdout) == 0 && strings.TrimSuffix(string(res.Stderr), "\n") == "cannot open '"+d.Name+"': dataset does not exist" {
		return DatasetActual{}, nil
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr) + string(res.Stdout))
		if msg == "" {
			msg = fmt.Sprintf("exit status %d, with nothing printed", res.ExitCode)
		}
		return DatasetActual{}, fmt.Errorf("reading %s with zfs get: %s", d.Name, msg)
	}
	return parseZFSGet(d.Name, string(res.Stdout))
}

// parseZFSGet reads zfs get -H -p -o property,value,source. A value can
// hold tabs and spaces, so each line splits at its first and last tab.
// Anything it can't read exactly fails it.
func parseZFSGet(name, out string) (DatasetActual, error) {
	a := DatasetActual{Exists: true, Props: map[string]ZFSProp{}}
	bad := func(why string, line string) (DatasetActual, error) {
		return DatasetActual{}, fmt.Errorf("reading %s: zfs get printed %q, %s, so Conn3x can't tell what the dataset has", name, line, why)
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		i, j := strings.IndexByte(line, '\t'), strings.LastIndexByte(line, '\t')
		if i < 0 || i == j {
			return bad("which isn't property, value and source", line)
		}
		k, v, src := line[:i], line[i+1:j], line[j+1:]
		if !zfsNative.MatchString(k) && !zfsUserProp.MatchString(k) {
			return bad("a property name it doesn't know the shape of", line)
		}
		from, inherited := strings.CutPrefix(src, "inherited from ")
		parent := inherited && (validDatasetName(from) == nil || zfsComponent.MatchString(from))
		if !parent && !slices.Contains([]string{"local", "default", "received", "temporary", "-"}, src) {
			return bad("a source it doesn't know", line)
		}
		if _, dup := a.Props[k]; dup {
			return bad("a property it printed twice", line)
		}
		a.Props[k] = ZFSProp{v, src}
	}
	a.Type = a.Props["type"].Value
	if a.Type != ZFSFilesystem && a.Type != ZFSVolume {
		return DatasetActual{}, fmt.Errorf("reading %s: zfs get gave its type as %q, not filesystem or volume", name, a.Type)
	}
	if a.Type == ZFSVolume {
		// A size that isn't a number, or is past math.MaxInt64, fails the
		// read, so a shrink can never pass for a grow.
		n, err := strconv.ParseInt(a.Props["volsize"].Value, 10, 64)
		if err != nil || n < 0 {
			return DatasetActual{}, fmt.Errorf("reading %s: zfs get gave its volsize as %q, which Conn3x can't read as a size", name, a.Props["volsize"].Value)
		}
		a.Volsize = n
	}
	return a, nil
}

// zfsSame reports whether a value the step sets is the one zfs reports.
// zfs get -p prints sizes in bytes and a quota of none as 0, and
// encryption=on as the cipher it picked.
func zfsSame(k, want, have string) bool {
	if want == have {
		return true
	}
	if k == "encryption" {
		return want == "on" && have != "off" && have != ""
	}
	if _, err := strconv.ParseUint(have, 10, 64); err != nil {
		return false
	}
	if want == "none" && have == "0" {
		return true
	}
	n, ok := zfsBytes(want)
	return ok && strconv.FormatInt(n, 10) == have
}

// drift returns the properties the step sets that the host doesn't have:
// set are ones zfs set can change, fixed ones it can't. A settable one
// counts only when set on the dataset itself, locally or by zfs receive,
// so an inherited or default value is drift even when it's the same; a
// create-only one is compared by value, whatever its source.
func (d Dataset) drift(a DatasetActual) (set, fixed []string) {
	for _, k := range sortedKeys(d.Properties) {
		p, ok := a.Props[k]
		switch {
		case slices.Contains(zfsCreateOnly, k):
			if !ok || !zfsSame(k, d.Properties[k], p.Value) {
				fixed = append(fixed, k)
			}
		case !ok || p.Source != "local" && p.Source != "received" || !zfsSame(k, d.Properties[k], p.Value):
			set = append(set, k)
		}
	}
	return set, fixed
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// InSync reports whether the dataset exists, of its type and size, with
// every property the step sets.
func (d Dataset) InSync(a DatasetActual) bool {
	if !a.Exists || a.Type != d.kind() {
		return false
	}
	if want, _ := zfsBytes(d.Volsize); d.kind() == ZFSVolume && a.Volsize != want {
		return false
	}
	set, fixed := d.drift(a)
	return len(set) == 0 && len(fixed) == 0
}

// createScript makes the dataset. A missing parent or pool is zfs's
// error: never -p, which would make parents the circuit doesn't describe.
func (d Dataset) createScript() string {
	s := "zfs create"
	if d.kind() == ZFSVolume {
		s += " -V " + ssh.Quote(d.Volsize)
	}
	for _, k := range sortedKeys(d.Properties) {
		s += " -o " + ssh.Quote(k+"="+d.Properties[k])
	}
	return s + " -- " + ssh.Quote(d.Name)
}

// setScript changes what a read found out of sync. zfs set before
// OpenZFS 2.2 takes no options and reads -- as a dataset name, so it gets
// none; the name and property names are checked never to start with -.
func (d Dataset) setScript(a DatasetActual) (string, error) {
	if a.Type != d.kind() {
		return "", fmt.Errorf("%s is a %s, not a %s. Conn3x never turns one into the other; fix type, or give the step another name", d.Name, a.Type, d.kind())
	}
	set, fixed := d.drift(a)
	if len(fixed) > 0 {
		var have []string
		for _, k := range fixed {
			have = append(have, fmt.Sprintf("%s=%s, not %s", k, a.Props[k].Value, d.Properties[k]))
		}
		return "", fmt.Errorf("%s has %s. zfs can set %s only when it makes the dataset, and Conn3x never destroys and remakes one to change it. Put the step back to what the host has, or make a new dataset and move the data", d.Name, strings.Join(have, ", "), strings.Join(fixed, ", "))
	}
	var cmds []string
	if d.kind() == ZFSVolume {
		want, _ := zfsBytes(d.Volsize)
		switch have := a.Volsize; {
		case want < have:
			return "", fmt.Errorf("%s is %s, bigger than volsize %s. Shrinking a volume destroys whatever is past the new end, so Conn3x never does", d.Name, bytes(have), d.Volsize)
		case want > have:
			cmds = append(cmds, "zfs set "+ssh.Quote("volsize="+d.Volsize)+" "+ssh.Quote(d.Name))
		}
	}
	for _, k := range set {
		cmds = append(cmds, "zfs set "+ssh.Quote(k+"="+d.Properties[k])+" "+ssh.Quote(d.Name))
	}
	return strings.Join(cmds, " &&\n"), nil
}

// ApplyDataset makes the dataset, or sets what's out of sync, then reads
// it again and fails if zfs doesn't report what the step sets.
func ApplyDataset(ctx context.Context, r modules.Runner, d Dataset) error {
	a, err := ReadDataset(ctx, r, d)
	if err != nil || d.InSync(a) {
		return err
	}
	script := d.createScript()
	if a.Exists {
		if script, err = d.setScript(a); err != nil {
			return err
		}
	}
	if _, err := run(ctx, r, needZFS+script); err != nil {
		return fmt.Errorf("dataset %s: %w", d.Name, err)
	}
	after, err := ReadDataset(ctx, r, d)
	if err != nil {
		return err
	}
	if !after.Exists {
		return fmt.Errorf("dataset %s: zfs says it doesn't exist after it was made", d.Name)
	}
	if !d.InSync(after) {
		if set, fixed := d.drift(after); len(set)+len(fixed) > 0 {
			k := append(set, fixed...)[0]
			p := after.Props[k]
			return fmt.Errorf("dataset %s: after the change zfs reports %s=%q (%s), not %q. Write the value as zfs get prints it", d.Name, k, p.Value, p.Source, d.Properties[k])
		}
		return fmt.Errorf("dataset %s is a %s of %d bytes after the change, not what the step asks", d.Name, after.Type, after.Volsize)
	}
	return nil
}

// DestroyDataset runs zfs destroy, only with Force, and never -r, -R or
// -f: a dataset with children, snapshots or bookmarks is refused, and
// zfs itself refuses one that's mounted and busy.
func DestroyDataset(ctx context.Context, r modules.Runner, d Dataset) error {
	if !d.Force {
		return nil
	}
	a, err := ReadDataset(ctx, r, d)
	if err != nil || !a.Exists {
		return err
	}
	if a.Type != d.kind() {
		return fmt.Errorf("%s is a %s, not a %s, so Conn3x leaves it", d.Name, a.Type, d.kind())
	}
	script := needZFS + "n=" + ssh.Quote(d.Name) + `
all=$(zfs list -H -o name -t all -r -d 1 -- "$n") || exit 1
kids=$(printf '%s\n' "$all" | awk -v n="$n" '$0 != n') || { echo "awk failed reading what's under $n" >&2; exit 1; }
[ -z "$kids" ] || { echo "$n has children, snapshots or bookmarks: $(printf '%s ' $kids). Conn3x destroys only a dataset with none, and never with -r or -R; destroy them by hand first if you mean to" >&2; exit 1; }
zfs destroy -- "$n"
`
	if _, err := run(ctx, r, script); err != nil {
		return fmt.Errorf("destroying dataset %s: %w", d.Name, err)
	}
	after, err := ReadDataset(ctx, r, d)
	if err != nil {
		return err
	}
	if after.Exists {
		return fmt.Errorf("dataset %s is still there after zfs destroy", d.Name)
	}
	return nil
}
