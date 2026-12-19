// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"cmp"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
)

// reviewScript is on every windows_powershell step made from a task: a script
// converted without running it is worth a person's look.
const reviewScript = "Review: this runs as PowerShell through windows_powershell. Check it does what the task did, and pass values through args."

// windowsGuards copies creates and removes, refusing a glob, since a step tests
// the path as written.
func (in *input) windowsGuards(attrs []attr) ([]attr, string) {
	for _, k := range []string{"creates", "removes"} {
		if strings.ContainsAny(in.str(k), "*?[") {
			return nil, k + " is a glob pattern; Conn3x tests the path as written"
		}
		attrs = in.optional(attrs, k, k)
	}
	return attrs, ""
}

func winScriptModule(in *input, script string) ([]step, string) {
	if script == "" {
		return nil, "has no script or command"
	}
	if secretText(script) {
		return nil, secretCommand
	}
	attrs, reason := in.windowsGuards([]attr{s("script", script)})
	if reason != "" {
		return nil, reason
	}
	if !in.has("creates") && !in.has("removes") {
		return nil, "runs on every play; give it a creates, removes or unless guard, or triggers, so Conn3x knows when it's done"
	}
	return one("windows_powershell", attrs, reviewScript)
}

func rawOrCmd(in *input) string {
	if n, ok := in.args["_raw"]; ok {
		return in.render("command", n.Value)
	}
	return in.str("cmd")
}

// A win_shell runs PowerShell by default, which is what a step runs.
func winShellModule(in *input) ([]step, string) {
	if in.has("executable") {
		return nil, "sets executable; windows_powershell runs PowerShell only"
	}
	return winScriptModule(in, rawOrCmd(in))
}

// A win_command runs a program with no shell, and PowerShell reads the same
// line by its own rules, so a person needs to check it, and the note says so.
func winCommandModule(in *input) ([]step, string) {
	return winScriptModule(in, rawOrCmd(in))
}

func winPowershellModule(in *input) ([]step, string) {
	return winScriptModule(in, in.str("script"))
}

func winRebootModule(in *input) ([]step, string) {
	in.ignore("reboot_timeout", "msg", "pre_reboot_delay", "post_reboot_delay")
	return nil, "reboots on every play; a Conn3x windows_reboot step reboots once, and again when its triggers change or with only_if_pending, so choose one"
}

func winWaitForModule(in *input) ([]step, string) {
	if h := in.str("host"); h != "" && h != "localhost" && h != "127.0.0.1" {
		return nil, "waits for another host, which the converter can't translate yet"
	}
	in.state("started", "started", "present")
	var attrs []attr
	attrs = in.optional(attrs, "path", "path")
	if in.has("port") {
		attrs = append(attrs, in.number("port"))
	}
	if in.has("timeout") {
		secs, err := strconv.Atoi(in.str("timeout"))
		if err != nil {
			return nil, "has a timeout that isn't a number of seconds"
		}
		attrs = append(attrs, s("timeout", fmt.Sprintf("%ds", secs)))
	}
	in.ignore("delay", "sleep")
	return one("windows_wait_for", attrs)
}

func winFileModule(in *input) ([]step, string) {
	path := in.str("path", "dest", "name")
	switch in.state("file", "directory", "file", "absent", "touch") {
	case "directory":
		return one("windows_directory", []attr{s("path", path)})
	case "absent":
		return nil, "removes a path; Conn3x removes a windows_file with on_remove = \"delete\" when its step goes, so there's nothing to convert this to yet"
	}
	return nil, "only checks or touches a file; windows_file needs its content"
}

func winCopyModule(in *input) ([]step, string) {
	dest := in.str("dest")
	if strings.HasSuffix(dest, `\`) || strings.HasSuffix(dest, "/") {
		return nil, "copies into a folder; windows_file needs the file's own path"
	}
	attrs := []attr{s("path", dest)}
	remote := in.bool("remote_src", false)
	switch {
	case in.has("content"):
		attrs = append(attrs, s("content", in.str("content")))
	case in.has("src") && remote:
		// remote_src copies a file already on the host: source_path.
		src := in.str("src")
		switch {
		case strings.HasSuffix(src, `\`) || strings.HasSuffix(src, "/"):
			return nil, "copies a folder already on the host (remote_src), recursively; windows_file copies one file, so list the files as steps of their own"
		case strings.Contains(src, "\x00"):
			return nil, "builds src from a loop variable; write the path out in a windows_file step's source_path"
		case !winAbsolute.MatchString(strings.ReplaceAll(src, "/", `\`)):
			return nil, "has a src with remote_src that isn't a full path on a local drive, such as C:\\app\\app.conf.sample"
		}
		attrs = append(attrs, s("source_path", src))
	case in.has("src"):
		if p := in.local("files", in.str("src")); p != "" {
			attrs = append(attrs, attr{key: "content", raw: "file(" + moduleFile(in, p) + ")"})
			if in.role != nil {
				in.copy(p)
			}
		}
	default:
		return nil, "has neither content nor src"
	}
	if !in.bool("force", true) {
		return nil, "sets force: no, so Ansible writes the file only when it's missing; Conn3x would replace it on every apply"
	}
	in.ignore("backup")
	return one("windows_file", attrs)
}

func winTemplateModule(in *input) ([]step, string) {
	in.ignore("src", "dest", "backup", "newline_sequence", "force")
	return nil, "is a Jinja template; render it with templatefile() into a windows_file, whose line endings are written as they are, where win_template defaults to CRLF"
}

var winACLRights = map[string]bool{
	"FullControl": true, "Modify": true, "ReadAndExecute": true, "Read": true, "Write": true,
	"Delete": true, "ReadPermissions": true, "ChangePermissions": true, "TakeOwnership": true,
}

func winACLModule(in *input) ([]step, string) {
	if in.loop {
		return nil, "loops, and a rule's entry can't take a loop value; write one windows_acl with an entry for each"
	}
	in.state("present", "present")
	entry := []attr{s("principal", in.str("user"))}
	var rights []cty.Value
	for _, r := range in.list("rights") {
		if !winACLRights[r] {
			return nil, fmt.Sprintf("uses the right %q, which windows_acl doesn't offer yet", r)
		}
		rights = append(rights, cty.StringVal(r))
	}
	if len(rights) == 0 {
		return nil, "lists no rights"
	}
	entry = append(entry, attr{key: "rights", val: cty.ListVal(rights)})
	if t := strings.ToLower(in.str("type")); t != "" && t != "allow" {
		if t != "deny" {
			return nil, fmt.Sprintf("has a type %q that isn't allow or deny", t)
		}
		entry = append(entry, s("type", t))
	}
	if p := in.str("propagation"); p != "" && !strings.EqualFold(p, "None") {
		return nil, "sets propagation; windows_acl has no such setting yet"
	}
	if in.has("inherit") {
		var flags []string
		for _, f := range in.list("inherit") {
			switch strings.ToLower(f) {
			case "containerinherit":
				flags = append(flags, "container")
			case "objectinherit":
				flags = append(flags, "object")
			case "none":
			default:
				return nil, fmt.Sprintf("has an inherit value %q the converter doesn't know", f)
			}
		}
		if len(flags) == 0 {
			flags = []string{"none"}
		}
		entry = append(entry, s("inheritance", strings.Join(flags, ",")))
	}
	return []step{{module: "windows_acl", attrs: []attr{s("path", in.str("path"))}, blocks: []stepBlock{{name: "entry", attrs: entry}}}}, ""
}

func winACLInheritanceModule(in *input) ([]step, string) {
	on := in.state("absent", "present", "absent") == "present"
	if !on && !in.bool("reorganize", false) {
		return nil, "removes inherited rules outright; windows_acl with inherit = false copies them first, so add authoritative = true and list what stays"
	}
	in.ignore("reorganize")
	return one("windows_acl", []attr{s("path", in.str("path")), {key: "inherit", val: cty.BoolVal(on)}})
}

var regedit = map[string]string{
	"string": "string", "expandstring": "expand_string", "multistring": "multi_string",
	"dword": "dword", "qword": "qword", "binary": "binary",
}

func winRegeditModule(in *input) ([]step, string) {
	in.state("present", "present")
	key := in.str("path", "key")
	switch {
	case strings.HasPrefix(strings.ToUpper(key), `HKLM:\`):
		key = `HKLM\` + key[len(`HKLM:\`):]
	case strings.HasPrefix(strings.ToUpper(key), `HKEY_LOCAL_MACHINE:\`):
		key = `HKLM\` + key[len(`HKEY_LOCAL_MACHINE:\`):]
	default:
		return nil, "isn't under HKLM, the only hive windows_registry_value handles"
	}
	typ := strings.ToLower(in.str("type"))
	if typ == "" {
		typ = "string"
	}
	kind, ok := regedit[typ]
	if !ok {
		return nil, fmt.Sprintf("has the type %q, which windows_registry_value doesn't take", typ)
	}
	if !in.has("data") {
		return nil, "only makes a key or an empty value; windows_registry_value needs data"
	}
	var data string
	if n := in.args["data"]; n.Kind == yaml.SequenceNode {
		if kind != "multi_string" {
			return nil, "gives a list as data for a type that holds one value"
		}
		data = strings.Join(in.list("data"), "\n")
	} else {
		data = in.str("data")
	}
	switch kind {
	case "dword", "qword":
		if !digits.MatchString(data) {
			return nil, "has data that isn't a decimal number; convert it by hand"
		}
	case "binary":
		return nil, "has binary data, whose form the converter doesn't read; windows_registry_value takes it as hex"
	}
	attrs := []attr{s("key", key)}
	attrs = in.optional(attrs, "name", "name", "value")
	in.ignore("delete_key", "hive")
	return one("windows_registry_value", append(attrs, s("type", kind), s("data", data)))
}

func winServiceModule(in *input) ([]step, string) {
	attrs := []attr{s("name", in.str("name"))}
	if in.has("start_mode") {
		m := in.str("start_mode")
		switch m {
		case "auto", "delayed", "manual", "disabled":
			attrs = append(attrs, s("start_mode", m))
		default:
			return nil, fmt.Sprintf("has the start_mode %q, which windows_service doesn't take", m)
		}
	}
	if in.has("state") {
		switch st := in.str("state"); st {
		case "started":
			attrs = append(attrs, s("state", "running"))
		case "stopped":
			attrs = append(attrs, s("state", "stopped"))
		default:
			return nil, fmt.Sprintf("has the state %q; windows_service only keeps a service running or stopped", st)
		}
	}
	if len(attrs) == 1 {
		return nil, "sets neither start_mode nor state"
	}
	return one("windows_service", attrs)
}

func winFeatureModule(in *input) ([]step, string) {
	if n := in.args["name"]; n != nil && n.Kind == yaml.SequenceNode {
		return nil, "lists several features; give each its own task or step"
	}
	st := in.state("present", "present", "absent")
	attrs := []attr{s("name", in.str("name"))}
	if st == "absent" {
		attrs = append(attrs, s("state", "absent"))
	}
	for _, f := range []string{"include_sub_features", "include_management_tools"} {
		if in.has(f) && in.bool(f, false) {
			attrs = append(attrs, attr{key: f, val: cty.True})
		}
	}
	feature := step{module: "windows_feature", attrs: attrs, suffix: "feature"}
	// Conn3x modules never reboot, so a task that would have gets its own step.
	if in.bool("restart", false) {
		return []step{feature, {module: "windows_reboot", suffix: "reboot", attrs: []attr{{key: "only_if_pending", val: cty.True}}}}, ""
	}
	return []step{feature}, ""
}

// winTimezoneModule converts community.windows.win_timezone. A zone with
// _dstoff, which turns daylight saving off, has no windows_timezone
// setting yet.
func winTimezoneModule(in *input) ([]step, string) {
	zone := in.str("timezone")
	if in.problem != "" {
		return nil, in.problem
	}
	if zone == "" {
		return nil, "has no timezone"
	}
	if strings.HasSuffix(strings.ToLower(zone), "_dstoff") {
		return nil, "turns daylight saving off with _dstoff, which windows_timezone doesn't do yet"
	}
	return one("windows_timezone", []attr{s("name", zone)})
}

// winUserEnvNote is on a windows_environment step with level user: the step
// writes the login user's HKCU, and Ansible the user the task runs as.
const winUserEnvNote = "Review: level = \"user\" sets the variable for the account the ssh block logs in as. Ansible set it for the user the task ran as, the become user under become, so check they're the same account."

// winEnvironmentModule converts ansible.windows.win_environment, one step
// for name, or one for each key of variables. Like Ansible, a variable
// with no state and an empty value is removed.
func winEnvironmentModule(in *input) ([]step, string) {
	level := in.str("level")
	switch level {
	case "machine", "user":
	case "process":
		return nil, "sets level: process, which lasts only as long as the Ansible module's own process, so there's nothing for a step to keep"
	default:
		return nil, fmt.Sprintf("has the level %q; windows_environment takes machine or user", level)
	}
	type envVar struct{ name, value, state string }
	var vars []envVar
	if n := in.args["variables"]; n != nil {
		in.ignore("variables")
		if in.has("name") || in.has("value") || in.has("state") {
			return nil, "sets variables with name, value or state, which Ansible refuses"
		}
		if n.Kind != yaml.MappingNode {
			return nil, "has variables that aren't a mapping of names to values"
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				return nil, fmt.Sprintf("gives %s a value that isn't a single value", k.Value)
			}
			val := ""
			if v.Tag != "!!null" {
				if why := yaml11Retyped(k.Value, v); why != "" {
					return nil, why
				}
				val = in.render("variables", v.Value)
			}
			vars = append(vars, envVar{name: in.render("variables", k.Value), value: val})
		}
	} else {
		vars = []envVar{{name: in.str("name"), value: in.str("value"), state: in.str("state")}}
	}
	var notes []string
	if level == "user" {
		notes = []string{winUserEnvNote}
	}
	var steps []step
	for _, v := range vars {
		switch {
		case v.name == "":
			return nil, "has no name"
		case strings.Contains(v.name, "{{") || strings.Contains(v.name, "\x00"):
			return nil, "builds a variable's name from a template, which the converter can't fill in; write the name out"
		case strings.EqualFold(v.name, "Path"):
			return nil, "sets Path whole, which windows_environment refuses; give each folder a windows_path step"
		}
		st := v.state
		if st == "" {
			st = "present"
			if v.value == "" {
				st = "absent"
			}
		}
		attrs := []attr{s("name", v.name)}
		switch st {
		case "present":
			if v.value == "" {
				return nil, "has state present and no value, which Ansible refuses"
			}
			attrs = append(attrs, s("value", v.value), s("level", level))
		case "absent":
			attrs = append(attrs, s("level", level), s("state", "absent"))
		default:
			return nil, fmt.Sprintf("state %q has no Conn3x equivalent", st)
		}
		out := step{module: "windows_environment", attrs: attrs, notes: notes}
		if len(vars) > 1 {
			out.suffix = v.name
		}
		steps = append(steps, out)
	}
	if len(steps) == 0 {
		return nil, "has an empty variables mapping"
	}
	return steps, ""
}

// winGetURLModule converts ansible.windows.win_get_url when the task gives
// a SHA-256: checksum with checksum_algorithm sha256, since the algorithm
// defaults to sha1. force is dropped: the step downloads whenever dest's
// hash isn't the checksum, which is what force decides for Ansible.
func winGetURLModule(in *input) ([]step, string) {
	algo, sum := strings.ToLower(in.str("checksum_algorithm")), strings.ToLower(in.str("checksum"))
	if in.problem != "" {
		return nil, in.problem
	}
	if algo != "sha256" || !sha256HexRe.MatchString(sum) {
		return nil, "has no sha256 checksum (checksum with checksum_algorithm: sha256); windows_download only keeps what it can verify"
	}
	in.ignore("force")
	return one("windows_download", []attr{s("url", in.str("url")), s("dest", in.str("dest")), s("sha256", sum)})
}

// winUnzipModule converts community.windows.win_unzip as unarchive is: a
// windows_archive step needs creates to know when the zip is unpacked.
func winUnzipModule(in *input) ([]step, string) {
	switch {
	case in.bool("delete_archive", false):
		return nil, "sets delete_archive: true, which deletes the zip once it's unpacked; windows_archive leaves it. Remove it in a step of its own if that's meant"
	case !in.has("creates"):
		return nil, "has no creates guard; Conn3x needs one to know when the zip is unpacked"
	}
	return one("windows_archive", []attr{s("src", in.str("src")), s("dest", in.str("dest")), s("creates", in.str("creates"))})
}

// winHotfixModule converts community.windows.win_hotfix. Its removal by
// hotfix_kb becomes a step. An install doesn't: win_hotfix takes no
// checksum, and windows_hotfix installs only an .msu it can check.
func winHotfixModule(in *input) ([]step, string) {
	kb := strings.ToUpper(in.str("hotfix_kb"))
	if in.problem != "" {
		return nil, in.problem
	}
	if kb != "" && !winKB.MatchString(kb) {
		return nil, fmt.Sprintf("has the hotfix_kb %q, which isn't KB and 6 to 8 digits", kb)
	}
	if in.state("present", "present", "absent") == "absent" {
		if kb == "" {
			return nil, "removes a hotfix without hotfix_kb; windows_hotfix removes by kb"
		}
		in.ignore("source", "hotfix_identifier")
		return one("windows_hotfix", []attr{s("kb", kb), s("state", "absent")})
	}
	return nil, "has no SHA-256 for the .msu, which win_hotfix doesn't take; write a windows_hotfix with kb, source or url, and sha256"
}

// sha256HexRe is a SHA-256 written as hex.
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// winHostnameModule converts ansible.windows.win_hostname. Ansible doesn't
// reboot either; it returns reboot_required, which the step has too.
func winHostnameModule(in *input) ([]step, string) {
	name := in.str("name")
	if in.problem != "" {
		return nil, in.problem
	}
	if name == "" {
		return nil, "has no name"
	}
	return one("windows_hostname", []attr{s("name", name)})
}

// winOptionalFeatureModule converts ansible.windows.win_optional_feature,
// with a step for each name in its list.
func winOptionalFeatureModule(in *input) ([]step, string) {
	names := in.list("name")
	if in.problem != "" {
		return nil, in.problem
	}
	if len(names) == 0 {
		return nil, "has no name"
	}
	var attrs []attr
	if in.state("present", "present", "absent") == "absent" {
		attrs = append(attrs, s("state", "absent"))
	} else {
		if in.bool("include_parent", false) {
			attrs = append(attrs, attr{key: "include_parent", val: cty.True})
		}
		attrs = in.optional(attrs, "source", "source")
	}
	in.ignore("include_parent", "source")
	var steps []step
	for _, n := range names {
		steps = append(steps, step{module: "windows_optional_feature", attrs: append([]attr{s("name", n)}, attrs...), suffix: n})
	}
	if len(steps) == 1 {
		steps[0].suffix = ""
	}
	return steps, ""
}

// winPathModule converts ansible.windows.win_path, with a step for each
// folder in elements. Any variable other than Path stays a TODO, as does a
// loop: its for_each would rewrite one host's Path several times at once.
func winPathModule(in *input) ([]step, string) {
	if in.loop {
		return nil, "loops, and a for_each would change one host's Path several times at once; list the folders in elements"
	}
	if in.has("name") {
		if name := in.str("name"); !strings.EqualFold(name, "Path") {
			return nil, fmt.Sprintf("changes the variable %q; windows_path only changes Path", name)
		}
	}
	var attrs []attr
	if in.has("scope") {
		scope := in.str("scope")
		if scope != "machine" && scope != "user" {
			return nil, fmt.Sprintf("has scope %q, which Ansible refuses", scope)
		}
		attrs = append(attrs, s("scope", scope))
	}
	absent := in.state("present", "present", "absent") == "absent"
	if absent {
		attrs = append(attrs, s("state", "absent"))
	}
	elements := in.list("elements")
	if in.problem != "" {
		return nil, in.problem
	}
	if len(elements) == 0 {
		return nil, "lists no elements"
	}
	var steps []step
	for _, e := range elements {
		if err := (windows.PathEntry{Element: e}).Validate(); err != nil {
			return nil, "lists a folder windows_path doesn't take: " + err.Error()
		}
		st := step{module: "windows_path", attrs: append([]attr{s("element", e)}, attrs...)}
		if len(elements) > 1 {
			st.suffix = e
		}
		steps = append(steps, st)
	}
	switch {
	case absent:
		steps[0].notes = []string{"Ansible took out the first copy of a folder; windows_path takes out every copy."}
	case len(steps) > 1:
		steps[0].notes = []string{"Review: Ansible also moved folders already in Path to keep them in the order of elements; windows_path adds a missing folder at the end and leaves the others where they are."}
	}
	return steps, ""
}

// winLineinfileModule converts community.windows.win_lineinfile the way
// lineModule converts lineinfile, as a windows_line step. That step keeps the
// file's encoding and line endings, where Ansible's newline rewrites every
// line ending, so the default carries a note and anything else stays a TODO.
func winLineinfileModule(in *input) ([]step, string) {
	if in.has("validate") {
		return nil, "sets validate, which windows_line doesn't offer"
	}
	if in.bool("backup", false) {
		return nil, "sets backup, which windows_line doesn't offer"
	}
	if e := strings.ToLower(in.str("encoding")); e != "" && e != "auto" {
		return nil, fmt.Sprintf("sets encoding %q; windows_line keeps the file's own encoding, UTF-8 or UTF-16 LE", e)
	}
	if n := strings.ToLower(in.str("newline")); n != "" && n != "windows" {
		return nil, fmt.Sprintf("sets newline %q, which rewrites every line ending; windows_line keeps the file's own", n)
	}
	in.ignore("encoding", "newline", "backup")
	steps, why := lineModule(in)
	if why != "" {
		return nil, why
	}
	steps[0].module = "windows_line"
	steps[0].notes = append(steps[0].notes, "Ansible's newline rewrote every line ending in the file to \\r\\n; windows_line keeps the endings the file has, and writes \\r\\n only in a file it creates.")
	return steps, ""
}

// winHostsPath is the hosts file win_hosts edits.
const winHostsPath = `C:\Windows\System32\drivers\etc\hosts`

// winHostsModule converts ansible.windows.win_hosts, which keeps entries in
// the hosts file, as one windows_line step on that file. Ansible keys an
// entry by address family and canonical name, so the step's regexp matches
// those and an old entry for the name is replaced where it stands. action
// add and remove depend on what is already on the line, so they stay a TODO.
func winHostsModule(in *input) ([]step, string) {
	absent := in.state("present", "present", "absent") == "absent"
	ip, name := in.str("ip_address"), in.str("canonical_name")
	action := in.str("action")
	if in.problem != "" {
		return nil, in.problem
	}
	switch action {
	case "", "set":
	case "add", "remove":
		return nil, "sets action " + action + ", which depends on what is already on the line; windows_line keeps one line"
	default:
		return nil, fmt.Sprintf("action %q has no Conn3x equivalent", action)
	}
	if ip != "" && net.ParseIP(ip) == nil {
		return nil, fmt.Sprintf("has ip_address %q, which isn't an IP address, so Ansible fails it", ip)
	}
	// The line is split on whitespace, so a name with any, or a # that starts
	// a comment, would be read back as something else.
	if strings.ContainsAny(name, " \t\r\n#\x00") || strings.Contains(name, "${") || strings.Contains(name, "{{") {
		return nil, "has a canonical_name that is not one name, or is still a template"
	}
	if absent {
		if ip == "" && name == "" {
			return nil, "removes an entry without an ip_address or a canonical_name, which empties the hosts file; write the file with a windows_copy step"
		}
		return one("windows_line", []attr{
			s("path", winHostsPath), s("regexp", winHostsAbsentRegexp(ip, name)), s("state", "absent"),
		})
	}
	switch {
	case ip == "":
		return nil, "has no ip_address"
	case name == "":
		return nil, "has no canonical_name"
	}
	fields := []string{ip, name}
	for _, a := range in.list("aliases") {
		if strings.ContainsAny(a, " \t\r\n#\x00") || strings.Contains(a, "${") || strings.Contains(a, "{{") {
			return nil, fmt.Sprintf("has the alias %q, which is not one name, or is still a template", a)
		}
		fields = append(fields, a)
	}
	if in.problem != "" {
		return nil, in.problem
	}
	note := "Ansible also takes the name and the aliases off any other line that carries them as aliases; this step takes the name off no line but the entry's own."
	return one("windows_line", []attr{
		s("path", winHostsPath), s("line", strings.Join(fields, " ")), s("regexp", winHostsPresentRegexp(ip, name)),
	}, note)
}

// winHostsAddress matches an address of the same family as ip: four dotted
// numbers for IPv4, or anything with a colon in it for IPv6.
func winHostsAddress(ip string) string {
	if strings.Contains(ip, ":") {
		return `[0-9a-f:.]*:[0-9a-f:.]*`
	}
	return `[0-9]{1,3}(?:\.[0-9]{1,3}){3}`
}

// winHostsPresentRegexp matches a hosts line whose first field is an address
// of ip's family and whose second is name, in any case. Ansible compares
// with -eq, which ignores case.
func winHostsPresentRegexp(ip, name string) string {
	return `(?i)^\s*` + winHostsAddress(ip) + `\s+` + regexp.QuoteMeta(name) + `(\s|$)`
}

// winHostsAbsentRegexp matches the lines state: absent removes: those with
// ip and name, or whichever of them is set. A first field can't start with #,
// so a commented-out entry stays.
func winHostsAbsentRegexp(ip, name string) string {
	addr := `[^\s#]\S*`
	if ip != "" {
		addr = regexp.QuoteMeta(ip)
	}
	if name == "" {
		return `(?i)^\s*` + addr + `(\s|$)`
	}
	return `(?i)^\s*` + addr + `\s+` + regexp.QuoteMeta(name) + `(\s|$)`
}

func winUserModule(in *input) ([]step, string) {
	if in.state("present", "present", "absent") == "absent" {
		return nil, "removes a user; Conn3x deletes a windows_user with on_remove = \"delete\" when its step goes, so there's nothing to convert this to yet"
	}
	if in.has("groups") {
		return nil, "sets groups; give each group a windows_group step with this user in its members"
	}
	attrs := []attr{s("name", in.str("name"))}
	attrs = in.optional(attrs, "full_name", "fullname")
	attrs = in.optional(attrs, "description", "description")
	if in.has("account_disabled") {
		attrs = append(attrs, attr{key: "disabled", val: cty.BoolVal(in.bool("account_disabled", false))})
	}
	// Never read, so a password can't end up in the output.
	in.ignore("update_password")
	var notes []string
	if in.has("password") {
		in.ignore("password")
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	return one("windows_user", attrs, notes...)
}

func winGroupModule(in *input) ([]step, string) {
	if in.state("present", "present", "absent") == "absent" {
		return nil, "removes a group; Conn3x deletes a windows_group with on_remove = \"delete\" when its step goes, so there's nothing to convert this to yet"
	}
	return one("windows_group", in.optional([]attr{s("name", in.str("name"))}, "description", "description"))
}

func winGroupMembershipModule(in *input) ([]step, string) {
	st := in.state("present", "present", "pure", "absent")
	if st == "absent" {
		return nil, "takes members out of a group; windows_group adds them, or keeps the complete list with authoritative = true"
	}
	var vals []cty.Value
	for _, m := range in.list("members") {
		vals = append(vals, cty.StringVal(m))
	}
	if len(vals) == 0 {
		return nil, "lists no members"
	}
	attrs := []attr{s("name", in.str("name")), {key: "members", val: cty.ListVal(vals)}}
	if st == "pure" {
		attrs = append(attrs, attr{key: "authoritative", val: cty.True})
	}
	return one("windows_group", attrs)
}

// winUserRightModule converts win_user_right. Its action set, the default,
// makes users the complete list, so an empty list clears the right; add
// only adds.
func winUserRightModule(in *input) ([]step, string) {
	action := "set"
	if in.has("action") {
		action = in.str("action")
	}
	switch action {
	case "remove":
		return nil, "takes the right from users; windows_user_right grants it, or keeps the complete list with authoritative = true"
	case "add", "set":
	default:
		return nil, fmt.Sprintf("action %q has no Conn3x equivalent", action)
	}
	if !in.has("name") {
		return nil, "has no name"
	}
	var vals []cty.Value
	for _, u := range in.list("users") {
		vals = append(vals, cty.StringVal(u))
	}
	attrs := []attr{s("name", in.str("name"))}
	if len(vals) > 0 {
		attrs = append(attrs, attr{key: "principals", val: cty.ListVal(vals)})
	} else if action == "add" {
		return nil, "adds no users"
	}
	if action == "set" {
		attrs = append(attrs, attr{key: "authoritative", val: cty.True})
	}
	return one("windows_user_right", attrs)
}

// winChocolateyModule converts win_chocolatey, a step for each name.
// latest and upgrade would have the plan follow the feed, which a read
// can't ask, so they stay a TODO saying to pin a version.
func winChocolateyModule(in *input) ([]step, string) {
	st := "present"
	if in.has("state") {
		st = in.str("state")
	}
	switch st {
	case "present", "absent":
	case "downgrade":
		// Installing an exact version downgrades too.
		if !in.has("version") {
			return nil, "has state downgrade without a version"
		}
		st = "present"
	case "latest", "upgrade":
		return nil, fmt.Sprintf("has state %s, which follows the feed; give windows_choco_package an exact version instead", st)
	default:
		return nil, fmt.Sprintf("state %q has no Conn3x equivalent", st)
	}
	names := in.list("name")
	if len(names) == 0 {
		return nil, "has no name"
	}
	var attrs []attr
	if st == "absent" {
		attrs = append(attrs, s("state", "absent"))
	} else {
		attrs = in.optional(attrs, "version", "version")
		attrs = in.optional(attrs, "source", "source")
		if in.has("pinned") {
			attrs = append(attrs, attr{key: "pinned", val: cty.BoolVal(in.bool("pinned", false))})
		}
	}
	if in.problem != "" {
		return nil, in.problem
	}
	var steps []step
	for _, n := range names {
		st := step{module: "windows_choco_package", attrs: append([]attr{s("name", n)}, attrs...)}
		if len(names) > 1 {
			st.suffix = n
		}
		steps = append(steps, st)
	}
	return steps, ""
}

// winAuditPolicyModule converts win_audit_policy_system with a subcategory.
// Its audit_type is the whole setting: success or failure missing from the
// list turns that auditing off, and none only adds nothing.
func winAuditPolicyModule(in *input) ([]step, string) {
	if in.has("category") {
		return nil, "sets every subcategory in category " + in.str("category") + "; give each one its own windows_audit_policy step"
	}
	if !in.has("subcategory") {
		return nil, "has no subcategory"
	}
	types := in.list("audit_type")
	if len(types) == 0 {
		return nil, "has no audit_type"
	}
	var success, failure bool
	for _, t := range types {
		switch t {
		case "success":
			success = true
		case "failure":
			failure = true
		case "none":
		default:
			return nil, fmt.Sprintf("audit_type %q isn't success, failure or none", t)
		}
	}
	return one("windows_audit_policy", []attr{
		s("subcategory", in.str("subcategory")),
		{key: "success", val: cty.BoolVal(success)},
		{key: "failure", val: cty.BoolVal(failure)},
	})
}

// winPagefileModule converts community.windows.win_pagefile. Its rules, from
// plugins/modules/win_pagefile.ps1: remove_all and automatic run before
// state, even with the default state query (46-75); present creates or
// resizes drive:\pagefile.sys (89-201), ignoring the sizes when
// system_managed (118, 158); override (default true) only deletes the
// drive's page file first (91-101); test_path only checks the drive is
// there (104).
func winPagefileModule(in *input) ([]step, string) {
	st := "query"
	if in.has("state") {
		st = in.str("state")
	}
	var auto []attr
	if in.has("automatic") {
		auto = []attr{{key: "automatic_managed", val: cty.BoolVal(in.bool("automatic", false))}}
	}
	switch st {
	case "query":
		if in.bool("remove_all", false) {
			return nil, "removes every page file setting; windows_pagefile's remove_others keeps the step's drive, so give it a drive"
		}
		if auto == nil {
			return nil, "only reads the page file settings"
		}
		in.ignore("drive", "test_path", "override", "system_managed", "initial_size", "maximum_size") // only read with state present or absent
		return one("windows_pagefile", auto)
	case "absent":
		return nil, "removes the page file on drive " + in.str("drive") + "; windows_pagefile has no absent: set remove_others on the step for the drive that keeps one"
	case "present":
	default:
		return nil, fmt.Sprintf("state %q has no Conn3x equivalent here", st)
	}
	drive := strings.ToUpper(in.str("drive"))
	if len(drive) != 1 || drive[0] < 'A' || drive[0] > 'Z' {
		return nil, fmt.Sprintf("drive %q isn't a drive letter", drive)
	}
	if in.bool("automatic", false) {
		return nil, "turns on automatic page file management and sets a page file on " + drive + "; windows_pagefile needs automatic management off for a drive"
	}
	attrs := []attr{s("drive", drive)}
	switch {
	case in.bool("system_managed", false):
		in.ignore("initial_size", "maximum_size")
		attrs = append(attrs, attr{key: "system_managed", val: cty.True})
	case in.has("initial_size") && in.has("maximum_size"):
		attrs = append(attrs, in.number("initial_size"), in.number("maximum_size"))
	default:
		return nil, "sets neither system_managed nor both initial_size and maximum_size"
	}
	attrs = append(attrs, auto...)
	if in.bool("remove_all", false) {
		attrs = append(attrs, attr{key: "remove_others", val: cty.True})
	}
	var notes []string
	if !in.bool("override", true) {
		notes = append(notes, "TODO(convert): override: false kept a system-managed page file's size in Ansible; this step sets the size either way.")
	}
	in.ignore("test_path") // the step always checks the drive is a fixed disk
	return one("windows_pagefile", attrs, notes...)
}

// winSecurityPolicyModule converts win_security_policy one for one. Its
// Privilege Rights warning becomes a pointer to windows_user_right, and an
// empty value, which Ansible takes as "leave it unset", stays for review.
func winSecurityPolicyModule(in *input) ([]step, string) {
	for _, k := range []string{"section", "key", "value"} {
		if !in.has(k) {
			return nil, "has no " + k
		}
	}
	section := in.str("section")
	if strings.EqualFold(section, "Privilege Rights") {
		return nil, "sets a user right; use windows_user_right, which sets Privilege Rights by SID"
	}
	value := in.str("value")
	if value == "" {
		return nil, "has an empty value, which leaves the key unset; windows_security_policy always sets one"
	}
	return one("windows_security_policy", []attr{s("section", section), s("key", in.str("key")), s("value", value)})
}

var firewallRuleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,127}$`)

// winFirewallModule converts community.windows.win_firewall, with a step
// for each profile in profiles, which defaults to all three, as Ansible's.
func winFirewallModule(in *input) ([]step, string) {
	profiles := in.list("profiles")
	if len(profiles) == 0 {
		profiles = []string{"domain", "private", "public"}
	}
	var attrs []attr
	switch st := in.str("state"); st {
	case "":
	case "enabled":
		attrs = append(attrs, attr{key: "enabled", val: cty.True})
	case "disabled":
		attrs = append(attrs, attr{key: "enabled", val: cty.False})
	default:
		return nil, fmt.Sprintf("has state %q, which Ansible refuses", st)
	}
	for _, k := range []string{"inbound_action", "outbound_action"} {
		switch v := in.str(k); v {
		case "":
		case "allow", "block":
			attrs = append(attrs, s("default_"+strings.TrimSuffix(k, "_action"), v))
		default:
			return nil, fmt.Sprintf("sets %s to %q; windows_firewall_profile takes allow or block", k, v)
		}
	}
	if in.problem != "" {
		return nil, in.problem
	}
	if len(attrs) == 0 {
		return nil, "sets neither state nor an action, so Ansible changes nothing"
	}
	var steps []step
	for _, p := range profiles {
		p = strings.ToLower(p)
		if p != "domain" && p != "private" && p != "public" {
			return nil, fmt.Sprintf("names the profile %q, which Ansible refuses", p)
		}
		steps = append(steps, step{module: "windows_firewall_profile", attrs: append([]attr{s("name", p)}, attrs...), suffix: p})
	}
	return steps, ""
}

func winFirewallRuleModule(in *input) ([]step, string) {
	if in.state("present", "present", "absent") == "absent" {
		return nil, "removes a rule; Conn3x deletes a windows_firewall_rule when its step goes, so there's nothing to convert this to yet"
	}
	// Ansible finds a rule by its display name, Conn3x by its ID.
	name := in.str("name")
	if !firewallRuleID.MatchString(name) {
		return nil, "has a name with characters a windows_firewall_rule name can't take; it allows letters, digits, spaces and . _ ( ) -"
	}
	attrs := []attr{s("name", name)}
	if in.has("direction") {
		switch d := strings.ToLower(in.str("direction")); d {
		case "in":
		case "out":
			attrs = append(attrs, s("direction", "outbound"))
		default:
			return nil, fmt.Sprintf("has the direction %q", d)
		}
	}
	if in.has("action") {
		attrs = append(attrs, s("action", strings.ToLower(in.str("action"))))
	}
	// "any" is written out when the task says it: a windows_firewall_rule
	// only lets everything in when asked to in so many words.
	if p := strings.ToLower(in.str("protocol")); p != "" {
		attrs = append(attrs, s("protocol", p))
	}
	if ports := in.list("localport"); len(ports) > 0 && !strings.EqualFold(ports[0], "any") {
		attrs = append(attrs, attr{key: "local_ports", val: strList(ports)})
	}
	if ips := in.list("remoteip"); len(ips) > 0 && !strings.EqualFold(ips[0], "any") {
		attrs = append(attrs, attr{key: "remote_addresses", val: strList(ips)})
	}
	if profiles := in.list("profiles"); len(profiles) > 0 && !strings.EqualFold(profiles[0], "any") {
		var lower []string
		for _, p := range profiles {
			lower = append(lower, strings.ToLower(p))
		}
		attrs = append(attrs, attr{key: "profiles", val: strList(lower)})
	}
	if in.has("enabled") {
		attrs = append(attrs, attr{key: "enabled", val: cty.BoolVal(in.bool("enabled", true))})
	}
	attrs = in.optional(attrs, "description", "description")
	open := true
	for _, a := range attrs {
		switch {
		case a.key == "direction", a.key == "action" && a.val.AsString() != "allow", a.key == "protocol", a.key == "local_ports", a.key == "remote_addresses":
			open = false
		}
	}
	if open {
		return nil, "allows all inbound traffic from anywhere without saying so; a windows_firewall_rule needs protocol and local_ports, or remote_addresses, or protocol = \"any\" to mean it"
	}
	return one("windows_firewall_rule", attrs, "Conn3x finds this rule by its ID, which is name; Ansible found it by its display name. If the rule Ansible made has another ID, delete it, or the two overlap.")
}

func strList(list []string) cty.Value {
	var v []cty.Value
	for _, s := range list {
		v = append(v, cty.StringVal(s))
	}
	return cty.ListVal(v)
}

// winPackageModule converts ansible.windows.win_package: any removal by
// product_id, and the install of an EXE with a sha256 checksum. An EXE's
// product_id is its Uninstall key's name, which is often not a GUID.
func winPackageModule(in *input) ([]step, string) {
	id := in.str("product_id")
	guid := winGUID.MatchString(id)
	if guid {
		id = strings.ToUpper(id)
	}
	if in.state("present", "present", "absent") == "absent" {
		if id == "" {
			return nil, "removes a package by its path; windows_package removes by product_code, so give it the MSI's ProductCode or the EXE's Uninstall key"
		}
		in.ignore("path", "creates_path", "creates_service", "creates_version", "log_path")
		if guid {
			in.ignore("arguments")
			return one("windows_package", []attr{s("product_code", id), s("state", "absent")})
		}
		attrs := []attr{s("product_code", id), s("type", "exe"), s("state", "absent")}
		args, reason := in.winArguments()
		if reason != "" {
			return nil, reason
		}
		if len(args) > 0 {
			attrs = append(attrs, attr{key: "uninstall_arguments", val: strList(args)})
		}
		return one("windows_package", attrs)
	}
	path := in.str("path")
	algo, sum := strings.ToLower(in.str("checksum_algorithm")), strings.ToLower(in.str("checksum"))
	if in.problem != "" {
		return nil, in.problem
	}
	// Ansible's checksum is optional, and sha1 unless it says otherwise; Conn3x installs only what it can check.
	if algo != "sha256" || !sha256HexRe.MatchString(sum) {
		return nil, "has no sha256 checksum (checksum with checksum_algorithm: sha256); write a windows_package with product_code, source or url, and sha256"
	}
	if !strings.HasSuffix(strings.ToLower(path), ".exe") || id == "" {
		return nil, "isn't an EXE with a product_id; write a windows_package with product_code, source or url, and sha256"
	}
	from := "source"
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		from = "url"
	} else if !winAbsolute.MatchString(path) {
		return nil, "installs from a path that's neither a URL nor a local absolute path; windows_package takes a url or a source on the host"
	}
	attrs := []attr{s("product_code", id), s(from, path), s("sha256", sum)}
	args, reason := in.winArguments()
	if reason != "" {
		return nil, reason
	}
	if len(args) > 0 {
		attrs = append(attrs, attr{key: "arguments", val: strList(args)})
	}
	if in.has("expected_return_code") {
		var codes []cty.Value
		for _, c := range in.list("expected_return_code") {
			n, err := strconv.ParseInt(c, 10, 32)
			if err != nil {
				return nil, fmt.Sprintf("has the expected_return_code %q, which isn't a whole number", c)
			}
			codes = append(codes, cty.NumberIntVal(n))
		}
		attrs = append(attrs, attr{key: "success_exit_codes", val: cty.ListVal(codes)})
	}
	return one("windows_package", attrs)
}

// winArguments reads win_package's arguments: a list, an argument each, or a
// string, which Ansible passes as it is and is split here at spaces only
// when it has no quotes for that to get wrong.
func (in *input) winArguments() ([]string, string) {
	n, ok := in.args["arguments"]
	if !ok {
		return nil, ""
	}
	if n.Kind == yaml.SequenceNode {
		return in.list("arguments"), ""
	}
	v := in.str("arguments")
	if strings.Contains(v, `"`) {
		return nil, "has quotes in its arguments string; write arguments as a list, one argument per item"
	}
	return strings.Fields(v), ""
}

var (
	winTaskTriggers = map[string]string{"boot": "boot", "logon": "logon", "daily": "daily", "time": "once"}
	winTaskTime     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`)
	winAbsolute     = regexp.MustCompile(`^[A-Za-z]:\\`)
	winGUID         = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
)

// winSubMap reads one entry of a list of maps, refusing any key not in keys,
// so nothing a task sets is dropped without a person seeing it.
func (in *input) winSubMap(list string, n *yaml.Node, keys ...string) (map[string]string, string) {
	out := map[string]string{}
	for k, v := range mapping(n) {
		if !slices.Contains(keys, k) {
			return nil, fmt.Sprintf("sets %s in %s, which Conn3x has no setting for", k, list)
		}
		out[k] = in.render(list, scalar(v))
	}
	return out, ""
}

func winScheduledTaskModule(in *input) ([]step, string) {
	if in.state("present", "present", "absent") == "absent" {
		return nil, "removes a task; Conn3x deletes a windows_scheduled_task when its step goes, so there's nothing to convert this to yet"
	}
	actions := seq(in.args["actions"])
	in.used["actions"] = true
	if len(actions) != 1 {
		return nil, "has other than one action; windows_scheduled_task runs one program"
	}
	act, reason := in.winSubMap("actions", actions[0], "path", "arguments", "working_directory")
	if reason != "" {
		return nil, reason
	}
	if !winAbsolute.MatchString(act["path"]) {
		return nil, "runs a program without its full path; windows_scheduled_task needs one, such as C:\\Windows\\System32\\cmd.exe"
	}
	user := in.str("username")
	if user == "" {
		return nil, "doesn't name the user it runs as; windows_scheduled_task needs user"
	}
	switch lt := in.str("logon_type"); lt {
	case "", "service_account", "password", "s4u":
	default:
		return nil, fmt.Sprintf("has the logon_type %q, which windows_scheduled_task doesn't offer", lt)
	}
	attrs := []attr{s("name", in.str("name"))}
	attrs = in.optional(attrs, "path", "path")
	attrs = in.optional(attrs, "description", "description")
	attrs = append(attrs, s("execute", act["path"]))
	if v := act["arguments"]; v != "" {
		attrs = append(attrs, s("arguments", v))
	}
	if v := act["working_directory"]; v != "" {
		attrs = append(attrs, s("working_directory", v))
	}
	attrs = append(attrs, s("user", user))
	if rl := in.str("run_level"); rl != "" {
		attrs = append(attrs, s("run_level", rl))
	}
	if in.has("enabled") {
		attrs = append(attrs, attr{key: "enabled", val: cty.BoolVal(in.bool("enabled", true))})
	}
	var blocks []stepBlock
	in.used["triggers"] = true
	for _, n := range seq(in.args["triggers"]) {
		tr, reason := in.winSubMap("triggers", n, "type", "start_boundary", "days_interval")
		if reason != "" {
			return nil, reason
		}
		kind, ok := winTaskTriggers[tr["type"]]
		if !ok {
			return nil, fmt.Sprintf("has a %q trigger, which windows_scheduled_task doesn't offer", tr["type"])
		}
		b := []attr{s("type", kind)}
		if at := tr["start_boundary"]; at != "" && kind != "boot" && kind != "logon" {
			if !winTaskTime.MatchString(at) {
				return nil, "has a start_boundary that isn't a plain local time such as 2026-01-01T03:00:00"
			}
			b = append(b, s("at", at))
		}
		if d := tr["days_interval"]; d != "" {
			n, err := strconv.Atoi(d)
			if err != nil {
				return nil, "has a days_interval that isn't a number"
			}
			b = append(b, attr{key: "days_interval", val: cty.NumberIntVal(int64(n))})
		}
		blocks = append(blocks, stepBlock{name: "trigger", attrs: b})
	}
	var notes []string
	if in.has("password") {
		in.ignore("password", "update_password")
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	if windows.IsInterpreter(act["path"]) {
		attrs = append(attrs, attr{key: "allow_interpreter", val: cty.True})
		notes = append(notes, "TODO(convert): This task runs an interpreter. Conn3x checks paths it can see in arguments, not code inside them: make sure every script it runs is admin-only.")
	}
	return []step{{module: "windows_scheduled_task", attrs: attrs, blocks: blocks, notes: notes}}, ""
}

// winIISPoolAttributes are the app pool attributes windows_iis_app_pool sets,
// by their IIS names, which both Ansible collections use.
var winIISPoolAttributes = map[string]string{
	"managedRuntimeVersion": "managed_runtime_version", "managedPipelineMode": "pipeline_mode", "processModel.identityType": "identity",
}

// winIISState maps a pool or site state; restarted and absent have no step.
func (in *input) winIISState(def string) (string, string) {
	switch st := in.state(def, "present", "started", "stopped", "absent", "restarted"); st {
	case "absent":
		return "", "removes it; Conn3x deletes it when its step goes, so there's nothing to convert this to yet"
	case "restarted":
		return "", "restarts it on every run, which a step doesn't do"
	case "stopped":
		return "stopped", ""
	}
	return "", ""
}

// win_iis_webapppool, and microsoft.iis.web_app_pool, which replaces it.
func winIISAppPoolModule(in *input) ([]step, string) {
	state, reason := in.winIISState("present")
	if reason != "" {
		return nil, reason
	}
	attrs := []attr{s("name", in.str("name"))}
	if state != "" {
		attrs = append(attrs, s("state", state))
	}
	if n, ok := in.args["attributes"]; ok {
		in.used["attributes"] = true
		if n.Kind != yaml.MappingNode {
			return nil, "gives attributes as text; write them as a map"
		}
		m := mapping(n)
		for _, k := range sortedKeys(m) {
			to, ok := winIISPoolAttributes[k]
			if !ok {
				return nil, fmt.Sprintf("sets the attribute %s, which windows_iis_app_pool has no setting for", k)
			}
			v := in.render("attributes", scalar(m[k]))
			if to == "pipeline_mode" {
				v = strings.ToLower(v)
			}
			attrs = append(attrs, s(to, v))
		}
	}
	return one("windows_iis_app_pool", attrs)
}

// win_iis_website takes one binding as port, ip and hostname.
func winIISWebsiteModule(in *input) ([]step, string) {
	state, reason := in.winIISState("started")
	if reason != "" {
		return nil, reason
	}
	if !in.has("port") {
		return nil, "has no port; a windows_iis_site needs at least one binding"
	}
	port, err := strconv.Atoi(in.str("port"))
	if err != nil {
		return nil, "has a port that isn't a number"
	}
	b := []attr{{key: "port", val: cty.NumberIntVal(int64(port))}}
	if ip := in.str("ip"); ip != "" && ip != "*" {
		b = append(b, s("ip", ip))
	}
	b = in.optional(b, "host_header", "hostname")
	steps, reason := in.winIISSite(state, []stepBlock{{name: "binding", attrs: b}})
	if reason == "" {
		steps[0].notes = append(steps[0].notes, "TODO(convert): Ansible used port, ip and hostname only when it made the site. Here they're all of its bindings, so apply removes any other, such as one win_iis_webbinding added. Add a binding block for each one the site needs.")
	}
	return steps, reason
}

// microsoft.iis.website takes its bindings as bindings.set.
func winWebsiteModule(in *input) ([]step, string) {
	state, reason := in.winIISState("started")
	if reason != "" {
		return nil, reason
	}
	in.used["bindings"] = true
	m := mapping(in.args["bindings"])
	if len(m) != 1 || m["set"] == nil {
		return nil, "doesn't give its bindings as bindings.set; windows_iis_site needs the whole list"
	}
	var blocks []stepBlock
	for _, n := range seq(m["set"]) {
		bm, reason := in.winSubMap("bindings", n, "ip", "port", "hostname", "protocol")
		if reason != "" {
			return nil, reason
		}
		if p := bm["protocol"]; p != "" && p != "http" {
			return nil, "has an https binding; windows_iis_site supports http only for now"
		}
		port, err := strconv.Atoi(bm["port"])
		if err != nil {
			return nil, "has a binding without a numeric port"
		}
		b := []attr{{key: "port", val: cty.NumberIntVal(int64(port))}}
		if ip := bm["ip"]; ip != "" && ip != "*" {
			b = append(b, s("ip", ip))
		}
		if h := bm["hostname"]; h != "" {
			b = append(b, s("host_header", h))
		}
		blocks = append(blocks, stepBlock{name: "binding", attrs: b})
	}
	if len(blocks) == 0 {
		return nil, "has no bindings; a windows_iis_site needs at least one"
	}
	return in.winIISSite(state, blocks)
}

func (in *input) winIISSite(state string, blocks []stepBlock) ([]step, string) {
	if !in.has("physical_path") {
		return nil, "has no physical_path; windows_iis_site needs one"
	}
	attrs := []attr{s("name", in.str("name")), s("physical_path", in.str("physical_path"))}
	attrs = in.optional(attrs, "app_pool", "application_pool")
	if state != "" {
		attrs = append(attrs, s("state", state))
	}
	// Apply checks who can change the folder; a converted one usually fails that.
	note := "TODO(convert): Apply refuses a physical_path anyone but administrators can change, which a new folder with only inherited rules is, under C:\\inetpub or at the top of C:. Give its windows_directory acl blocks: SYSTEM and Administrators full, IIS_IUSRS and IUSR read."
	return []step{{module: "windows_iis_site", attrs: attrs, blocks: blocks, notes: []string{note}}}, ""
}

// winDomainModule converts microsoft.ad.domain and ansible.windows.win_domain,
// which both make a new forest.
func winDomainModule(in *input) ([]step, string) {
	if in.has("install_dns") && !in.bool("install_dns", true) {
		return nil, "makes a forest without DNS; windows_ad_forest always installs it"
	}
	for _, k := range []string{"domain_mode", "forest_mode", "create_dns_delegation", "dns_delegation_credential"} {
		if in.has(k) {
			return nil, "sets " + k + ", which windows_ad_forest doesn't offer yet; promote with Windows' defaults or by hand"
		}
	}
	attrs := []attr{s("domain_name", in.str("dns_domain_name"))}
	attrs = in.optional(attrs, "netbios_name", "domain_netbios_name")
	attrs = in.optional(attrs, "database_path", "database_path")
	attrs = in.optional(attrs, "log_path", "log_path")
	attrs = in.optional(attrs, "sysvol_path", "sysvol_path")
	// Never read, so a password can't end up in the output.
	in.ignore("safe_mode_password", "install_dns")
	forest := step{module: "windows_ad_forest", attrs: attrs, suffix: "forest",
		notes: []string{"TODO(convert): Set safe_mode_password_wo from an ephemeral variable. The task's password isn't copied here."}}
	return in.thenReboot(forest, true)
}

// winUpdateCategories are Windows Update's classifications by the names
// win_updates compares them with, lowercased; a windows_update category is
// the same name without its spaces.
var winUpdateCategories = []string{
	"applications", "connectors", "critical updates", "definition updates", "developer kits",
	"drivers", "feature packs", "guidance", "security updates", "service packs", "tools",
	"update rollups", "updates", "upgrades",
}

// winUpdateAliases are the run-together names win_updates.ps1 turns into
// Windows' own before it compares them.
var winUpdateAliases = map[string]string{
	"criticalupdates": "critical updates", "definitionupdates": "definition updates",
	"developerkits": "developer kits", "featurepacks": "feature packs",
	"securityupdates": "security updates", "servicepacks": "service packs",
	"updaterollups": "update rollups",
}

var winKB = regexp.MustCompile(`(?i)^KB[0-9]{6,8}$`)

// winUpdatesModule converts ansible.windows.win_updates. It installs one
// round of updates; with reboot, a windows_reboot step follows, but Ansible
// then searched and installed again until nothing was left, where Conn3x
// installs the rest at the next apply.
func winUpdatesModule(in *input) ([]step, string) {
	switch st := in.str("state"); st {
	case "", "installed":
	case "searched":
		in.ignore("category_names", "accept_list", "reject_list", "whitelist", "blacklist", "reboot", "reboot_timeout",
			"server_selection", "log_path", "skip_optional", "use_scheduled_task")
		return []step{{notes: []string{"win_updates with state searched only lists updates, so it changes nothing on hosts and is left out. A windows_update step's plan lists what's waiting in pending."}}}, ""
	case "downloaded":
		return nil, "only downloads updates, and windows_update installs them"
	default:
		return nil, fmt.Sprintf("state %q has no Conn3x equivalent here", st)
	}
	for _, c := range []struct{ key, why string }{
		{"log_path", "writes Windows Update's log to log_path, which windows_update doesn't"},
		{"maximum_retries_on_failed_updates", "retries updates that didn't take after a reboot, which windows_update doesn't"},
	} {
		if in.has(c.key) {
			return nil, c.why
		}
	}
	if sel := in.str("server_selection"); sel != "" && sel != "default" {
		return nil, fmt.Sprintf("has server_selection %s, and windows_update always uses the host's own update source", sel)
	}
	if in.bool("skip_optional", false) {
		return nil, "sets skip_optional, which windows_update has no setting for"
	}
	in.ignore("server_selection", "skip_optional", "use_scheduled_task")

	// Ansible's default is these three; windows_update's leaves out rollups.
	names := []string{"CriticalUpdates", "SecurityUpdates", "UpdateRollups"}
	if in.has("category_names") {
		names = in.list("category_names")
	}
	var cats []string
	seen := map[string]bool{}
	add := func(full string) {
		c := ""
		for _, w := range strings.Fields(full) {
			c += strings.ToUpper(w[:1]) + w[1:]
		}
		if !seen[c] {
			seen[c] = true
			cats = append(cats, c)
		}
	}
	for _, n := range names {
		if n == "*" {
			for _, full := range winUpdateCategories {
				add(full)
			}
			continue
		}
		full := strings.ToLower(n)
		if a, ok := winUpdateAliases[full]; ok {
			full = a
		}
		if !slices.Contains(winUpdateCategories, full) {
			return nil, fmt.Sprintf("names the category %q, which windows_update has no category for; win_updates also matches products, such as Windows Server 2019, and those have no equivalent", n)
		}
		add(full)
	}
	vals := make([]cty.Value, len(cats))
	for i, c := range cats {
		vals[i] = cty.StringVal(c)
	}
	attrs := []attr{{key: "categories", val: cty.ListVal(vals)}}

	for _, l := range []struct {
		to   string
		from []string
	}{
		{"accept_list", []string{"accept_list", "whitelist"}},
		{"reject_list", []string{"reject_list", "blacklist"}},
	} {
		if in.has(l.from[0]) && in.has(l.from[1]) {
			return nil, fmt.Sprintf("sets both %s and its old name %s, and Ansible uses only one of them", l.from[0], l.from[1])
		}
		for _, from := range l.from {
			if !in.has(from) {
				continue
			}
			var kbs []cty.Value
			for _, e := range in.list(from) {
				if !winKB.MatchString(e) {
					return nil, fmt.Sprintf("has %q in %s; win_updates takes titles and patterns there too, and windows_update only KB numbers", e, from)
				}
				kbs = append(kbs, cty.StringVal(strings.ToUpper(e)))
			}
			if len(kbs) > 0 {
				attrs = append(attrs, attr{key: l.to, val: cty.ListVal(kbs)})
			}
		}
	}

	update := step{module: "windows_update", attrs: attrs, suffix: "updates"}
	if !in.bool("reboot", false) {
		in.ignore("reboot_timeout")
		return []step{update}, ""
	}
	update.notes = []string{"Ansible installed, rebooted and searched again until nothing was left. This installs one round each apply: what the reboot unlocks shows in pending at the next plan, and the next apply installs it."}
	steps, why := in.thenReboot(update, false)
	if why != "" {
		return nil, why
	}
	// win_updates waits 1200 seconds for the host by default, and
	// windows_reboot 10 minutes, so the default is written out too.
	if !in.has("reboot_timeout") {
		steps[1].attrs = append(steps[1].attrs, s("timeout", "1200s"))
	}
	return steps, ""
}

// thenReboot follows a step that leaves a reboot pending with the reboot,
// when the task asked Ansible to reboot, since Conn3x modules never do. With
// adws, it then waits for AD, because sshd answers before AD does.
func (in *input) thenReboot(first step, adws bool) ([]step, string) {
	if !in.bool("reboot", false) {
		in.ignore("reboot_timeout")
		return []step{first}, ""
	}
	reboot := []attr{{key: "only_if_pending", val: cty.True}}
	if in.has("reboot_timeout") {
		secs, err := strconv.Atoi(in.str("reboot_timeout"))
		if err != nil || secs <= 0 {
			return nil, "has a reboot_timeout that isn't a positive number of seconds"
		}
		reboot = append(reboot, s("timeout", fmt.Sprintf("%ds", secs)))
	}
	steps := []step{first, {module: "windows_reboot", suffix: "reboot", attrs: reboot}}
	if adws {
		steps = append(steps, step{module: "windows_wait_for", suffix: "adws", attrs: []attr{{key: "port", val: cty.NumberIntVal(9389)}}})
	}
	return steps, ""
}

// winMembershipModule converts microsoft.ad.membership and
// ansible.windows.win_domain_membership, which join a domain or leave one.
func winMembershipModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "domain" {
		return nil, fmt.Sprintf("has state %q; windows_domain_membership only joins a domain, and Conn3x never takes a host out of one", st)
	}
	for _, c := range []struct{ key, why string }{
		{"offline_join_blob", "joins offline with a blob, which windows_domain_membership doesn't do; join with an account instead"},
		{"hostname", "renames the host as it joins, which Conn3x doesn't do on Windows yet"},
		{"domain_server", "names the domain controller to join through, which windows_domain_membership doesn't offer yet"},
	} {
		if in.has(c.key) {
			return nil, c.why
		}
	}
	if !in.has("domain_admin_user") {
		return nil, "has no domain_admin_user; windows_domain_membership joins with an account named in username"
	}
	attrs := []attr{s("domain", in.str("dns_domain_name")), s("username", in.str("domain_admin_user"))}
	attrs = in.optional(attrs, "ou", "domain_ou_path")
	// Never read, so a password can't end up in the output.
	in.ignore("domain_admin_password", "workgroup_name")
	join := step{module: "windows_domain_membership", attrs: attrs, suffix: "join",
		notes: []string{"TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here."}}
	return in.thenReboot(join, false)
}

// winDCModule converts microsoft.ad.domain_controller and
// ansible.windows.win_domain_controller, which promote another domain
// controller or demote one.
func winDCModule(in *input) ([]step, string) {
	if st := in.str("state"); st != "domain_controller" {
		return nil, fmt.Sprintf("has state %q; windows_ad_domain_controller only promotes, and Conn3x never demotes a domain controller", st)
	}
	if in.has("install_dns") && !in.bool("install_dns", true) {
		return nil, "promotes without DNS; windows_ad_domain_controller always installs it"
	}
	if in.bool("read_only", false) {
		return nil, "makes a read-only domain controller, which windows_ad_domain_controller doesn't offer yet"
	}
	for _, k := range []string{"site_name", "install_media_path", "replication_source_dc"} {
		if in.has(k) {
			return nil, "sets " + k + ", which windows_ad_domain_controller doesn't offer yet; promote with Windows' defaults or by hand"
		}
	}
	if !in.has("domain_admin_user") {
		return nil, "has no domain_admin_user; windows_ad_domain_controller promotes with an account named in username"
	}
	attrs := []attr{s("domain_name", in.str("dns_domain_name")), s("username", in.str("domain_admin_user"))}
	attrs = in.optional(attrs, "database_path", "database_path")
	attrs = in.optional(attrs, "log_path", "domain_log_path")
	attrs = in.optional(attrs, "sysvol_path", "sysvol_path")
	// Never read, so a password can't end up in the output.
	in.ignore("domain_admin_password", "safe_mode_password", "local_admin_password", "install_dns", "read_only")
	dc := step{module: "windows_ad_domain_controller", attrs: attrs, suffix: "dc",
		notes: []string{"TODO(convert): Set password_wo and safe_mode_password_wo from ephemeral variables. The task's passwords aren't copied here."}}
	return in.thenReboot(dc, true)
}

// winChildDomainModule converts microsoft.ad.domain_child, which makes a
// child domain under one in the forest, or a new tree in it.
func winChildDomainModule(in *input) ([]step, string) {
	tree := in.str("domain_type") == "tree"
	if t := in.str("domain_type"); t != "" && t != "child" && t != "tree" {
		return nil, fmt.Sprintf("has domain_type %q; windows_ad_domain makes a child or a tree", t)
	}
	parent := in.str("parent_domain_name")
	if tree && parent == "" {
		return nil, "makes a tree without parent_domain_name; windows_ad_domain needs the forest domain the tree joins"
	}
	if _, derived, _ := strings.Cut(in.str("dns_domain_name"), "."); !tree && parent != "" && !strings.EqualFold(parent, derived) {
		return nil, fmt.Sprintf("puts the child under %s, not under the domain its name says; windows_ad_domain takes a child's parent from its name", parent)
	}
	if in.has("install_dns") && !in.bool("install_dns", true) {
		return nil, "makes the domain without DNS; windows_ad_domain always installs it"
	}
	for _, k := range []string{"domain_mode", "create_dns_delegation", "site_name", "replication_source_dc"} {
		if in.has(k) {
			return nil, "sets " + k + ", which windows_ad_domain doesn't offer yet; make the domain with Windows' defaults or by hand"
		}
	}
	if !in.has("domain_admin_user") {
		return nil, "has no domain_admin_user; windows_ad_domain makes the domain with an account named in username"
	}
	user := in.str("domain_admin_user")
	if !dnsQualified(user) {
		return nil, fmt.Sprintf("names the account as %q; windows_ad_domain needs it with its domain's DNS name, such as admin@lab.example.com or lab.example.com\\admin", user)
	}
	attrs := []attr{s("domain_name", in.str("dns_domain_name"))}
	if tree {
		attrs = append(attrs, s("domain_type", "tree"), s("parent_domain_name", parent))
	}
	attrs = append(attrs, s("username", user))
	attrs = in.optional(attrs, "database_path", "database_path")
	attrs = in.optional(attrs, "log_path", "log_path")
	attrs = in.optional(attrs, "sysvol_path", "sysvol_path")
	// Never read, so a password can't end up in the output.
	in.ignore("domain_admin_password", "safe_mode_password", "install_dns", "domain_type", "parent_domain_name")
	child := step{module: "windows_ad_domain", attrs: attrs, suffix: "domain",
		notes: []string{"TODO(convert): Set password_wo and safe_mode_password_wo from ephemeral variables. The task's passwords aren't copied here."}}
	return in.thenReboot(child, true)
}

// dnsQualified reports whether an account is named by its domain's DNS name,
// as admin@lab.example.com or lab.example.com\admin, not LAB\admin.
func dnsQualified(user string) bool {
	if name, domain, ok := strings.Cut(user, "@"); ok {
		return name != "" && strings.Contains(domain, ".")
	}
	domain, name, ok := strings.Cut(user, `\`)
	return ok && name != "" && strings.Contains(domain, ".")
}

func winDNSClientModule(in *input) ([]step, string) {
	adapters := in.list("adapter_names")
	if len(adapters) != 1 || strings.ContainsAny(adapters[0], "*?[]`") {
		return nil, "names several adapters, all of them, or one with wildcard characters; give each a windows_dns_client step with its exact name, or leave interface unset for the one with the default route"
	}
	servers := in.list("dns_servers")
	if len(servers) == 0 {
		servers = in.list("ipv4_addresses")
	}
	if len(servers) == 0 {
		return nil, "resets DNS to DHCP, which windows_dns_client doesn't do"
	}
	vals := make([]cty.Value, len(servers))
	for i, v := range servers {
		vals[i] = cty.StringVal(v)
	}
	return one("windows_dns_client", []attr{s("interface", adapters[0]), {key: "servers", val: cty.ListVal(vals)}})
}

// adCommon refuses what the microsoft.ad modules and their community.windows
// forerunners share and Conn3x doesn't do: removal by state, and reaching
// another server or using other credentials. Conn3x runs these on a domain
// controller as its login. A sam_account_name other than name goes to a
// person too, as Conn3x uses one name for both.
func (in *input) adCommon(what string) string {
	if in.state("present", "present", "absent") == "absent" {
		return fmt.Sprintf("removes a %s; Conn3x deletes one with on_remove = \"delete\" when its step goes, so there's nothing to convert this to yet", what)
	}
	for _, k := range []string{"domain_server", "domain_username", "domain_password", "domain_credentials"} {
		if in.has(k) {
			return "sets " + k + "; Conn3x runs AD steps on a domain controller as its own login, so run the step there"
		}
	}
	if in.has("identity") {
		return "finds the object by identity, to rename or move it; Conn3x finds it by name"
	}
	if in.has("sam_account_name") && !strings.EqualFold(in.str("sam_account_name"), in.str("name")) {
		return "gives a sam_account_name other than its name; Conn3x uses one name for both"
	}
	return ""
}

// adPath adds path, unless it's the module's way of saying the default.
func (in *input) adPath(attrs []attr, from ...string) []attr {
	for _, f := range from {
		if in.has(f) {
			if p := in.str(f); p != "microsoft.ad.default_path" {
				return append(attrs, s("path", p))
			}
		}
	}
	return attrs
}

func (in *input) adBool(attrs []attr, to, from string) []attr {
	if in.has(from) {
		return append(attrs, attr{key: to, val: cty.BoolVal(in.bool(from, false))})
	}
	return attrs
}

// winADOUModule converts microsoft.ad.ou.
func winADOUModule(in *input) ([]step, string) {
	if why := in.adCommon("OU"); why != "" {
		return nil, why
	}
	attrs := in.adPath([]attr{s("name", in.str("name"))}, "path")
	attrs = in.optional(attrs, "description", "description")
	attrs = in.adBool(attrs, "protected", "protect_from_deletion")
	return one("windows_ad_ou", attrs)
}

// adMember is a member windows_ad_group can take: a sAMAccountName, not a DN,
// a UPN, DOMAIN\name, a SID or a GUID.
var adMember = regexp.MustCompile(`^[^"/\\\[\]:;|=,+*?<>@{}]{1,256}$`)

// winADGroupModule converts microsoft.ad.group and community.windows'
// win_domain_group.
func winADGroupModule(in *input) ([]step, string) {
	if why := in.adCommon("group"); why != "" {
		return nil, why
	}
	attrs := in.adPath([]attr{s("name", in.str("name"))}, "path", "organizational_unit", "ou")
	if in.has("scope") {
		attrs = append(attrs, s("scope", strings.ToLower(in.str("scope"))))
	}
	if in.has("category") {
		attrs = append(attrs, s("category", strings.ToLower(in.str("category"))))
	}
	attrs = in.optional(attrs, "description", "description")
	n, ok := in.args["members"]
	if !ok {
		return one("windows_ad_group", attrs)
	}
	in.used["members"] = true
	m := mapping(n)
	if n.Kind != yaml.MappingNode {
		return nil, "gives members that aren't add, set or remove lists"
	}
	if _, ok := m["remove"]; ok {
		return nil, "takes members out by name; windows_ad_group adds them, or keeps the complete list with authoritative = true"
	}
	if a := scalar(m["lookup_failure_action"]); a != "" && a != "fail" {
		return nil, "sets lookup_failure_action " + a + "; windows_ad_group fails on a member that doesn't exist"
	}
	list, auth := m["add"], false
	if set, ok := m["set"]; ok {
		if list != nil {
			return nil, "both adds and sets members; pick one"
		}
		list, auth = set, true
	}
	for k := range m {
		if k != "add" && k != "set" && k != "lookup_failure_action" {
			return nil, "sets " + k + " in members, which windows_ad_group has no setting for"
		}
	}
	vals := []cty.Value{}
	for _, e := range seq(list) {
		v := in.render("members", scalar(e))
		if e.Kind != yaml.ScalarNode || !adMember.MatchString(v) {
			return nil, "names a member by something other than its sAMAccountName, such as a DN, DOMAIN\\name, a UPN or a SID; windows_ad_group takes names such as alice or web1$"
		}
		vals = append(vals, cty.StringVal(v))
	}
	if len(vals) == 0 && !auth {
		return one("windows_ad_group", attrs)
	}
	if len(vals) == 0 {
		attrs = append(attrs, attr{key: "members", val: cty.ListValEmpty(cty.String)})
	} else {
		attrs = append(attrs, attr{key: "members", val: cty.ListVal(vals)})
	}
	if auth {
		attrs = append(attrs, attr{key: "authoritative", val: cty.True})
	}
	return one("windows_ad_group", attrs)
}

// winADUserModule converts microsoft.ad.user and community.windows'
// win_domain_user.
func winADUserModule(in *input) ([]step, string) {
	if in.str("state") == "query" {
		return nil, "only queries a user, which a step doesn't do"
	}
	if why := in.adCommon("user"); why != "" {
		return nil, why
	}
	if in.has("groups") {
		return nil, "sets groups; give each group a windows_ad_group step with this user in its members"
	}
	attrs := in.adPath([]attr{s("name", in.str("name"))}, "path")
	attrs = in.optional(attrs, "upn", "upn")
	attrs = in.optional(attrs, "given_name", "firstname")
	attrs = in.optional(attrs, "surname", "surname", "lastname")
	attrs = in.optional(attrs, "display_name", "display_name")
	attrs = in.optional(attrs, "description", "description")
	attrs = in.adBool(attrs, "enabled", "enabled")
	attrs = in.adBool(attrs, "password_never_expires", "password_never_expires")
	// Never read, so a password can't end up in the output. Conn3x sets one
	// when the user is made and when it changes, whatever update_password says.
	in.ignore("update_password")
	var notes []string
	if in.has("password") {
		in.ignore("password")
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	return one("windows_ad_user", attrs, notes...)
}

// winShareModule converts ansible.windows.win_share. Its full, change and
// read are comma-separated accounts, and with rule_action set, the default,
// they're the share's whole set of Allow entries, which is what the three
// lists are to windows_share, so all three are always written, empty or
// not. As in Ansible, an account gets only its highest right. win_share
// also sets enumeration, caching and encryption on every run, which
// windows_share leaves alone: other values go to review, the defaults get
// a note.
func winShareModule(in *input) ([]step, string) {
	in.state("present", "present")
	for key, why := range map[string]string{
		"deny":       "sets deny entries, which a windows_share step leaves alone",
		"scope_name": "sets scope_name, which a windows_share step doesn't",
	} {
		if in.has(key) {
			return nil, why
		}
	}
	if r := in.str("rule_action"); r != "" && r != "set" {
		return nil, "sets rule_action: " + r + ", so Ansible keeps grants it isn't given; a windows_share step's lists are the whole set"
	}
	if in.bool("list", false) {
		return nil, "sets list: yes, turning access-based enumeration off, which a windows_share step doesn't manage"
	}
	if c := in.str("caching_mode"); c != "" && c != "Manual" {
		return nil, "sets caching_mode " + c + ", which a windows_share step doesn't manage"
	}
	if in.bool("encrypt", false) {
		return nil, "sets encrypt, which a windows_share step doesn't manage"
	}
	in.ignore("list", "caching_mode", "encrypt", "rule_action")
	// Ansible sets the description to "" when the task gives none.
	attrs := []attr{s("name", in.str("name")), s("path", in.str("path")), s("description", in.str("description"))}
	seen := map[string]bool{}
	for _, right := range []string{"full", "change", "read"} {
		vals := []cty.Value{}
		for _, a := range strings.Split(in.str(right), ",") {
			if a = strings.TrimSpace(a); a != "" && !seen[strings.ToLower(a)] {
				seen[strings.ToLower(a)] = true
				vals = append(vals, cty.StringVal(a))
			}
		}
		v := cty.ListValEmpty(cty.String)
		if len(vals) > 0 {
			v = cty.ListVal(vals)
		}
		attrs = append(attrs, attr{key: right + "_access", val: v})
	}
	return one("windows_share", attrs, "win_share also turns on access-based enumeration, sets caching to Manual and turns encryption off on every run; a windows_share step leaves those as the share has them.")
}

// winDNSRecordModule converts win_dns_record for the five record types
// windows_dns_record has. Ansible's value is the name's whole set of
// records of the type, as values is, and its ttl defaults to 3600 too.
func winDNSRecordModule(in *input) ([]step, string) {
	if st := in.state("present", "present"); st != "present" {
		return nil, "has state " + st + ", which removes every record for the name; a windows_dns_record step does that only with on_remove = \"delete\" when it goes"
	}
	typ := in.str("type")
	if !slices.Contains([]string{"A", "AAAA", "CNAME", "PTR", "TXT"}, typ) {
		return nil, "makes a " + typ + " record; a windows_dns_record step makes A, AAAA, CNAME, PTR and TXT"
	}
	for _, key := range []string{"computer_name", "zone_scope"} {
		if in.has(key) {
			return nil, "sets " + key + ", and a windows_dns_record step works on the zone of the server it runs on"
		}
	}
	for _, key := range []string{"aging", "allow_update_any"} {
		if in.bool(key, false) {
			return nil, "sets " + key + ", which a windows_dns_record step doesn't"
		}
	}
	in.ignore("aging", "allow_update_any")
	vals := []cty.Value{}
	key := "value"
	if !in.has(key) {
		key = "values" // Ansible's alias
	}
	for _, v := range in.list(key) {
		vals = append(vals, cty.StringVal(v))
	}
	if len(vals) == 0 {
		return nil, "sets no value"
	}
	attrs := []attr{s("zone", in.str("zone")), s("name", in.str("name")), s("type", typ), {key: "values", val: cty.ListVal(vals)}}
	if in.has("ttl") {
		attrs = append(attrs, in.number("ttl"))
	}
	return one("windows_dns_record", attrs, "win_dns_record also removes a record whose aging differs from its aging setting, off unless set; a windows_dns_record step doesn't look at aging, so an aged record stays.")
}

// winCertificateStoreModule converts win_certificate_store for a file
// imported into a store, or taken out of it, as windows_certificate does.
// The password never reaches the output: a note says to set password_wo
// from an ephemeral variable, as for database passwords.
func winCertificateStoreModule(in *input) ([]step, string) {
	st := in.state("present", "present", "absent")
	if !in.has("path") {
		return nil, "names no path, only a thumbprint; a windows_certificate step works from the certificate's file"
	}
	if t := in.str("store_type"); t != "" && t != "system" {
		return nil, "uses a " + t + " store; a windows_certificate step uses the system stores"
	}
	if k := in.str("key_storage"); k != "" && k != "default" {
		return nil, "sets key_storage " + k + ", which a windows_certificate step doesn't"
	}
	in.ignore("thumbprint", "file_type", "store_type", "key_storage")
	attrs := []attr{s("path", in.str("path")), s("store_name", cmp.Or(in.str("store_name"), "My"))}
	attrs = in.optional(attrs, "store_location", "store_location")
	var notes []string
	if st == "absent" {
		attrs = append(attrs, s("state", "absent"))
	}
	if in.has("password") {
		in.ignore("password")
		notes = append(notes, "TODO(convert): Set password_wo from an ephemeral variable. The task's password isn't copied here.")
	}
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(in.str("path"), `\`, "/")))
	if (ext == ".pfx" || ext == ".p12") && in.bool("key_exportable", true) && st == "present" {
		notes = append(notes, "Ansible marks a PFX's private key exportable unless key_exportable is no; a windows_certificate step imports it not exportable.")
	}
	in.ignore("key_exportable")
	return one("windows_certificate", attrs, notes...)
}

// dscBuiltins are the resources PSDesiredStateConfiguration has in Windows
// PowerShell 5.1, per about_DesiredStateConfiguration, less Script, whose
// properties are code, and the WaitFor ones, which wait on other nodes.
// win_dsc finds a resource by name alone; windows_dsc also needs its module.
var dscBuiltins = []string{"Archive", "Environment", "File", "Group", "Log", "Package", "Registry", "Service", "User", "WindowsFeature", "WindowsOptionalFeature", "WindowsProcess"}

// winDSCModule converts win_dsc for a built-in resource whose options are
// plain values. A credential, given as two options ending in _username and
// _password, and a templated value stay for review.
func winDSCModule(in *input) ([]step, string) {
	if !in.has("resource_name") {
		return nil, "has no resource_name"
	}
	name := in.str("resource_name")
	if strings.EqualFold(name, "Script") {
		return nil, "runs the Script resource, whose properties are PowerShell code; use windows_powershell"
	}
	i := slices.IndexFunc(dscBuiltins, func(b string) bool { return strings.EqualFold(b, name) })
	if i < 0 {
		return nil, "runs DSC resource " + name + ", which win_dsc finds by name alone; windows_dsc needs its module_name too"
	}
	attrs := []attr{s("resource_name", dscBuiltins[i]), s("module_name", "PSDesiredStateConfiguration")}
	if v := in.str("module_version"); v != "" && v != "latest" {
		attrs = append(attrs, s("module_version", v))
	}
	props := map[string]cty.Value{}
	for k, n := range in.args {
		if k == "resource_name" || k == "module_version" {
			continue
		}
		in.used[k] = true
		lower := strings.ToLower(k)
		if strings.HasSuffix(lower, "_username") || strings.HasSuffix(lower, "_password") {
			return nil, "sets credential " + k[:strings.LastIndex(k, "_")] + ", which goes in windows_dsc's credentials_wo; write it by hand"
		}
		if lower == "item_name" {
			k = "Name" // win_dsc's alias for Name
		}
		v, why := dscYAMLValue(in, k, n, true)
		if why != "" {
			return nil, why
		}
		props[k] = v
	}
	if len(props) == 0 {
		return nil, "sets no properties"
	}
	return one("windows_dsc", append(attrs, attr{key: "properties", val: cty.ObjectVal(props)}))
}

// dscYAMLValue is one option's value: a bool or number as YAML types it, a
// string, or a list of them.
func dscYAMLValue(in *input, key string, n *yaml.Node, list bool) (cty.Value, string) {
	switch {
	case n.Kind == yaml.SequenceNode && list:
		var out []cty.Value
		for _, e := range n.Content {
			v, why := dscYAMLValue(in, key, e, false)
			if why != "" {
				return cty.NilVal, why
			}
			out = append(out, v)
		}
		if len(out) == 0 {
			return cty.EmptyTupleVal, ""
		}
		return cty.TupleVal(out), ""
	case n.Kind != yaml.ScalarNode || n.Tag == "!!null":
		return cty.NilVal, key + " isn't a plain value or a list of them"
	case n.Tag == "!!bool":
		return cty.BoolVal(truthy(n.Value)), ""
	case n.Tag == "!!int" || n.Tag == "!!float":
		if v, err := cty.ParseNumberVal(n.Value); err == nil {
			return v, ""
		}
	}
	v := in.render(key, n.Value)
	if marks.MatchString(v) {
		return cty.NilVal, key + " is templated; windows_dsc takes it as a plain value"
	}
	return cty.StringVal(v), ""
}
