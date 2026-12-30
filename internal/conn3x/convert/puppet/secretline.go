// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// A command line can pass a secret in more ways than any list of tools
// names, so credential is blunt and fails closed: what it can't tell is a
// secret's place stays for review. It still can't see a secret in a
// tool's plain operands, such as htpasswd's or a SQL statement's, past the
// common forms below, so every converted exec notes that too.

var (
	// pProg are programs whose -p is never a password, in program
	// position; pDigits of them only when it takes a number, as a port or
	// patch's strip count.
	pProg = setOf(`mkdir cp install ssh ssh-keyscan scp tar mount ps pgrep pkill ls kill nc git sysctl patch netstat ss find systemctl
		journalctl psql pg_dump pg_restore pg_dumpall pg_basebackup pg_isready createdb dropdb iptables ip6tables semanage
		lsof firewall-cmd nft`)
	pDigits = setOf("patch psql pg_dump pg_restore pg_dumpall pg_basebackup pg_isready createdb dropdb")
	// pSub are docker's and podman's subcommands whose -p is a port.
	pSub = setOf("run create port")
	// bigP are programs whose -P takes a password.
	bigP = setOf("unzip zip 7z 7za 7zr sqlcmd bcp")
	// shKeyword are words of sh's own a program comes after.
	shKeyword = setOf("if then do else elif while until ! { ( time")
	// sshProg are the programs whose -o takes an ssh option.
	sshProg = setOf("ssh scp sftp")
	// findExec are find's actions that run a command, up to ; or +.
	findExec = setOf("-exec -execdir -ok -okdir")
	// sshOpts are ssh's -o options, which aren't secrets by name.
	sshOpts = setOf(`stricthostkeychecking userknownhostsfile globalknownhostsfile identityfile identitiesonly
		pubkeyauthentication passwordauthentication kbdinteractiveauthentication preferredauthentications
		hostkeyalgorithms pubkeyacceptedalgorithms kexalgorithms ciphers macs connecttimeout serveraliveinterval
		serveralivecountmax batchmode loglevel proxycommand proxyjump port user hostname controlmaster controlpath
		controlpersist forwardagent checkhostip updatehostkeys addkeystoagent requesttty sendenv`)
	secretPrt = setOf("pass passwd password passphrase pwd token secret auth authorization apikey requirepass masterauth")
	userFlags = setOf("-u -U --user --username --proxy-user")
	// sqlSecret is a password a SQL statement or a function call holds.
	sqlSecret = regexp.MustCompile(`(?i)identified\s+(by|with)|password\s*\(?\s*['"]`)
	ansiC     = regexp.MustCompile(`\$'((?:[^'\\]|\\.)*)'`)
)

func setOf(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// keyFlag is whether a flag's name, without its dashes and value, names a
// secret, given the value it has.
func keyFlag(name, value string) bool {
	name = strings.ToLower(name)
	switch name {
	case "password-stdin", "password-file", "passwd-stdin", "recv-key", "recv-keys":
		return false
	}
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	for _, p := range parts {
		if secretPrt[p] {
			return true
		}
	}
	if strings.Contains(strings.NewReplacer("passive", "", "bypass", "", "compass", "").Replace(name), "pass") || strings.HasSuffix(name, "pw") {
		return true
	}
	for _, w := range []string{"secret", "token", "apikey"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	if strings.HasSuffix(name, "key") {
		// A key file's path, as openssl's -key /etc/ssl/s.key, isn't one.
		file := strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasSuffix(value, ".key") || strings.HasSuffix(value, ".pem")
		return !file
	}
	return false
}

// assigns is whether a word sets a name like a secret's: NAME=value, and
// every name before an = in it, as --env=DB_PASS=x,
// --set adminPassword=x and -o username=a,password=x.
func assigns(w string) bool {
	start := 0
	for i := 0; i < len(w); i++ {
		// Secretish reads a name as words, so a,password is password.
		if w[i] == '=' {
			// The name is what's after the last , ; or space before the
			// =, as rw,user=x is user.
			name, value := w[start:i], w[i+1:]
			if k := strings.LastIndexAny(name, ", ;\t"); k >= 0 {
				name = name[k+1:]
			}
			names := []string{strings.TrimLeft(name, "-")}
			// A short flag with its value attached, as -ouser=x, names
			// user as well as ouser.
			if len(name) > 2 && name[0] == '-' && name[1] != '-' && unicode.IsLetter(rune(name[1])) {
				names = append(names, name[2:])
			}
			v, _, _ := strings.Cut(value, ",")
			for _, name := range names {
				// mount's credentials=FILE names the file that holds them.
				file := strings.EqualFold(name, "credentials") && strings.HasPrefix(value, "/")
				if !file && convert.Secretish(name) {
					return true
				}
				// user=name%password, as mount.cifs takes it, or
				// name:password.
				if (strings.EqualFold(name, "user") || strings.EqualFold(name, "username")) && strings.ContainsAny(v, "%:") {
					return true
				}
			}
			start = i + 1
		}
	}
	return false
}

// segments reads s as sh does, into lines and pipelines' commands of
// words: $'...' is decoded, quotes group words and are taken out, and a
// backslash makes the next character plain, so -p'X' is -pX, a quoted
// command stays one word, and find's \; is a word of its own.
func segments(s string) [][]string {
	s = ansiC.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.Unquote(`"` + strings.ReplaceAll(strings.ReplaceAll(m[2:len(m)-1], `\'`, `'`), `"`, `\"`) + `"`)
		if err != nil {
			return m
		}
		return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
	})
	var segs [][]string
	var words []string
	var w strings.Builder
	in, quote := false, byte(0)
	end := func() {
		if in {
			words = append(words, w.String())
		}
		w.Reset()
		in = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				w.WriteByte(c)
			}
		case c == '\\' && i+1 < len(s):
			i++
			w.WriteByte(s[i])
			in = true
		case quote == '"':
			if c == '"' {
				quote = 0
			} else {
				w.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote, in = c, true
		case c == ' ' || c == '\t' || c == '\r':
			end()
		case strings.IndexByte(";|&()`\n", c) >= 0:
			end()
			if len(words) > 0 {
				segs = append(segs, words)
			}
			words = nil
		default:
			w.WriteByte(c)
			in = true
		}
	}
	end()
	if len(words) > 0 {
		segs = append(segs, words)
	}
	return segs
}

// prog is a word in program position: where a segment starts, or where
// a wrapper such as sudo, ssh, sh -c or docker exec runs another
// program. sub is docker's or podman's subcommand. unknown is set where a
// wrapper's flag might have taken the word as its value, so the word may
// not be a program at all, and decides for nothing.
type prog struct {
	at      int
	name    string
	sub     string
	unknown bool
}

// wrapFlags are each wrapper's flags that take a value, and its operands
// before the program it runs, such as timeout's duration.
var wrapFlags = map[string]struct {
	value    map[string]bool
	operands int
}{
	"sudo":    {setOf("-u -g -C -D -h -p -r -t -U --user --group"), 0},
	"doas":    {setOf("-u -C"), 0},
	"env":     {setOf("-u -C -S --unset --chdir"), 0},
	"nohup":   {nil, 0},
	"nice":    {setOf("-n"), 0},
	"ionice":  {setOf("-c -n -p"), 0},
	"stdbuf":  {setOf("-i -o -e"), 0},
	"setsid":  {nil, 0},
	"time":    {nil, 0},
	"exec":    {setOf("-a"), 0},
	"command": {nil, 0},
	"eval":    {nil, 0},
	"timeout": {setOf("-s -k --signal --kill-after"), 1},
	"chroot":  {setOf("--userspec --groups"), 1},
	"xargs":   {setOf("-I -n -P -d -L -s -a -E --max-args --delimiter"), 0},
	"ssh":     {setOf("-p -i -l -o -F -J -b -c -D -E -e -I -L -m -O -Q -R -S -W -w"), 1},
}

// dockerValue and dockerNoValue are docker's and podman's run, create and
// exec flags that take a value, and that don't.
var (
	dockerValue = setOf(`--name -e --env --env-file -v --volume -p --publish --network --net -w --workdir -u --user -m --memory
		-l --label --mount --entrypoint --restart -h --hostname --cpus --add-host --device --log-driver --log-opt --pull
		--platform --ulimit --cap-add --cap-drop --security-opt --tmpfs --dns --expose`)
	dockerNoValue = setOf("-d -i -t -it -ti --rm --privileged --init -P --read-only --detach --interactive --tty")
)

// noValue are wrappers' flags known to take no value.
var noValue = setOf("-E -H -n -i -s -S -b -k -K -A -P -0 -r -t -x -T -N -f -q -v -4 -6 -C -l -m --")

// programs are the words in program position in words, in order.
func programs(words []string) []prog {
	var out []prog
	unknown := false
	for i := 0; i < len(words); {
		for i < len(words) && (envEntry.MatchString(words[i]) || shKeyword[words[i]]) {
			i++
		}
		if i >= len(words) {
			break
		}
		p := prog{at: i, name: path.Base(words[i]), unknown: unknown}
		j := i + 1
		switch p.name {
		case "sh", "bash", "dash", "ksh", "zsh", "su":
			// The program sh -c runs is the first word of its script.
			for j < len(words) && (!strings.HasPrefix(words[j], "-") || !strings.HasSuffix(words[j], "c")) {
				j++
			}
			out = append(out, p)
			i, unknown = j+1, false
			continue
		case "docker", "podman", "kubectl":
			for j < len(words) && strings.HasPrefix(words[j], "-") {
				j++
			}
			if j < len(words) {
				p.sub = words[j]
			}
			out = append(out, p)
			switch {
			case p.name == "kubectl" && p.sub == "exec":
				for j < len(words) && words[j] != "--" {
					j++
				}
				i, unknown = j+1, false
			case p.sub == "exec" || p.sub == "run" || p.sub == "create":
				// The container or image, after the flags, isn't a
				// program, and the program after it is only where every
				// flag before is one whose value is known.
				j++
				for j < len(words) && strings.HasPrefix(words[j], "-") {
					switch f := words[j]; {
					case dockerValue[f]:
						j += 2
					case strings.Contains(f, "="), dockerNoValue[f]:
						j++
					default:
						out = append(out, prog{at: j + 1, unknown: true})
						j = len(words)
					}
				}
				if j < len(words) {
					out = append(out, prog{at: j, unknown: true})
				}
				i, unknown = j+1, false
			default:
				i = len(words)
			}
			continue
		}
		w, ok := wrapFlags[p.name]
		out = append(out, p)
		if !ok {
			break
		}
		unknown = false
		for j < len(words) && strings.HasPrefix(words[j], "-") {
			switch f := words[j]; {
			case f == "--":
				j++
				goto operands
			case w.value[f]:
				j += 2
			case strings.Contains(f, "="), noValue[f]:
				j++
			default:
				// A flag that may take a value: the word after it may be one.
				unknown = true
				j++
			}
		}
	operands:
		i = j + w.operands
	}
	return out
}

// ownerOf is the program in program position that the word at i belongs
// to, if one does and it's known.
func ownerOf(ps []prog, i int) (prog, bool) {
	// ps is in order, so the last before i is found by halving.
	k := sort.Search(len(ps), func(k int) bool { return ps[k].at >= i }) - 1
	if k < 0 {
		return prog{}, false
	}
	return ps[k], !ps[k].unknown
}

// pass is whether the -p at i may be a password.
func pass(words []string, ps []prog, i int) bool {
	o, ok := ownerOf(ps, i)
	switch {
	case !ok:
		return true
	case (o.name == "docker" || o.name == "podman") && pSub[o.sub]:
		return false
	case !pProg[o.name]:
		return true
	case pDigits[o.name]:
		v := words[i][2:]
		if v == "" && i+1 < len(words) {
			v = words[i+1]
		}
		return v == "" || strings.Trim(v, "0123456789") != ""
	}
	return false
}

// credential is whether a command line may pass a secret on it.
func credential(s string) bool {
	return (&lineCheck{words: maxCheckWords}).check(s, 0)
}

// maxDepth and maxCheckWords bound the commands within commands a check
// reads, and the words it reads in all: past either, the line stays for
// review.
const (
	maxDepth      = 8
	maxCheckWords = 100_000
)

type lineCheck struct{ words int }

func (c *lineCheck) check(s string, depth int) bool {
	if depth > maxDepth || convert.LooksSecret(s) || sqlSecret.MatchString(s) {
		return true
	}
	for _, words := range segments(s) {
		if c.words -= len(words); c.words < 0 {
			return true
		}
		ps := programs(words)
		has := setOf("")
		for _, w := range words {
			has[path.Base(w)] = true
			if strings.HasPrefix(path.Base(w), "ldap") {
				has["ldap"] = true
			}
		}
		for i := 0; i < len(words); i++ {
			w, next := words[i], ""
			if i+1 < len(words) {
				next = words[i+1]
			}
			// A command another runs is a command line of its own, read
			// as one: a quoted word or a flag's value with a space in it,
			// and what find's -exec runs. It can only add a reason.
			if strings.ContainsAny(w, " \t\n") {
				// A flag's value after its =, as --to-command='mysql -p...'.
				k, v, eq := strings.Cut(w, "=")
				if c.check(w, depth+1) || eq && !strings.ContainsAny(k, " \t\n") && c.check(v, depth+1) {
					return true
				}
				// Its words are that command's, read there.
				if !strings.HasPrefix(w, "-") {
					continue
				}
			}
			if findExec[w] && has["find"] {
				k := i + 1
				for k < len(words) && words[k] != ";" && words[k] != "+" {
					k++
				}
				if c.check(strings.Join(quoteAll(words[i+1:k]), " "), depth+1) {
					return true
				}
				// What it runs was read there, and isn't read again here.
				i = k
				continue
			}
			if w == "set" && i > 0 && words[i-1] == "configure" && has["aws"] && convert.Secretish(next) {
				return true
			}
			op, known := ownerOf(ps, i)
			// ssh's -o Name=value, or -oName=value, names an option, not
			// a secret.
			if known && sshProg[op.name] && !strings.Contains(w, ",") {
				n, _, ok := strings.Cut(strings.TrimPrefix(w, "-o"), "=")
				if ok && sshOpts[strings.ToLower(n)] && (i > 0 && words[i-1] == "-o" || strings.HasPrefix(w, "-o")) {
					continue
				}
			}
			o := ""
			if known {
				o = op.name
			}
			name, value, eq := strings.Cut(strings.TrimLeft(w, "-"), "=")
			if !eq {
				value = next
			}
			long := strings.HasPrefix(w, "--")
			short := !long && len(w) > 1 && w[0] == '-'
			lw := strings.ToLower(value)
			switch {
			case assigns(w):
				return true
			case strings.EqualFold(w, "requirepass") || strings.EqualFold(w, "masterauth"):
				return true
			case path.Base(w) == "chpasswd" || w == "--from-literal" || strings.HasPrefix(w, "--from-literal="):
				return true
			case has["mysqladmin"] && w == "password", has["passwd"] && w == "--stdin":
				return true
			case has["htpasswd"] && short && strings.Contains(w, "b"):
				return true
			case has["rabbitmqctl"] && (w == "add_user" || w == "change_password"):
				return true
			case has["ldap"] && short && strings.HasPrefix(w, "-w"):
				return true
			case (w == "-H" || w == "--header" || long && name == "header" || short && strings.HasPrefix(w, "-H")) &&
				(strings.HasPrefix(lw, "authorization") || strings.HasPrefix(lw, "cookie") || strings.HasPrefix(lw, "x-api-key") ||
					strings.HasPrefix(strings.ToLower(w), "-hauthorization") || strings.HasPrefix(strings.ToLower(w), "-hcookie")):
				return true
			case !long && !short:
			case keyFlag(name, value):
				return true
			case short && strings.HasPrefix(w, "-p") && pass(words, ps, i):
				return true
			case short && strings.HasPrefix(w, "-P") && has1(has, bigP):
				return true
			case w == "-k" && has["openssl"], has["lftp"] && w == "-u" && strings.Contains(next, ","):
				return true
			case (w == "-a" || w == "--auth") && (has["http"] || has["https"]) && strings.Contains(next, ":"):
				return true
			case w == "-a" && has["redis-cli"]:
				return true
			case userFlags[w] && o != "date" && strings.ContainsAny(next, ":%"):
				return true
			case short && len(w) > 2 && (w[1] == 'u' || w[1] == 'U') && strings.ContainsAny(w, ":%"):
				return true // -uadmin:pw
			case long && eq && strings.Contains(name, "user") && strings.ContainsAny(value, ":%"):
				return true
			case (has["curl"] || has["wget"]) && strings.ContainsAny(next, ":%") &&
				(short && strings.ContainsAny(w[len(w)-1:], "uUE") || long && (strings.Contains(name, "user") || name == "cert")):
				return true
			case (has["curl"] || has["wget"]) && long && eq && name == "cert" && strings.Contains(value, ":"):
				return true
			}
		}
	}
	return false
}

// has1 is whether any program in set is among has.
func has1(has, set map[string]bool) bool {
	for p := range set {
		if has[p] {
			return true
		}
	}
	return false
}

// quoteAll quotes each word for sh, so a command rebuilt from words reads
// back as the same words.
func quoteAll(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return out
}
