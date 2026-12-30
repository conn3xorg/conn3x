// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// A command line can pass a secret in more ways than any list of tools
// names, so credential is blunt and fails closed: what it can't tell is a
// secret's place stays for review. It still can't see a secret in a
// tool's plain operands, such as htpasswd's or a SQL statement's, past the
// common forms below, so every converted exec notes that too.

var (
	// pProg are programs whose -p is never a password.
	pProg = setOf("mkdir cp install ssh scp tar mount ps pgrep pkill ls kill nc git sysctl patch netstat ss find systemctl journalctl")
	// pSub are programs whose subcommands' -p is never a password, by the
	// subcommands, or all of them where the list is empty.
	pSub = map[string]map[string]bool{
		"docker": setOf("run create port"), "podman": setOf("run create port"),
		"systemctl": nil, "journalctl": nil, "git": nil,
	}
	findP     = setOf("-perm -path -print -print0 -printf -prune")
	secretPrt = setOf("pass passwd password passphrase pwd token secret auth authorization apikey")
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
	case "password-stdin", "password-file", "passwd-stdin":
		return false
	}
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	for _, p := range parts {
		if secretPrt[p] {
			return true
		}
	}
	for _, w := range []string{"password", "passwd", "secret", "token", "apikey"} {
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
			if convert.Secretish(strings.TrimLeft(w[start:i], "-")) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// unquote decodes $'...' and takes out quotes and backslashes, so -p'X',
// -p"X" and -p\X read as -pX.
func unquote(s string) string {
	s = ansiC.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.Unquote(`"` + strings.ReplaceAll(strings.ReplaceAll(m[2:len(m)-1], `\'`, `'`), `"`, `\"`) + `"`)
		if err != nil {
			return m
		}
		return v
	})
	return strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(s)
}

// owner is the nearest word before i that isn't a flag: the program a
// flag belongs to, or a word of another, when a wrapper such as ssh,
// sudo, docker exec or sh -c runs one, which then decides for it.
func owner(words []string, i int) int {
	for j := i - 1; j >= 0; j-- {
		if !strings.HasPrefix(words[j], "-") {
			return j
		}
	}
	return -1
}

func base(words []string, j int) string {
	if j < 0 {
		return ""
	}
	return path.Base(words[j])
}

// pass is whether the -p at i may be a password.
func pass(words []string, i int) bool {
	w, next := words[i], ""
	if i+1 < len(words) {
		next = words[i+1]
	}
	rest := w[2:]
	switch {
	case findP[w] && strings.Contains(" "+strings.Join(words[:i], " ")+" ", "find "):
		return false
	case len(rest) > 0 && len(rest) <= 2 && strings.Trim(rest, "0123456789") == "",
		strings.HasPrefix(rest, "/"), strings.HasPrefix(rest, "./"),
		rest == "" && (strings.HasPrefix(next, "/") || strings.HasPrefix(next, "./")):
		return false
	}
	j := owner(words, i)
	o := base(words, j)
	if pProg[o] {
		return false
	}
	subs, ok := pSub[base(words, owner(words, j))]
	return !ok || subs != nil && !subs[o]
}

// credential is whether a command line may pass a secret on it.
func credential(s string) bool {
	if convert.LooksSecret(s) || sqlSecret.MatchString(s) {
		return true
	}
	s = unquote(s)
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(";|&()`\n", r) }) {
		words := strings.Fields(seg)
		has := setOf("")
		for _, w := range words {
			has[path.Base(w)] = true
			if strings.HasPrefix(path.Base(w), "ldap") {
				has["ldap"] = true
			}
		}
		for i, w := range words {
			next := ""
			if i+1 < len(words) {
				next = words[i+1]
			}
			o := base(words, owner(words, i))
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
			case short && strings.HasPrefix(w, "-p") && pass(words, i):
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
