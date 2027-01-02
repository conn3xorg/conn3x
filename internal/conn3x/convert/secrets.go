// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Secretish says whether a data key name, a Salt pillar key or a Hiera
// key, may hold a secret. Neither tool marks one: Salt masks all pillar
// output alike (salt/utils/secret.py), so the name is one of the two signs,
// with the value (SecretValue). Wider than convert ansible's secretKey: a
// key left out wrongly only sends a step to review. The name is read as words, split at anything but a letter
// and where camel case starts one, as in apiKey or APIKey.
func Secretish(k string) bool {
	k = norm.NFKC.String(k)
	if secretPart.MatchString(k) {
		return true
	}
	words := nameWords(k)
	// A name ending in sock, path, dir or file says where something is,
	// such as SSH_AUTH_SOCK or tls_cert_file; its value is checked alone.
	if n := len(words); n > 1 && placeWord[words[n-1]] {
		return false
	}
	for _, w := range words {
		if secretWord[w] || secretWord[strings.TrimSuffix(w, "s")] || secretWord[strings.TrimSuffix(w, "es")] {
			return true
		}
		if plainWord[w] || plainWord[strings.TrimSuffix(w, "s")] {
			continue
		}
		for _, end := range []string{"key", "pass", "pwd", "pw"} {
			if strings.HasSuffix(w, end) || strings.HasSuffix(w, end+"s") {
				return true
			}
		}
	}
	return false
}

var (
	// secretPart is text that marks a secret anywhere in the name.
	secretPart = regexp.MustCompile(`(?i)password|passwd|passwort|passphrase|pswd|secret|token|credential|private|keyfile|keypair`)
	// secretWord is a whole word of the name that marks one.
	secretWord = map[string]bool{"auth": true, "cert": true, "pem": true, "dsn": true, "jwt": true, "bearer": true, "cookie": true, "session": true, "hash": true, "otp": true, "priv": true}
	// placeWord ends a name that says where something is, not what.
	placeWord = map[string]bool{"sock": true, "socket": true, "path": true, "dir": true, "file": true}
	// plainWord ends like apikey or dbpass but holds no secret.
	plainWord = map[string]bool{"monkey": true, "donkey": true, "turkey": true, "jockey": true, "hockey": true, "whiskey": true, "lackey": true, "flunkey": true, "malarkey": true, "hokey": true,
		"compass": true, "bypass": true, "overpass": true, "underpass": true, "surpass": true, "trespass": true, "encompass": true}
)

// nameWords splits a key name into lower-case words: runs of letters,
// split again where an upper-case letter follows a lower-case one, or
// starts a word after an acronym, as the K of APIKey does.
func nameWords(k string) []string {
	var out []string
	rs := []rune(k)
	start := -1
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r):
			if start >= 0 {
				out = append(out, strings.ToLower(string(rs[start:i])))
			}
			start = -1
			continue
		case start >= 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || unicode.IsUpper(rs[i-1]) && i+1 < len(rs) && unicode.IsLower(rs[i+1])):
			out = append(out, strings.ToLower(string(rs[start:i])))
			start = i
		case start < 0:
			start = i
		}
	}
	if start >= 0 {
		out = append(out, strings.ToLower(string(rs[start:])))
	}
	return out
}

// SecretValue is text that looks like a secret whatever its key is called:
// a private key in PEM, a URL with a password in it, read as a parser
// reads one, to the last @ and with or without a scheme, a crypt(3) hash
// or a Cisco type 8 or 9 one ($8$ or $9$, a 14-character salt, then $), or
// a token in a form a well-known service issues, or a bearer token, as an
// Authorization header gives one, or a line that sets one (secretSet).
var SecretValue = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY` +
	`|(?i:(?:[a-z][a-z0-9+.-]*)?://[^/?#\s:]*:[^/?#\s]*[^/?#@\s][^/?#\s]*@)` +
	`|\$(?:1|5|6|2[abxy]|apr1|y|gy|7|argon2(?:id|i|d))\$|\$[89]\$[./0-9A-Za-z]{14}\$` +
	`|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}` +
	`|\bxox[abpr]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bglpat-[A-Za-z0-9_-]{20,}` +
	`|(?i:\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*)` +
	`|` + secretSet + `|` + secretDirective + `|` + netrcLine)

// netrcLine is a .netrc entry, as machine h login bob password x or
// default login bob password x: a line, or a quoted string such as echo
// writes to ~/.netrc, that opens with machine and its host, or default
// and a login or account pair, then any .netrc tokens, login, account,
// port or machine with a value, or default, then password and a value
// that doesn't open a variable. An entry may also run over lines: a line
// that opens with machine and its host, or default, then, on any line
// after it, one that opens with those tokens or password itself. So prose
// such as "login failed password incorrect" or "# Disable root login with
// password authentication" doesn't count, unless a machine line is above.
const netrcLine = `(?m:(?:^|["'])[ \t]*(?:(?:machine[ \t]+\S+|default[ \t]+(?:login|account)[ \t]+\S+)[ \t]+` +
	`|(?:machine[ \t]+\S+|default\b)(?s:.*)\n[ \t]*)` +
	`(?:(?:login|account|port|machine)[ \t]+\S+[ \t]+|default[ \t]+)*` +
	`password[ \t]+(?:"[^\s"$%{<][^"\n]*"|[^\s"'$%{<]\S*))`

// secretDirective is a config line that sets a password with a space and
// no = or :, as redis.conf's requirepass and masterauth and .netrc's
// password do: the name alone at the start of its line, and a value of
// six characters or more that doesn't open a variable. password and
// passwd are lower case only, so "Password rotation" in prose, or a #
// password comment, doesn't count. Redis reads its directives in any
// case, so requirepass, masterauth and sentinel's auth-pass, after its
// master's name, count in any. So do redis-cli's config set requirepass
// or masterauth, redis-server's --requirepass and --masterauth, and
// sentinel set's auth-pass, after any other options, anywhere in a line;
// as do redis-cli's -a and --pass, or valkey-cli's or keydb-cli's.
// Cisco's enable secret and username u secret, or password, count in
// lower case, as IOS writes them: after a type digit, with any such
// value; with none, only with a value that holds a character other than
// a lower-case letter, so task names such as "enable password
// authentication" don't count.
const secretDirective = `(?m:^[ \t]*(?:(?i:requirepass|masterauth|sentinel[ \t]+auth-pass[ \t]+\S+)|password|passwd)[ \t]+` +
	`(?:"[^\s"$%{<][^"\n]{5,}"|'[^\s'$%{<][^'\n]{5,}'|[^\s"'$%{<#][^\s"']{5,})[ \t\r]*$)` +
	`|(?m:^[ \t]*(?:enable|username[ \t]+\S+(?:[ \t]+privilege[ \t]+[0-9]+)?)[ \t]+(?:secret|password)[ \t]+` +
	`(?:[0-9][ \t]+(?:"[^\s"$%{<][^"\n]{5,}"|'[^\s'$%{<][^'\n]{5,}'|[^\s"'$%{<#][^\s"']{5,})` +
	`|"[^\s"$%{<][^"\n]*"|'[^\s'$%{<][^'\n]*'|[a-z]*[^\sa-z"'$%{<#][^\s"']*)[ \t\r]*$)` +
	`|(?i:(?:\bconfig[ \t]+set[ \t]+|--|\bsentinel[ \t]+set[ \t]+\S+[ \t]+(?:[\w-]+[ \t]+[^\s"']+[ \t]+)*)(?:requirepass|masterauth|auth-pass)[ \t]+(?:"[^\s"$%{<][^"\n]{5,}"|'[^\s'$%{<][^'\n]{5,}'|[^\s"'$%{<#][^\s"';&|]{5,}))` +
	`|(?i:\b(?:redis|valkey|keydb)-cli\b[^\n;&|]*?[ \t](?:-a|--pass)[ \t]+(?:"[^\s"$%{<][^"\n]{5,}"|'[^\s'$%{<][^'\n]{5,}'|[^\s"'$%{<#-][^\s"';&|]{5,}))`

// secretSet is a line that sets a secret, such as password = hunter2,
// "api_key": "abc123" or X-Auth-Token: Bearer abc123. The name ends in one
// of secretPart's words that name a value, pass, pwd, or a key word such
// as api_key, auth_key or secret_key_base, with an s or a digit after it,
// so password_file = /etc/x and password_min_length = 8 don't count.
// After =, =>, : or :=, and a YAML anchor, an auth scheme, or
// both, the value is six characters or more, so true, false, none and null
// don't count; nor does one that opens a template or variable, ${, $(,
// {{, {%, <%, %( or %{, a YAML tag, !vault or !!, a YAML alias alone, or a
// path, /x/y, ./, ../ or ~/. A quoted value runs to its closing quote,
// spaces and all, and only {{, ${ and <% at its start leave it out. A
// literal such as changeme counts: the converter can't tell a placeholder
// from a weak password.
const secretSet = `(?i:password|passwd|passwort|passphrase|pswd|pass|pwd|secret|token|credential|(?:api|access|secret|private|auth|encryption|signing|master|hmac)[_-]?key(?:[_-]base)?)(?i:s)?[0-9]?` +
	`["']?[ \t]*(?:=>?|:=?)[ \t]*(?:&\w+[ \t]+)?` +
	`(?:"` + authScheme + `(?:[^\s"{$<][^"\n]|\{[^{"\n]|\$[^{"\n]|<[^%"\n])[^"\n]{4,}` +
	`|'` + authScheme + `(?:[^\s'{$<][^'\n]|\{[^{'\n]|\$[^{'\n]|<[^%'\n])[^'\n]{4,}` +
	`|` + authScheme + `(?:(?:[^\s"'\x60$%{<!*&/.~][^\s"'\x60]` +
	`|\$[^\s"'\x60{(]|%[^\s"'\x60({]|\{[^\s"'\x60{%]|<[^\s"'\x60%]` +
	// ! but not !! or !vault.
	`|!(?:[^\s"'\x60!v]|v(?:[^\s"'\x60a]|a(?:[^\s"'\x60u]|u(?:[^\s"'\x60l]|l(?:[^\s"'\x60t]|t[^\s"'\x60])))))` +
	// An alias or anchor with more than a name; ~, . and .. but not ~/, ./ or ../.
	`|[*&]\w*[^\w\s"'\x60]|~[^\s"'\x60/]|\.(?:[^\s"'\x60./]|\.[^\s"'\x60/])` +
	`)[^\s"'\x60]{4,}` +
	// / with no other / in it.
	`|/[^\s"'\x60/]{5,}(?:[\s"'\x60]|$)))`

// authScheme is the scheme an Authorization-style value may start with.
const authScheme = `(?:(?i:bearer|basic|token)[ \t]+)?`

// secretHints are text one of SecretValue's forms always holds, one for
// each, so text with none of them, or of secretWords in any case, can't
// match it, and is passed over at the speed of a search for each.
var secretHints = []string{"-----BEGIN ", "://", "$", "AKIA", "ASIA", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_",
	"xox", "sk-", "glpat-"}

// secretWords are the text, in any case, SecretValue's bearer form or its
// name = value form always holds: each name it reads has one of them,
// and -cli for redis-cli -a and its kin.
var secretWords = []string{"bearer", "pass", "pswd", "pwd", "secret", "token", "credential", "api", "access", "private", "auth", "encryption", "signing", "master", "hmac", "-cli"}

// LooksSecret is SecretValue.MatchString(s), its regexp skipped where s
// holds none of the text a match needs, as most large values don't.
func LooksSecret(s string) bool {
	for _, h := range secretHints {
		if strings.Contains(s, h) {
			return SecretValue.MatchString(s)
		}
	}
	// ſ folds to s and the Kelvin sign to k under (?i); no other non-ASCII
	// rune folds to an ASCII letter, so without them ASCII's cases are all.
	if strings.ContainsAny(s, "ſ\u212a") {
		return SecretValue.MatchString(s)
	}
	for i := range len(s) {
		for _, w := range secretWords {
			if s[i]|0x20 == w[0] && len(s)-i >= len(w) && strings.EqualFold(s[i:i+len(w)], w) {
				return SecretValue.MatchString(s)
			}
		}
	}
	return false
}

// WithoutSecrets copies v with every mapping key that looks like a secret,
// or holds text that does, left out, and lists their paths in left, keys
// joined by sep, as Salt's a:b or Hiera's a.b. ok is
// false for text that looks like a secret, or a list that holds some: the
// mapping it's in leaves out the whole of it, as a list can't lose an item
// without the ones after it moving.
func WithoutSecrets(v any, path, sep string, left *[]string) (out any, ok bool) {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			p := k
			if path != "" {
				p = path + sep + k
			}
			if Secretish(k) {
				*left = append(*left, p)
				continue
			}
			v, ok := WithoutSecrets(x[k], p, sep, left)
			if !ok {
				*left = append(*left, p)
				continue
			}
			m[k] = v
		}
		return m, true
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			if l[i], ok = WithoutSecrets(e, fmt.Sprintf("%s%s%d", path, sep, i), sep, left); !ok {
				return nil, false
			}
		}
		return l, true
	case string:
		return x, !LooksSecret(x)
	}
	return v, true
}

// CredentialName matches a header that carries a credential.
var CredentialName = regexp.MustCompile(`(?i)^((proxy-)?authorization|cookie)$`)

// SecretQuery says whether a URL's query or fragment names a secret: a
// key that looks like one, an Authorization as B2 takes, or the signature
// a presigned, SAS or CDN signed URL carries, which Secretish doesn't
// count since "signature" alone usually isn't one, and an OAuth code or
// a session id, code and sid. query is false for a
// fragment, where st and md5 are left alone.
func SecretQuery(raw string, query bool) bool {
	for _, kv := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(kv, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		// A server may read +sig, " sig" and sig[] as sig.
		k = strings.TrimSuffix(strings.TrimLeft(k, "+ "), "[]")
		switch strings.ToLower(k) {
		case "sig", "signature", "x-amz-signature", "x-goog-signature", "hmac", "hdnea", "hdnts", "verify", "code", "sid":
			return true
		case "st", "md5":
			// CDN secure-link keys, too short or plain to tell, so only in a
			// query: a fragment such as PyPI's #md5= is a published digest.
			if query {
				return true
			}
		}
		if Secretish(k) || CredentialName.MatchString(k) {
			return true
		}
	}
	return false
}

// CommandURLSecret is whether a word of s, split at spaces and quotes,
// is a URL, with ://, whose query or fragment names a secret as SecretURL
// reads it, such as a signed URL a command hands curl or wget.
func CommandURLSecret(s string) bool {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("'\"`", r) }) {
		if strings.Contains(w, "://") && SecretURL(w) {
			return true
		}
	}
	return false
}

// SecretURL is whether raw's query or fragment, read from the text
// whatever its scheme and whether or not url.Parse takes it, names a
// secret, as SecretQuery reads them.
func SecretURL(raw string) bool {
	rest, frag, _ := strings.Cut(raw, "#")
	_, query, _ := strings.Cut(rest, "?")
	return SecretQuery(query, true) || SecretQuery(frag, false)
}
