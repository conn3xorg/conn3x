// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// User is a local account on an IOS XE device, as ios_user owns it:
// its username line and its keys under ip ssh pubkey-chain. Settings left
// unset are left alone. Conn3x sends a type 9 hash, never the password, so
// a read can tell whether the account holds the step's secret.
type User struct {
	Name       string
	Privilege  int    // 0 to 15; -1 to leave
	View       string // a parser view; "" to leave
	WantSecret bool   // the step sets a password
	Secret     string // its hash, as SecretHash writes it, at apply only
	// SecretIs reports whether hash, as the device prints it, is the step's
	// password. Nil when a read can't tell, having no HMAC key: then any
	// secret counts.
	SecretIs func(hash string) bool
	SSHKeys  []string // public key lines; nil to leave, empty for none
	Absent   bool     // the account must not be there
	Purge    bool     // remove every other account not in Keep
	Keep     []string
}

var (
	userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)
	viewName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	sshKey   = regexp.MustCompile(`^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)) ([A-Za-z0-9+/=]+)( [^\r\n]*)?$`)
)

// Validate checks a User before anything reaches the device.
func (u User) Validate() error {
	for _, n := range append([]string{u.Name}, u.Keep...) {
		if !userName.MatchString(n) {
			return fmt.Errorf("%q is not a user name IOS takes: letters, digits, _ . @ and -, up to 64", n)
		}
	}
	if u.Privilege < -1 || u.Privilege > 15 {
		return fmt.Errorf("privilege must be 0 to 15, not %d", u.Privilege)
	}
	if u.View != "" && !viewName.MatchString(u.View) {
		return fmt.Errorf("view %q is not a parser view name", u.View)
	}
	if u.Absent && (u.Privilege >= 0 || u.View != "" || u.WantSecret || u.SSHKeys != nil) {
		return errors.New("state = \"absent\" removes the account, so it can't set privilege, view, password_wo or ssh_keys")
	}
	if len(u.SSHKeys) > maxKeys {
		return fmt.Errorf("ssh_keys has %d keys, and IOS XE keeps at most %d key-hash lines per account; it refuses a third with %%SSH: Maximum supported number of keyhash", len(u.SSHKeys), maxKeys)
	}
	var seen []string
	for _, k := range u.SSHKeys {
		h, err := KeyHash(k)
		if err != nil {
			return err
		}
		if slices.Contains(seen, h) {
			return fmt.Errorf("ssh_keys lists the key %s twice; list each key once", h)
		}
		seen = append(seen, h)
	}
	return nil
}

// maxKeys is how many key-hash lines IOS XE 26.02 takes for one account.
const maxKeys = 2

// KeyHash is a public key line as Conn3x writes it under pubkey-chain: its
// type and the SHA-256 of its blob, in capital hex, as "ssh-rsa 9AF7...",
// the form IOS prints a key-string entry back in.
func KeyHash(line string) (string, error) {
	sha, _, err := keyHashes(line)
	return sha, err
}

// keyHashes are a key line's key-hash in both forms IOS prints: SHA-256,
// and the MD5 older entries, such as Ansible's, hold.
func keyHashes(line string) (sha, md5Hash string, err error) {
	m := sshKey.FindStringSubmatch(line)
	if m == nil {
		return "", "", errors.New("ssh_keys must be public key lines, such as \"ssh-rsa AAAA... alice@laptop\"")
	}
	blob, err := base64.StdEncoding.DecodeString(m[3])
	if err != nil {
		return "", "", errors.New("an ssh_keys line's key isn't base64")
	}
	return fmt.Sprintf("%s %X", m[1], sha256.Sum256(blob)), fmt.Sprintf("%s %X", m[1], md5.Sum(blob)), nil
}

// account is what config says of the user: its username lines merged, as
// IOS prints one and a circuit's staged view can hold several, and the
// key-hash lines under its pubkey-chain entry.
type account struct {
	there     bool
	spelled   string // the name as the device spells it
	privilege int
	view      string
	secret    string // the type 9 or 8 hash, or "" for none or a type 0/7 password
	password  bool   // it has a password line (type 0 or 7)
	chain     []chainEntry
}

// chainEntry is a "username" entry under ip ssh pubkey-chain, and its
// key-hash lines.
type chainEntry struct {
	name string
	keys []string
}

// readAccount matches the account's name without case, as IOS does:
// "username Alice" goes into alice's account. IOS keeps pubkey-chain
// entries apart by case, so the account can have several, every spelling
// of its name; a key login works through the one spelled as the login.
func readAccount(config, name string) account {
	a := account{privilege: 1}
	root := parse(config)
	for _, k := range root.kids {
		f := strings.Fields(k.text)
		if len(f) < 2 || f[0] != "username" || !strings.EqualFold(f[1], name) {
			continue
		}
		a.there, a.spelled = true, f[1]
		for i := 2; i+1 < len(f); i++ {
			switch f[i] {
			case "privilege":
				a.privilege, _ = strconv.Atoi(f[i+1])
			case "view":
				a.view = f[i+1]
			case "secret":
				a.secret = f[len(f)-1] // after its type, as in "secret 9 $9$..."
			case "password":
				a.secret, a.password = "", true
			}
		}
	}
	for _, e := range chainEntries(root) {
		if strings.EqualFold(e.name, name) {
			a.chain = append(a.chain, e)
		}
	}
	return a
}

// chainEntries are every entry under ip ssh pubkey-chain.
func chainEntries(root *node) []chainEntry {
	chain := root.kid("ip ssh pubkey-chain")
	if chain == nil {
		return nil
	}
	var entries []chainEntry
	for _, k := range chain.kids {
		f := strings.Fields(k.text)
		if len(f) != 2 || f[0] != "username" {
			continue
		}
		e := chainEntry{name: f[1]}
		for _, l := range k.kids {
			if strings.HasPrefix(l.text, "key-hash ") {
				e.keys = append(e.keys, l.text)
			}
		}
		entries = append(entries, e)
	}
	return entries
}

// users are the names of every account in config.
func users(config string) []string {
	var names []string
	for _, k := range parse(config).kids {
		if f := strings.Fields(k.text); len(f) > 1 && f[0] == "username" && !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, f[1]) }) {
			names = append(names, f[1])
		}
	}
	return names
}

// noLogin is the secret a new account without password_wo gets: a type 9
// hash no password is known to give, so the account is for SSH keys only.
const noLogin = "$9$conn3xkeyonly.$Conn3xKeyOnlyAccountNoPasswordMatchesThis.."

func (u User) secretOK(secret string) bool {
	if u.SecretIs == nil {
		return secret != ""
	}
	return u.SecretIs(secret)
}

// InSync reports whether the device matches.
func (u User) InSync(config string) bool { return u.Commands(config) == nil }

// Commands are what makes the device match, or nil. A new account's first
// line holds its secret, so it never has a moment with none; IOS merges a
// later username line into the account, keeping its secret.
func (u User) Commands(config string) []string {
	if u.Absent {
		return u.withPurge(config, removeUser(config, u.Name))
	}
	a := readAccount(config, u.Name)
	base := "username " + u.Name
	var cmds []string
	switch {
	case !a.there && u.WantSecret:
		cmds = append(cmds, base+" secret 9 "+u.Secret)
	case !a.there:
		cmds = append(cmds, base+" secret 9 "+noLogin)
	case u.WantSecret && !u.secretOK(a.secret):
		cmds = append(cmds, base+" secret 9 "+u.Secret)
	}
	if !a.there {
		a.privilege, a.view = 1, ""
	}
	if u.Privilege >= 0 && a.privilege != u.Privilege {
		cmds = append(cmds, base+" privilege "+strconv.Itoa(u.Privilege))
	}
	if u.View != "" && a.view != u.View {
		cmds = append(cmds, base+" view "+u.View)
	}
	if u.SSHKeys != nil {
		// A key matches an entry in either form, so an MD5 entry that's
		// there already stays. Removals go first: IOS takes two at most.
		type key struct{ sha, md5 string }
		var want []key
		for _, k := range u.SSHKeys {
			sha, md5Hash, _ := keyHashes(k)
			want = append(want, key{sha, md5Hash})
		}
		// Entries spelled another way grant the account keys too, so a key
		// under one that ssh_keys doesn't list comes off as well, and an
		// entry left with none goes. Only the entry spelled as the step
		// counts for what's there: a key login goes by its spelling.
		// Whole-entry removals go first, straight after ip ssh pubkey-chain,
		// so none is typed at another entry's prompt.
		var gone, keyCmds, mine []string
		found := make([]bool, len(want))
		for _, e := range a.chain {
			var drop []string
			kept := 0
			for _, line := range e.keys {
				f := strings.Fields(line) // key-hash <type> <hash> [comment]
				typed := line
				if len(f) > 2 {
					typed = f[1] + " " + strings.ToUpper(f[2])
				}
				i := slices.IndexFunc(want, func(k key) bool { return k.sha == typed || k.md5 == typed })
				if i < 0 {
					drop = append(drop, "  no "+line)
					continue
				}
				kept++
				if e.name == u.Name {
					found[i] = true
				}
			}
			switch {
			case e.name == u.Name:
				mine = drop
			case kept == 0:
				gone = append(gone, " no username "+e.name)
			case drop != nil:
				keyCmds = append(append(keyCmds, " username "+e.name), drop...)
			}
		}
		for i, k := range want {
			if !found[i] && !slices.Contains(mine, "  key-hash "+k.sha) {
				mine = append(mine, "  key-hash "+k.sha)
			}
		}
		if mine != nil {
			keyCmds = append(append(keyCmds, " username "+u.Name), mine...)
		}
		if gone != nil || keyCmds != nil {
			cmds = append(append(append(cmds, "ip ssh pubkey-chain"), gone...), keyCmds...)
		}
	}
	return u.withPurge(config, cmds)
}

// withPurge adds the removal of every other account, for Purge, and of
// every pubkey-chain entry no kept account goes by, in any case, such as
// one left without its account.
func (u User) withPurge(config string, cmds []string) []string {
	if !u.Purge {
		return cmds
	}
	kept := func(n string) bool {
		return strings.EqualFold(n, u.Name) || slices.ContainsFunc(u.Keep, func(k string) bool { return strings.EqualFold(k, n) })
	}
	names := users(config)
	for _, n := range names {
		if !kept(n) {
			cmds = append(cmds, removeUser(config, n)...)
		}
	}
	var orphans []string
	for _, e := range chainEntries(parse(config)) {
		if !kept(e.name) && !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, e.name) }) {
			orphans = append(orphans, " no username "+e.name)
		}
	}
	if orphans != nil {
		cmds = append(append(cmds, "ip ssh pubkey-chain"), orphans...)
	}
	return cmds
}

// removeUser deletes an account and its pubkey-chain entries, every
// spelling of its name. It has to be "no username alice": IOS XE 26.02
// answers "no username alice secret 9 <hash>" with % Incomplete command.
func removeUser(config, name string) []string {
	a := readAccount(config, name)
	var cmds []string
	if a.there {
		cmds = append(cmds, "no username "+name)
	}
	if a.chain != nil {
		cmds = append(cmds, "ip ssh pubkey-chain")
		for _, e := range a.chain {
			cmds = append(cmds, " no username "+e.name)
		}
	}
	return cmds
}

// RemoveCommands delete the account, when it's there.
func (u User) RemoveCommands(config string) []string {
	if u.Absent {
		return nil
	}
	return removeUser(config, u.Name)
}

// Check refuses what the device can't take, given its config: a name
// whose case differs from the account the device has, which IOS would
// merge into that account, taking its secret; and a secret for an account
// that holds a password line, which IOS refuses as "ERROR: Can not have
// both a user password and a user secret".
func (u User) Check(config string) error {
	a := readAccount(config, u.Name)
	switch {
	case !a.there:
	case a.spelled != u.Name:
		return fmt.Errorf("the device has the account %s, and IOS takes %s as that same account, so this step would change or remove it; name the step %s", a.spelled, u.Name, a.spelled)
	case a.password && u.WantSecret:
		return fmt.Errorf("account %s has a password line (type 0 or 7), which IOS can't hold beside a secret and which \"no username %s password\" would take with the whole account; remove the password line or the account by hand first", u.Name, u.Name)
	}
	return nil
}

// Login is how Conn3x logs in to the device, as Guard needs it.
type Login struct {
	Name string
	// Enable is true when the ssh block sets become with a
	// become_password_file: enable takes the account to privilege 15,
	// whatever its own privilege.
	Enable bool
	// Key is the key it logged in with, as KeyHash gives it; "" for a
	// password login. KeyUnknown is true when it can't tell which.
	Key        string
	KeyUnknown bool
}

// Guard refuses what would lock out the account Conn3x logs in as:
// removing it, a privilege under 15 without enable to lift it, a view,
// which limits the commands it can run, keys that leave out the one it
// logged in with, or a purge that doesn't keep it. Names compare without
// case, as IOS's local logins do unless aaa local authentication is set
// to local-case.
func (u User) Guard(l Login) error {
	login := l.Name
	if login == "" {
		return errors.New("Conn3x can't tell which account it logs in as, so it won't change accounts")
	}
	if u.Purge && !strings.EqualFold(login, u.Name) && !slices.ContainsFunc(u.Keep, func(k string) bool { return strings.EqualFold(k, login) }) {
		return fmt.Errorf("Conn3x logs in as %s, and purge would remove that account; add it to keep_users", login)
	}
	if !strings.EqualFold(u.Name, login) {
		return nil
	}
	switch {
	case u.Absent:
		return fmt.Errorf("Conn3x logs in as %s, so it won't remove that account", login)
	case u.Privilege >= 0 && u.Privilege < 15 && !l.Enable:
		return fmt.Errorf("Conn3x logs in as %s and needs privilege 15, or become with a become_password_file to reach it through enable; lowering it would leave every later apply unprivileged", login)
	case u.View != "":
		return fmt.Errorf("Conn3x logs in as %s, and a view would limit the commands it can run", login)
	case u.SSHKeys == nil, l.Key == "" && !l.KeyUnknown:
		return nil
	case l.KeyUnknown:
		return fmt.Errorf("Conn3x logs in as %s and can't tell which key it used, so it won't change that account's ssh_keys", login)
	}
	for _, k := range u.SSHKeys {
		if h, _ := KeyHash(k); h == l.Key {
			return nil
		}
	}
	return fmt.Errorf("Conn3x logs in as %s with the key %s, which ssh_keys doesn't list, so the next run couldn't log in; add it to ssh_keys", login, l.Key)
}

const cisco64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var cisco64Encoding = base64.NewEncoding(cisco64).WithPadding(base64.NoPadding)

// SecretSalt is a type 9 salt, 14 characters, from at least 14 bytes of seed.
func SecretSalt(seed []byte) string {
	b := make([]byte, 14)
	for i := range b {
		b[i] = cisco64[seed[i]&0x3f]
	}
	return string(b)
}

// SecretHash is password as IOS stores a type 9 secret: scrypt with
// N=16384, r=1, p=1, "$9$<salt>$<hash>", the form "secret 9" takes. With it
// the password itself never reaches the device's CLI.
func SecretHash(password, salt string) string {
	k, err := scrypt.Key([]byte(password), []byte(salt), 1<<14, 1, 1, 32)
	if err != nil {
		panic(err) // only for parameters, which are fixed
	}
	return "$9$" + salt + "$" + cisco64Encoding.EncodeToString(k)
}
