// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	rsaKey  = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB alice@laptop"
	rsaHash = "ssh-rsa 162139DCEAC1CE98149D61786C3872BF0CF4F02C53EAF0856397812A2E31F5D2" // SHA-256 of the blob, as IOS prints a key-string entry
	edKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnlyForDocs00"
	edHash  = "ssh-ed25519 349DF0BF8AA3401F02689B1C6A5A9DE6D5926D1400BB77887C50F836F571AF2C"
	oldHash = "$9$oldsaltoldsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
)

// users is show running-config's accounts as IOS XE prints them.
const usersConfig = `hostname r2
!
username ops privilege 15 secret 9 $9$opsopsopsopsop$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ
username alice privilege 5 secret 9 ` + oldHash + `
username bob password 7 0822455D0A16
!
ip ssh pubkey-chain
 username Carol
  key-hash ssh-ed25519 349DF0BF8AA3401F02689B1C6A5A9DE6D5926D1400BB77887C50F836F571AF2C
 username alice
  key-hash ssh-rsa A5613DAC36241BD08D9A5C05A1ED602A alice@laptop
 username bob
  key-hash ssh-rsa 00000000000000000000000000000000
!
`

// SecretHash matches hashcat's Cisco-IOS $9$ (scrypt) example, mode 9300.
func TestSecretHash(t *testing.T) {
	if got := SecretHash("hashcat", "2MJBozw/9R3UsU"); got != "$9$2MJBozw/9R3UsU$2lFhcKvpghcyw8deP25GOfyZaagyUOGBymkryvOdfo6" {
		t.Errorf("SecretHash = %s", got)
	}
	if len(noLogin) != len(SecretHash("x", SecretSalt(make([]byte, 14)))) {
		t.Errorf("noLogin %q isn't the length of a type 9 hash", noLogin)
	}
	if h, _ := KeyHash(rsaKey); h != rsaHash {
		t.Errorf("KeyHash = %s", h)
	}
	// The MD5 form, as Ansible's ios_user writes it, is still read.
	if _, m, _ := keyHashes(rsaKey); m != "ssh-rsa A5613DAC36241BD08D9A5C05A1ED602A" {
		t.Errorf("MD5 = %s", m)
	}
}

func TestUserCommands(t *testing.T) {
	newHash := SecretHash("Secret1", "newsaltnewsalt")
	is := func(h string) func(string) bool { return func(s string) bool { return s == h } }
	for name, tc := range map[string]struct {
		u    User
		want []string
	}{
		// alice's key is an MD5 entry, which matches without a rewrite.
		"in sync": {User{Name: "alice", Privilege: 5, WantSecret: true, SecretIs: is(oldHash), SSHKeys: []string{rsaKey}}, nil},
		// pubkey-chain keeps names apart by case: Carol's entry isn't carol's.
		"chain entry in the step's case": {User{Name: "carol", Privilege: -1, SSHKeys: []string{edKey}}, []string{
			"username carol secret 9 " + noLogin, "ip ssh pubkey-chain", " username carol", "  key-hash " + edHash}},
		"unset settings are left": {User{Name: "bob", Privilege: -1}, nil},
		"new, key only": {User{Name: "carol", Privilege: 15, SSHKeys: []string{edKey}}, []string{
			"username carol secret 9 " + noLogin, "username carol privilege 15",
			"ip ssh pubkey-chain", " username carol", "  key-hash " + edHash}},
		"new, with a secret": {User{Name: "carol", Privilege: -1, WantSecret: true, Secret: newHash}, []string{"username carol secret 9 " + newHash}},
		"privilege":          {User{Name: "alice", Privilege: 15}, []string{"username alice privilege 15"}},
		"view":               {User{Name: "alice", Privilege: -1, View: "netops"}, []string{"username alice view netops"}},
		"secret changed": {User{Name: "alice", Privilege: -1, WantSecret: true, Secret: newHash, SecretIs: is(newHash)},
			[]string{"username alice secret 9 " + newHash}},
		"a type 7 password is replaced": {User{Name: "bob", Privilege: -1, WantSecret: true, Secret: newHash, SecretIs: is(newHash)},
			[]string{"username bob secret 9 " + newHash}},
		"key added": {User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey, edKey}},
			[]string{"ip ssh pubkey-chain", " username alice", "  key-hash " + edHash}},
		"key swapped": {User{Name: "alice", Privilege: -1, SSHKeys: []string{edKey}},
			[]string{"ip ssh pubkey-chain", " username alice", "  no key-hash ssh-rsa A5613DAC36241BD08D9A5C05A1ED602A alice@laptop", "  key-hash " + edHash}},
		"keys removed": {User{Name: "alice", Privilege: -1, SSHKeys: []string{}},
			[]string{"ip ssh pubkey-chain", " username alice", "  no key-hash ssh-rsa A5613DAC36241BD08D9A5C05A1ED602A alice@laptop"}},
		"absent": {User{Name: "bob", Privilege: -1, Absent: true}, []string{"no username bob", "ip ssh pubkey-chain", " no username bob"}},
		// carol has no account, but a Carol entry under pubkey-chain.
		"absent, a chain entry left": {User{Name: "carol", Privilege: -1, Absent: true}, []string{"ip ssh pubkey-chain", " no username Carol"}},
		"absent already":             {User{Name: "dave", Privilege: -1, Absent: true}, nil},
		"purge keeps ops": {User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"ops"}},
			[]string{"no username bob", "ip ssh pubkey-chain", " no username bob", "ip ssh pubkey-chain", " no username Carol"}},
		"purge, all kept": {User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"ops", "bob", "carol"}}, nil},
	} {
		got := tc.u.Commands(usersConfig)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: Commands = %q, want %q", name, got, tc.want)
		}
		if tc.u.InSync(usersConfig) != (tc.want == nil) {
			t.Errorf("%s: InSync = %v", name, tc.want != nil)
		}
		// The device's config once the commands are in is in sync: a second
		// apply has nothing to send.
		if after := WithLines(usersConfig, got); tc.u.Commands(after) != nil {
			t.Errorf("%s: after its own commands, still %q:\n%s", name, tc.u.Commands(after), after)
		}
	}
	// Without the HMAC key, any secret counts, but no secret doesn't.
	if (User{Name: "alice", Privilege: -1, WantSecret: true}).Commands(usersConfig) != nil {
		t.Error("a read without the key wanted alice's secret sent")
	}
}

func TestUserRemoveCommands(t *testing.T) {
	if got := (User{Name: "alice", Privilege: -1}).RemoveCommands(usersConfig); !slices.Equal(got, []string{"no username alice", "ip ssh pubkey-chain", " no username alice"}) {
		t.Errorf("remove %q", got)
	}
	// Never "no username alice secret 9 ...", which IOS XE 26.02 calls incomplete.
	if got := (User{Name: "ops", Privilege: -1}).RemoveCommands(usersConfig); !slices.Equal(got, []string{"no username ops"}) {
		t.Errorf("remove %q", got)
	}
	if got := (User{Name: "dave", Privilege: -1}).RemoveCommands(usersConfig); got != nil {
		t.Errorf("remove a missing account: %q", got)
	}
	// An entry for the name in any case goes with it.
	if got := (User{Name: "carol", Privilege: -1}).RemoveCommands(usersConfig); !slices.Equal(got, []string{"ip ssh pubkey-chain", " no username Carol"}) {
		t.Errorf("remove carol: %q", got)
	}
	// IOS takes "no username ALICE" as alice's account, and so does WithLines.
	if got := WithLines(usersConfig, []string{"no username ALICE"}); strings.Contains(got, "username alice privilege") {
		t.Errorf("no username ALICE left alice:\n%s", got)
	}
	after := WithLines(usersConfig, (User{Name: "alice", Privilege: -1}).RemoveCommands(usersConfig))
	if strings.Contains(after, "alice") {
		t.Errorf("after removal:\n%s", after)
	}
}

func TestUserGuard(t *testing.T) {
	for name, tc := range map[string]struct {
		u  User
		ok bool
	}{
		"another account":              {User{Name: "alice", Privilege: 1, Absent: false}, true},
		"login at 15":                  {User{Name: "ops", Privilege: 15}, true},
		"login, privilege left":        {User{Name: "ops", Privilege: -1}, true},
		"login demoted":                {User{Name: "ops", Privilege: 14}, false},
		"login removed":                {User{Name: "ops", Privilege: -1, Absent: true}, false},
		"login given a view":           {User{Name: "ops", Privilege: -1, View: "netops"}, false},
		"purge without keeping login":  {User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"bob"}}, false},
		"purge keeping login":          {User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"ops"}}, true},
		"purge from the login's step":  {User{Name: "ops", Privilege: 15, Purge: true}, true},
		"another account given a view": {User{Name: "alice", Privilege: -1, View: "netops"}, true},
		// IOS's local logins ignore case unless local-case is set.
		"login in other case removed":  {User{Name: "OPS", Privilege: -1, Absent: true}, false},
		"login in other case demoted":  {User{Name: "Ops", Privilege: 1}, false},
		"purge keeping login, in case": {User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"OPS"}}, true},
	} {
		if err := tc.u.Guard(Login{Name: "ops"}); (err == nil) != tc.ok {
			t.Errorf("%s: Guard = %v", name, err)
		}
	}
	if (User{Name: "admin", Privilege: -1, Absent: true}).Guard(Login{Name: "Admin"}) == nil {
		t.Error("removed admin while logged in as Admin")
	}
	// Without the login, no account change goes ahead.
	if (User{Name: "alice", Privilege: 15}).Guard(Login{}) == nil {
		t.Error("no login, and no refusal")
	}
}

// The login account's keys must keep the one Conn3x logs in with, and its
// privilege can drop below 15 only when enable lifts it.
func TestUserGuardLoginKeysAndEnable(t *testing.T) {
	withKey := Login{Name: "ops", Key: rsaHash}
	for name, tc := range map[string]struct {
		u  User
		l  Login
		ok bool
	}{
		"keys emptied":               {User{Name: "ops", Privilege: -1, SSHKeys: []string{}}, withKey, false},
		"keys without the login's":   {User{Name: "ops", Privilege: -1, SSHKeys: []string{edKey}}, withKey, false},
		"keys with the login's":      {User{Name: "ops", Privilege: -1, SSHKeys: []string{edKey, rsaKey}}, withKey, true},
		"keys left alone":            {User{Name: "ops", Privilege: -1}, Login{Name: "ops", KeyUnknown: true}, true},
		"a password login":           {User{Name: "ops", Privilege: -1, SSHKeys: []string{}}, Login{Name: "ops"}, true},
		"key unknown":                {User{Name: "ops", Privilege: -1, SSHKeys: []string{rsaKey}}, Login{Name: "ops", KeyUnknown: true}, false},
		"another account's keys":     {User{Name: "alice", Privilege: -1, SSHKeys: []string{}}, withKey, true},
		"privilege 1 with enable":    {User{Name: "ops", Privilege: 1}, Login{Name: "ops", Enable: true}, true},
		"privilege 1 without enable": {User{Name: "ops", Privilege: 1}, Login{Name: "ops"}, false},
		"view, even with enable":     {User{Name: "ops", Privilege: -1, View: "netops"}, Login{Name: "ops", Enable: true}, false},
		"removed, even with enable":  {User{Name: "ops", Privilege: -1, Absent: true}, Login{Name: "ops", Enable: true}, false},
	} {
		if err := tc.u.Guard(tc.l); (err == nil) != tc.ok {
			t.Errorf("%s: Guard = %v", name, err)
		}
	}
	if err := (User{Name: "ops", Privilege: -1, SSHKeys: []string{rsaKey}}).Guard(Login{Name: "ops", KeyUnknown: true}); err == nil || !strings.Contains(err.Error(), "can't tell which key") {
		t.Errorf("key unknown: %v", err)
	}
}

// keep_users and the step's own name compare without case.
func TestUserPurgeIgnoresCase(t *testing.T) {
	cfg := "username ops privilege 15 secret 9 " + oldHash + "\nusername admin secret 9 " + oldHash + "\nusername alice secret 9 " + oldHash + "\nusername ALICE secret 9 " + oldHash + "\n"
	if got := (User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"OPS", "Admin"}}).Commands(cfg); got != nil {
		t.Errorf("purge took %q", got)
	}
}

// Mask leaves no secret in text bound for a log or an error: every
// lines_wo kind of line, a username's secret or password, and a line as a
// session echoes it after the prompt.
func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		"tacacs-server key MyKey99":                     "tacacs-server key <hidden>",
		" key MyKey99":                                  " key <hidden>",
		"ntp authentication-key 1 md5 MyKey99 7":        "ntp authentication-key <hidden>",
		"username alice secret 9 " + oldHash:            "username alice secret <hidden>",
		"username bob password 7 0822455D0A16MyKey99":   "username bob password <hidden>",
		"r2(config)#username alice secret 9 " + oldHash: "r2(config)#username alice secret <hidden>",
		"description uplink":                            "description uplink",
		"  key-hash " + rsaHash:                         "  key-hash " + rsaHash,
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}

// IOS refuses some lines with ERROR: at the start of a line, and that
// fails the apply, masked; ERROR: inside a line it echoes doesn't.
func TestSessionErrors(t *testing.T) {
	for out, n := range map[string]int{
		"ERROR: Can not have both a user password and a user secret\n": 1,
		"r2(config-if)#description ERROR: x\n":                         0,
		" description ERROR: x\n":                                      0,
		"% Invalid input detected at '^' marker.\n":                    1,
	} {
		if got := sessionErrors(out); len(got) != n {
			t.Errorf("sessionErrors(%q) = %q", out, got)
		}
	}
	ctx := context.Background()
	line := "username bob secret 9 " + oldHash
	f := &fakeIOS{show: map[string]string{"show running-config": "Current configuration : 1 bytes\n" + usersConfig + "end\n"}, refuse: line,
		refuseAs: "ERROR: Can not have both a user password and a user secret"}
	base, _ := RunningConfig(ctx, f)
	_, err := Apply(ctx, f, reconnectTo(f), base, []string{line, "interface Loopback1", " description ERROR: x"}, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "Can not have both") || !f.reverted {
		t.Fatalf("refused secret: %v, reverted %v", err, f.reverted)
	}
	// The diff Apply returns is masked by the platform's mask before it's
	// logged; the error is masked here.
	if strings.Contains(err.Error(), oldHash) {
		t.Errorf("the hash got out: %v", err)
	}
	// A refusal that quotes the line has it masked.
	f = &fakeIOS{show: f.show, refuse: line, refuseAs: "% Bad secret: " + line}
	if _, err := Apply(ctx, f, reconnectTo(f), base, []string{line}, time.Millisecond); err == nil || strings.Contains(err.Error(), oldHash) {
		t.Errorf("a refusal quoting the secret: %v", err)
	}
	// What the device said, in an error, has the secret masked.
	f = &fakeIOS{show: f.show, noTimer: true}
	if _, err := Apply(ctx, f, reconnectTo(f), base, []string{line}, time.Millisecond); err == nil || strings.Contains(err.Error(), oldHash) || !strings.Contains(err.Error(), "secret <hidden>") {
		t.Errorf("no revert timer: %v", err)
	}
	// A refusal that isn't one passes.
	f = &fakeIOS{show: f.show}
	if _, err := Apply(ctx, f, reconnectTo(f), base, []string{"interface Loopback1", " description ERROR: x"}, time.Millisecond); err != nil {
		t.Errorf("description ERROR: x: %v", err)
	}
}

func TestUserValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		u  User
		ok bool
	}{
		"plain":           {User{Name: "alice", Privilege: 15, SSHKeys: []string{rsaKey, edKey}}, true},
		"bad name":        {User{Name: "al ice", Privilege: -1}, false},
		"bad keep":        {User{Name: "alice", Privilege: -1, Keep: []string{"b\nob"}}, false},
		"privilege 16":    {User{Name: "alice", Privilege: 16}, false},
		"bad view":        {User{Name: "alice", Privilege: -1, View: "a b"}, false},
		"absent and keys": {User{Name: "alice", Privilege: -1, Absent: true, SSHKeys: []string{}}, false},
		"absent, secret":  {User{Name: "alice", Privilege: -1, Absent: true, WantSecret: true}, false},
		"bad key":         {User{Name: "alice", Privilege: -1, SSHKeys: []string{"ssh-rsa not!base64"}}, false},
		"dss key":         {User{Name: "alice", Privilege: -1, SSHKeys: []string{"ssh-dss AAAA"}}, false},
		"two keys":        {User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey, edKey}}, true},
		"three keys":      {User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey, edKey, edKey + " other"}}, false},
		"a key twice":     {User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey, rsaKey + " again"}}, false},
	} {
		if err := tc.u.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
}

// Through the fake device: the password never reaches the session, only
// its hash, and removing an account confirms IOS's prompt for each entry.
func TestUserApply(t *testing.T) {
	ctx := context.Background()
	f := &fakeIOS{show: map[string]string{"show running-config": "Current configuration : 1 bytes\n" + usersConfig + "end\n"}}
	base, _ := RunningConfig(ctx, f)
	hash := SecretHash("Secret1", "newsaltnewsalt")
	u := User{Name: "carol", Privilege: 15, WantSecret: true, Secret: hash, SSHKeys: []string{rsaKey}, Purge: true, Keep: []string{"ops", "alice"}}
	if _, err := Apply(ctx, f, reconnectTo(f), base, u.Commands(base), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.scripts, "\n")
	if strings.Contains(all, "Secret1") || !strings.Contains(all, "username carol secret 9 "+hash+"\n") {
		t.Errorf("scripts:\n%s", all)
	}
	// IOS asks [confirm] for an account, not for its pubkey-chain entry.
	if !strings.Contains(all, "\nno username bob\n\n") || strings.Contains(all, " no username bob\n\n") {
		t.Errorf("confirms:\n%s", all)
	}
}

// Check refuses a name in another case than the device's account, which
// IOS would take as that account, and a secret for an account with a
// password line, which IOS refuses.
func TestUserCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		u    User
		want string // in the error; "" for none
	}{
		"same case":              {User{Name: "alice", Privilege: 15}, ""},
		"new account":            {User{Name: "carol", Privilege: 15}, ""},
		"other case":             {User{Name: "ALICE", Privilege: -1, SSHKeys: []string{rsaKey}}, "the device has the account alice"},
		"other case, absent":     {User{Name: "Alice", Privilege: -1, Absent: true}, "name the step alice"},
		"secret over a password": {User{Name: "bob", Privilege: -1, WantSecret: true}, "has a password line"},
		"password left alone":    {User{Name: "bob", Privilege: 3, SSHKeys: []string{rsaKey}}, ""},
	} {
		err := tc.u.Check(usersConfig)
		if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: Check = %v, want %q", name, err, tc.want)
		}
	}
	// Read without case: ALICE's account is alice's, privilege and all.
	if a := readAccount(usersConfig, "ALICE"); !a.there || a.spelled != "alice" || a.privilege != 5 {
		t.Errorf("readAccount(ALICE) = %+v", a)
	}
}

// Keys under a pubkey-chain entry spelled another way are the account's
// too: ssh_keys, removal and purge reach them.
func TestUserChainEntriesInOtherCases(t *testing.T) {
	cfg := "username ops privilege 15 secret 9 " + oldHash + "\nusername alice secret 9 " + oldHash + "\n" +
		"ip ssh pubkey-chain\n" +
		" username ops\n  key-hash " + rsaHash + "\n" +
		" username OPS\n  key-hash " + edHash + "\n" +
		" username alice\n  key-hash " + rsaHash + "\n" +
		" username ALICE\n  key-hash " + rsaHash + "\n  key-hash " + edHash + "\n" +
		" username Alice\n  key-hash " + edHash + "\n" +
		" username ghost\n  key-hash " + edHash + "\n"
	alice := User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey}}
	// Fable's probe: the whole-entry removal goes before any entry's
	// block, never at its prompt.
	want := []string{"ip ssh pubkey-chain",
		" no username Alice",                         // nothing listed left
		" username ALICE", "  no key-hash " + edHash} // a listed key stays
	if got := alice.Commands(cfg); !slices.Equal(got, want) {
		t.Errorf("ssh_keys: %q, want %q", got, want)
	}
	if after := WithLines(cfg, alice.Commands(cfg)); !alice.InSync(after) {
		t.Errorf("not in sync after its own commands:\n%s", after)
	}
	want = []string{"no username alice", "ip ssh pubkey-chain", " no username alice", " no username ALICE", " no username Alice"}
	if got := alice.RemoveCommands(cfg); !slices.Equal(got, want) {
		t.Errorf("remove: %q, want %q", got, want)
	}
	// Purge sweeps an entry no kept account goes by, and keeps the login's
	// in every case.
	purge := User{Name: "alice", Privilege: -1, Purge: true, Keep: []string{"ops"}}
	if got := purge.Commands(cfg); !slices.Equal(got, []string{"ip ssh pubkey-chain", " no username ghost"}) {
		t.Errorf("purge: %q", got)
	}
}

// users counts an account once whatever its case, as IOS does, so purge
// removes it once.
func TestUsersFoldCase(t *testing.T) {
	cfg := "username ops secret 9 " + oldHash + "\nusername alice secret 9 " + oldHash + "\nusername ALICE privilege 3\n"
	if got := users(cfg); !slices.Equal(got, []string{"ops", "alice"}) {
		t.Errorf("users = %q", got)
	}
	if got := (User{Name: "ops", Privilege: -1, Purge: true}).Commands(cfg); !slices.Equal(got, []string{"no username alice"}) {
		t.Errorf("purge = %q", got)
	}
}

// safeOrder fails when a " no username" line comes after a pubkey-chain
// entry's block with no exit between, where it would be typed at the
// entry's prompt.
func safeOrder(t *testing.T, what string, lines []string) {
	t.Helper()
	inEntry := false
	for _, l := range lines {
		switch {
		case !strings.HasPrefix(l, " "), l == " exit":
			inEntry = false
		case strings.HasPrefix(l, " no username ") && inEntry:
			t.Errorf("%s: %q typed at an entry's prompt:\n%s", what, l, strings.Join(lines, "\n"))
		case strings.HasPrefix(l, " username "):
			inEntry = true
		}
	}
}

// No whole-entry removal is ever typed at another entry's prompt: Commands
// puts removals first, and session adds an exit if one ever follows.
func TestChainRemovalOrder(t *testing.T) {
	cfg := "username ops privilege 15 secret 9 " + oldHash + "\nusername alice secret 9 " + oldHash + "\n" +
		"ip ssh pubkey-chain\n" +
		" username alice\n  key-hash " + rsaHash + "\n" +
		" username ALICE\n  key-hash " + rsaHash + "\n  key-hash " + edHash + "\n" +
		" username Alice\n  key-hash " + edHash + "\n" +
		" username aLiCe\n  key-hash " + edHash + "\n" +
		" username ghost\n  key-hash " + edHash + "\n"
	for name, u := range map[string]User{
		"keys":       {Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey}},
		"new key":    {Name: "alice", Privilege: -1, SSHKeys: []string{edKey}},
		"no keys":    {Name: "alice", Privilege: -1, SSHKeys: []string{}},
		"keys+purge": {Name: "alice", Privilege: -1, SSHKeys: []string{edKey}, Purge: true, Keep: []string{"ops"}},
		"absent":     {Name: "alice", Privilege: -1, Absent: true},
	} {
		cmds := u.Commands(cfg)
		safeOrder(t, name, cmds)
		safeOrder(t, name+" session", session(cmds))
	}
	// Given a removal after a block, session leaves the block first.
	got := session([]string{"ip ssh pubkey-chain", " username ALICE", "  no key-hash " + edHash, " no username Alice"})
	safeOrder(t, "session", got)
	if !slices.Contains(got, " exit") {
		t.Errorf("no exit: %q", got)
	}
	// Two removals after one block need one exit: the first leaves the
	// entry's prompt, and the second is already at conf-ssh-pubkey.
	got = session([]string{"ip ssh pubkey-chain", " username a", "  key-hash " + edHash, " no username b", " no username c"})
	if n := strings.Count(strings.Join(got, "\n")+"\n", " exit\n"); n != 1 {
		t.Errorf("%d exits: %q", n, got)
	}
	// Whole-entry removals alone still go out: alice's own entry is right,
	// and Alice's holds only a key ssh_keys doesn't list.
	only := "username alice secret 9 " + oldHash + "\nip ssh pubkey-chain\n username alice\n  key-hash " + rsaHash + "\n username Alice\n  key-hash " + edHash + "\n"
	if got := (User{Name: "alice", Privilege: -1, SSHKeys: []string{rsaKey}}).Commands(only); !slices.Equal(got, []string{"ip ssh pubkey-chain", " no username Alice"}) {
		t.Errorf("removals only: %q", got)
	}
	// A new top-level command starts from global configuration again, so a
	// removal in a later block needs no exit.
	got = session([]string{"ip ssh pubkey-chain", " username a", "  key-hash " + edHash, "ip ssh pubkey-chain", " no username b"})
	if slices.Contains(got, " exit") {
		t.Errorf("an exit after end: %q", got)
	}
}
