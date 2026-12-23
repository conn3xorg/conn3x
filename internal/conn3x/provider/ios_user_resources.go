// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/zclconf/go-cty/cty"
	gossh "golang.org/x/crypto/ssh"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/ios"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func iosUserFrom(v cty.Value) ios.User {
	u := ios.User{Name: stringOr(v.GetAttr("name"), ""), Privilege: -1, View: stringOr(v.GetAttr("view"), ""),
		Absent: stringOr(v.GetAttr("state"), "present") == "absent"}
	if p := v.GetAttr("privilege"); known(p) {
		n, _ := p.AsBigFloat().Int64()
		u.Privilege = int(n)
	}
	if l := v.GetAttr("ssh_keys"); known(l) {
		u.SSHKeys = append([]string{}, stringList(l)...)
	}
	if p := v.GetAttr("purge"); known(p) {
		u.Purge = p.True()
	}
	if l := v.GetAttr("keep_users"); known(l) {
		u.Keep = stringList(l)
	}
	// password_hmac is unknown while a new password is planned.
	stored := v.GetAttr("password_hmac")
	u.WantSecret = !stored.IsNull()
	// Without the key that made password_hmac, a read can't tell which
	// secret the device holds, only that it has one.
	if key, err := hmacKey(false); err == nil && known(stored) && checkHMACKey(stored.AsString(), key) == nil {
		id := iosUserID(v)
		u.SecretIs = func(hash string) bool {
			return hmac.Equal([]byte(iosSecretHMAC(key, id, hash)), []byte(stored.AsString()))
		}
	}
	return u
}

func iosUserID(v cty.Value) string {
	return passwordID("ios_user", stringOr(v.GetAttr("ssh").GetAttr("host"), ""), stringOr(v.GetAttr("name"), ""))
}

// iosSecret is the type 9 hash ios_user sends for password_wo. Its salt
// comes from the key and the stretched password, as eosSecret's does, so
// the same password always gives the same hash and a plan can say what a
// read should find.
func iosSecret(key []byte, id, password string) string {
	salt := hmac.New(sha256.New, key)
	salt.Write([]byte("conn3x ios salt\x00" + passwordHMAC(key, id, password)))
	return ios.SecretHash(password, ios.SecretSalt(salt.Sum(nil)))
}

// iosSecretHMAC is what password_hmac records: an HMAC of the hash the
// device should hold, never the password or the hash.
func iosSecretHMAC(key []byte, id, hash string) string {
	return passwordTag + contentHMAC(key, id, "ios secret:"+hash)
}

func iosPasswordHMAC(key []byte, id, password string) string {
	return iosSecretHMAC(key, id, iosSecret(key, id, password))
}

var iosUserKind = cliKind{
	p:        iosPlatform,
	name:     "user",
	keys:     []string{"name"},
	settings: []string{"privilege", "view", "ssh_keys", "password_hmac", "state", "purge", "keep_users"},
	deletes:  true,
	config:   func(v cty.Value) cliWant { return iosUserFrom(v) },
	remove:   func(v cty.Value, running string) []string { return iosUserFrom(v).RemoveCommands(running) },
	// guard is set by applyIOSUser, which has the context to log in with.
}

// iosLogin is how Conn3x logs in for v: the ssh block's user, or the User
// its ssh_config_file gives, with no name when that can't be worked out,
// which Guard refuses. When u changes that account's keys, it logs in
// once more to learn which key the device takes.
func iosLogin(ctx context.Context, v cty.Value, u ios.User) ios.Login {
	conn := v.GetAttr("ssh")
	cfg, err := sshConfig(conn)
	if err != nil {
		return ios.Login{}
	}
	l := ios.Login{Name: cfg.User}
	if b := conn.GetAttr("become"); known(b) && b.True() && stringOr(conn.GetAttr("become_password_file"), "") != "" {
		l.Enable = true
	}
	if u.SSHKeys != nil && strings.EqualFold(u.Name, cfg.User) {
		l.Key, l.KeyUnknown = iosLoginKey(ctx, conn, cfg.Password != nil)
	}
	return l
}

// iosLoginKey is the key a fresh login to the device uses, as ios.KeyHash
// gives it, or "" when it logs in with a password. unknown is true when
// it can't tell, as with an SSH certificate, which IOS takes through its
// CA rather than a key-hash line.
func iosLoginKey(ctx context.Context, conn cty.Value, password bool) (key string, unknown bool) {
	d, err := iosPlatform.reconnect(conn)(ctx)
	if err != nil {
		return "", true
	}
	if c, ok := d.(interface{ Close() error }); ok {
		defer func() { _ = c.Close() }()
	}
	var login any = d
	if e, ok := d.(ios.Enable); ok {
		login = e.Login
	}
	var k gossh.PublicKey
	if c, ok := login.(interface{ LoginKey() gossh.PublicKey }); ok {
		k = c.LoginKey()
	}
	return loginKeyHash(k, password)
}

// loginKeyHash is k as ios.KeyHash gives it; no key is a password login
// when there's a password to log in with, and unknown otherwise.
func loginKeyHash(k gossh.PublicKey, password bool) (key string, unknown bool) {
	if _, cert := k.(*gossh.Certificate); cert || (k == nil && !password) {
		return "", true
	}
	if k == nil {
		return "", false
	}
	h, err := ios.KeyHash(strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k))))
	return h, err != nil
}

func iosUserSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: iosExperimental + "A local account on a Cisco IOS XE device: its privilege, view, password and SSH keys. Settings left unset are left alone. Conn3x won't demote or remove the account it logs in as.",
		Attributes: map[string]*configschema.Attribute{
			"id":            {Type: cty.String, Computed: true},
			"revision":      revisionAttr(),
			"name":          {Type: cty.String, Required: true, Description: "The user name."},
			"privilege":     {Type: cty.Number, Optional: true, Description: "0 to 15. Conn3x's own login needs 15."},
			"view":          {Type: cty.String, Optional: true, Description: "A parser view the account is limited to, which the device must already have."},
			"password_wo":   {Type: cty.String, Optional: true, Sensitive: true, WriteOnly: true, Description: "Write-only: the password, never kept in state. Conn3x hashes it here and sends the type 9 (scrypt) hash as secret 9, so the password itself never reaches the CLI; a new value plans a change through password_hmac. Unset leaves the account's password alone, and a new account gets a secret no password is known to match, for SSH keys only."},
			"password_hmac": {Type: cty.String, Computed: true, Description: "An HMAC of the hash the device should hold for password_wo, keyed outside state. A new password plans a change, and a refresh finds an account with another one out of sync."},
			"ssh_keys":      {Type: cty.List(cty.String), Optional: true, Description: "The account's public keys, one line each, such as \"ssh-rsa AAAA... alice@laptop\". They go under ip ssh pubkey-chain as key-hash lines. Keys not listed are deleted; [] deletes them all, and unset leaves them alone."},
			"state":         {Type: cty.String, Optional: true, Description: "\"present\" (default), or \"absent\" to make sure the account isn't there."},
			"purge":         {Type: cty.Bool, Optional: true, Description: "true removes every other account on the device that keep_users doesn't name. Refused unless keep_users names the account Conn3x logs in as."},
			"keep_users":    {Type: cty.List(cty.String), Optional: true, Description: "The accounts purge leaves, besides this one. Name every account other steps manage."},
			"on_remove":     {Type: cty.String, Optional: true, Computed: true, Description: "\"delete\" (default) removes the account when the step goes, as with every step that grants access; \"forget\" leaves it."},
			"in_sync":       {Type: cty.Bool, Computed: true, Description: "Whether the account matched at the last refresh."},
			"circuit":       eosCircuitAttr(),
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func validateIOSUser(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	diags = diags.Append(validateOnRemove(cfg))
	if s := stringOr(cfg.GetAttr("state"), "present"); s != "present" && s != "absent" {
		diags = diags.Append(attrError("state", fmt.Sprintf("state must be \"present\" or \"absent\", not %q", s)))
	}
	u := iosUserFrom(cfg)
	u.WantSecret = !cfg.GetAttr("password_wo").IsNull()
	if err := u.Validate(); err != nil {
		diags = diags.Append(attrError("name", err.Error()))
	}
	return diags
}

func planIOSUser(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	return planPasswordAs(deleteByDefault(req), "ios_user", iosUserKind.settings, planSynced, iosPasswordHMAC)
}

// applyIOSUser hashes the step's password, which only the config holds,
// as applyEOSUser does, and refuses to delete the login it uses.
func applyIOSUser(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	if req.PlannedState.IsNull() && !req.PriorState.IsNull() && req.PriorState.GetAttr("on_remove").AsString() == onRemoveDelete {
		var resp providers.ApplyResourceChangeResponse
		name, login := req.PriorState.GetAttr("name").AsString(), iosLogin(ctx, req.PriorState, ios.User{}).Name
		if login == "" {
			resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("ios_user: Conn3x can't tell which account it logs in as, so it won't delete %s; set on_remove = \"forget\" to drop the step", name))
			return resp
		}
		if strings.EqualFold(name, login) {
			resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("ios_user: Conn3x logs in as %s, so it won't delete that account; set on_remove = \"forget\" to drop the step", login))
			return resp
		}
	}
	k := iosUserKind
	k.guard = func(v cty.Value, config, _ string) error {
		u := iosUserFrom(v)
		if err := u.Guard(iosLogin(ctx, v, u)); err != nil {
			return err
		}
		return u.Check(config)
	}
	var mac string
	if !req.PlannedState.IsNull() && iosUserFrom(req.PlannedState).WantSecret {
		var resp providers.ApplyResourceChangeResponse
		password := ""
		if !req.Config.IsNull() {
			password = stringOr(req.Config.GetAttr("password_wo"), "")
		}
		if password == "" {
			resp.Diagnostics = resp.Diagnostics.Append(errors.New("ios_user: password_wo didn't reach the apply; it's write-only, so set it in the step's config"))
			return resp
		}
		key, err := hmacKey(true)
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(attrError("password_wo", err.Error()))
			return resp
		}
		id := iosUserID(req.PlannedState)
		hash := iosSecret(key, id, password)
		mac = iosSecretHMAC(key, id, hash)
		k.config = func(v cty.Value) cliWant {
			u := iosUserFrom(v)
			u.Secret, u.SecretIs = hash, func(h string) bool { return h == hash }
			return u
		}
	}
	resp := k.apply(ctx, req)
	if !resp.NewState.IsNull() {
		vals := resp.NewState.AsValueMap()
		vals["password_wo"] = cty.NullVal(cty.String)
		if mac != "" {
			vals["password_hmac"] = cty.StringVal(mac)
		}
		resp.NewState = cty.ObjectVal(vals)
	}
	return resp
}
