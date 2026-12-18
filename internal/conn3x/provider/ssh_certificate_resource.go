// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/sshkey"
	"github.com/opentofu/opentofu/internal/providers"
)

var sshCertificateSettings = []string{"type", "signing_key_path", "public_key_path", "public_key", "principals", "valid_from", "valid_to",
	"serial", "identifier", "options", "renew_before", "mode", "owner", "group"}

func sshCertificateSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. An SSH host or user certificate, signed on the host with its ssh-keygen and a CA key already there. The CA key never leaves the host and never reaches state.",
		Attributes: map[string]*configschema.Attribute{
			"id":               {Type: cty.String, Computed: true},
			"revision":         revisionAttr(),
			"type":             {Type: cty.String, Required: true, Description: "\"host\" for a host key that clients trust through an @cert-authority line, or \"user\" for a login key that sshd trusts through TrustedUserCAKeys."},
			"signing_key_path": {Type: cty.String, Required: true, Description: "Absolute path of the CA's private key on the host, unencrypted and readable only by its owner. Conn3x names it to ssh-keygen and never reads it."},
			"public_key_path":  {Type: cty.String, Optional: true, Description: "Absolute path of the public key to sign, on the host, such as /etc/ssh/ssh_host_ed25519_key.pub. Set this or public_key."},
			"public_key":       {Type: cty.String, Optional: true, Description: "The public key to sign, as an authorized_keys line, such as another host's ssh_keypair public_key. Set this or public_key_path."},
			"path":             {Type: cty.String, Optional: true, Computed: true, Description: "Absolute path the certificate is written to. Required with public_key. With public_key_path it defaults to where ssh-keygen puts it: the key's path without .pub, with -cert.pub on the end."},
			"principals":       {Type: cty.List(cty.String), Optional: true, Description: "Names the certificate is good for: the host's names and addresses for a host certificate, the accounts it may log in as for a user certificate."},
			"valid_from":       {Type: cty.String, Optional: true, Description: "When it starts: \"always\" (default), a UTC date as YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS, or a time from signing such as \"-5m\"."},
			"valid_to":         {Type: cty.String, Optional: true, Description: "When it ends: \"forever\" (default), a UTC date in the same forms, or a time from signing such as \"+52w\". Times are numbers with s, m, h, d or w after them."},
			"serial":           {Type: cty.Number, Optional: true, Description: "Serial number, for a revocation list to name. Defaults to 0."},
			"identifier":       {Type: cty.String, Optional: true, Description: "The key ID, which sshd logs when the certificate is used, such as the host's or person's name. Defaults to empty."},
			"options":          {Type: cty.List(cty.String), Optional: true, Description: "For a user certificate: ssh-keygen -O options, applied in order to the permit- extensions every user certificate starts with. clear, no-x11-forwarding, no-agent-forwarding, no-port-forwarding, no-pty, no-user-rc, their permit- forms, no-touch-required, verify-required, force-command=COMMAND and source-address=ADDRESSES."},
			"renew_before":     {Type: cty.String, Optional: true, Description: "With a valid_to relative to signing: plan a new certificate when less than this is left, such as \"4w\". Unset signs again once it has ended."},
			"mode":             {Type: cty.String, Optional: true, Description: "Octal permissions of the certificate. Defaults to \"0644\"."},
			"owner":            {Type: cty.String, Optional: true, Description: "Owner. Unset keeps the file's."},
			"group":            {Type: cty.String, Optional: true, Description: "Group. Unset keeps the file's."},
			"on_remove":        {Type: cty.String, Optional: true, Computed: true, Description: "\"forget\" (default) leaves the certificate, \"delete\" removes it."},
			"certificate":      {Type: cty.String, Computed: true, Description: "The certificate, as the file holds it, for a file step on the host it's for."},
			"ca_public_key":    {Type: cty.String, Computed: true, Description: "The CA key's public half, for an @cert-authority line in known_hosts or a TrustedUserCAKeys file."},
			"ca_fingerprint":   {Type: cty.String, Computed: true, Description: "The CA key's SHA256 fingerprint, as ssh-keygen -l prints it."},
			"not_after":        {Type: cty.String, Computed: true, Description: "When the certificate ends, in RFC 3339; null when it doesn't."},
			"in_sync":          {Type: cty.Bool, Computed: true, Description: "Whether the file holds a certificate of this key, signed by this CA, with these settings, and more than renew_before left."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func sshCertificateFrom(v cty.Value) sshkey.Certificate {
	var serial uint64
	if s := v.GetAttr("serial"); known(s) {
		serial, _ = s.AsBigFloat().Uint64()
	}
	return sshkey.Certificate{Type: stringOr(v.GetAttr("type"), ""), SigningKeyPath: stringOr(v.GetAttr("signing_key_path"), ""),
		PublicKeyPath: stringOr(v.GetAttr("public_key_path"), ""), PublicKey: stringOr(v.GetAttr("public_key"), ""), Path: stringOr(v.GetAttr("path"), ""),
		Principals: stringList(v.GetAttr("principals")), ValidFrom: stringOr(v.GetAttr("valid_from"), ""), ValidTo: stringOr(v.GetAttr("valid_to"), ""),
		Serial: serial, Identifier: stringOr(v.GetAttr("identifier"), ""), Options: stringList(v.GetAttr("options")), RenewBefore: stringOr(v.GetAttr("renew_before"), ""),
		Mode: stringOr(v.GetAttr("mode"), ""), Owner: stringOr(v.GetAttr("owner"), ""), Group: stringOr(v.GetAttr("group"), "")}
}

func validSSHCertificate(v cty.Value) error {
	if s := v.GetAttr("serial"); known(s) {
		if _, acc := s.AsBigFloat().Uint64(); acc != 0 || !s.AsBigFloat().IsInt() {
			return fmt.Errorf("serial %s must be a whole number from 0 to 18446744073709551615", s.AsBigFloat().Text('f', -1))
		}
	}
	return sshCertificateFrom(v).Validate()
}

func planSSHCertificate(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	// path defaults to the one ssh-keygen derives from public_key_path, so
	// state always names the file.
	cfg := req.Config
	if cfg.Type() == cty.NilType {
		cfg = req.ProposedNewState
	}
	if !req.ProposedNewState.IsNull() && cfg.GetAttr("path").IsNull() {
		vals := req.ProposedNewState.AsValueMap()
		vals["path"] = cty.NullVal(cty.String)
		if k := vals["public_key_path"]; !k.IsKnown() {
			vals["path"] = cty.UnknownVal(cty.String)
		} else if !k.IsNull() {
			vals["path"] = cty.StringVal(sshkey.CertPath(k.AsString()))
		}
		req.ProposedNewState = cty.ObjectVal(vals)
	}
	return unknownWhenStale(planSynced(req, "ssh_certificate", []string{"path"}, sshCertificateSettings), "certificate", "ca_public_key", "ca_fingerprint", "not_after")
}

func sshCertificateAttrs(v cty.Value, s sshkey.CertificateState) cty.Value {
	notAfter := ""
	if t := s.NotAfter(); !t.IsZero() {
		notAfter = t.Format(time.RFC3339)
	}
	v = withAttr(withAttr(v, "certificate", s.Line), "ca_public_key", s.CAPublicKey())
	return withAttr(withAttr(v, "ca_fingerprint", s.CAFingerprint()), "not_after", notAfter)
}

func readSSHCertificate(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		c := sshCertificateFrom(prior)
		s, err := sshkey.ReadCertificate(ctx, h, c)
		if err != nil {
			return cty.NilVal, err
		}
		return withSync(sshCertificateAttrs(prior, s), c.Matches(s, tlsNow())), nil
	})
}

func applySSHCertificate(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return applyPathResource(ctx, req,
		func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
			if err := validSSHCertificate(planned); err != nil {
				return cty.NilVal, errors.New("ssh_certificate: " + err.Error())
			}
			c := sshCertificateFrom(planned)
			s, err := sshkey.ApplyCertificate(ctx, h, c, tlsNow())
			if err != nil {
				return cty.NilVal, fmt.Errorf("ssh_certificate %s: %w", c.WithDefaults().Path, err)
			}
			return withSync(sshCertificateAttrs(planned, s), true), nil
		},
		func(ctx context.Context, h *hostConn, prior cty.Value) error {
			return sshkey.DeleteCertificate(ctx, h, prior.GetAttr("path").AsString())
		})
}
