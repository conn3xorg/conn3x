// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type realmVars struct {
	Port, KeyFile, KnownHosts, Computer, OnRemove string
	Join                                          bool
}

const (
	adPass    = "Adm1n pass;$(touch /tmp/pwned)'\""
	aliceName = "alice@ad.c3x.test"
)

// realm_join against a Samba domain controller in a container, from Rocky
// Linux 10 and Ubuntu 24.04: the step refuses a host without the tools,
// with realmd masked, or with an sssd domain or keytab realmd doesn't
// know, then joins with an ephemeral password that never reaches state,
// plans clean, doesn't join again, resolves a domain user, and leaves
// with on_remove = "leave", which keeps the computer account.
//
// Samba's provisioning panics in a rootless container, and realmd needs
// polkit, which needs privileges, so this runs only when asked, on rootful
// Podman:
//
//	CONTAINER_CONNECTION=podman-machine-default-root CONN3X_E2E_AD=1 go test -tags e2e ./test/e2e -run TestRealmJoin -v
//
// On Linux, run it as root instead of setting CONTAINER_CONNECTION.
func TestRealmJoin(t *testing.T) {
	if os.Getenv("CONN3X_E2E_AD") == "" {
		t.Skip("set CONN3X_E2E_AD=1 on rootful Podman; see the comment above")
	}
	net, dc := startDomainController(t)
	setups := map[string]string{
		"rocky10": "dnf -y -q install realmd sssd adcli oddjob oddjob-mkhomedir krb5-workstation",
		// The packages the page lists. realmd on Debian and Ubuntu checks
		// its packages through PackageKit, and adcli needs a default realm
		// in krb5.conf, which krb5-user writes from its debconf answer.
		// polkitd installed after D-Bus started needs D-Bus to read its
		// policy.
		"ubuntu2404": `export DEBIAN_FRONTEND=noninteractive
echo 'krb5-config krb5-config/default_realm string AD.C3X.TEST' | debconf-set-selections
apt-get update -qq && apt-get install -y -qq realmd sssd sssd-tools adcli libnss-sss libpam-sss packagekit krb5-user >/dev/null
grep -q 'default_realm = AD.C3X.TEST' /etc/krb5.conf
systemctl reload dbus && systemctl restart polkit`,
	}
	for image, setup := range setups {
		t.Run(image, func(t *testing.T) {
			computer := strings.ToUpper(strings.TrimSuffix(image, "2404"))
			box := startHostWith(t, image, "--privileged", "--network", net, "--dns", dc.ip)
			w := newWorkdir(t, "realm_join")
			w.env = append(w.env, "TF_VAR_pass="+adPass)
			write := func(v realmVars) {
				v.Port, v.KeyFile, v.KnownHosts, v.Computer = box.port, box.keyFile, box.knownHosts, computer
				w.writeAs("main.circuit.hcl", v)
			}
			sh := func(script string) string { return strings.TrimSpace(box.exec("", "sh", "-c", script)) }

			write(realmVars{Join: true, OnRemove: "forget"})
			w.mustConn3x("init", "-no-color")
			// Without realmd, the step fails, naming it, and joins nothing.
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "install the realmd package") {
				t.Fatalf("an apply without realmd should fail naming it (exit %d):\n%s", code, out)
			}
			sh(setup)
			// A masked realmd, or an sssd domain realmd didn't make, is
			// refused, never read as no domain.
			sh("systemctl mask realmd && systemctl stop realmd")
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "realmd is masked") {
				t.Errorf("an apply with realmd masked should fail naming it (exit %d):\n%s", code, out)
			}
			sh("systemctl unmask realmd && mkdir -p /etc/sssd/conf.d && printf '[domain/corp.example.org]\\nid_provider = ldap\\n' > /etc/sssd/conf.d/corp.conf")
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "[domain/corp.example.org]") {
				t.Errorf("an apply over another sssd domain should fail naming it (exit %d):\n%s", code, out)
			}
			sh("rm /etc/sssd/conf.d/corp.conf")
			// So is a keytab made by hand for another realm.
			sh(`printf 'addent -password -p host/web9@CORP.EXAMPLE.ORG -k 1 -e aes256-cts-hmac-sha1-96\nSome-pass1\nwkt /etc/krb5.keytab\n' | ktutil >/dev/null`)
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "/etc/krb5.keytab has keys for realm CORP.EXAMPLE.ORG") {
				t.Errorf("an apply over another realm's keytab should fail naming it (exit %d):\n%s", code, out)
			}
			sh("rm /etc/krb5.keytab")

			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := sh("realm list --name-only"); got != "ad.c3x.test" {
				t.Errorf("realm list: %q", got)
			}
			if got := sh("id -un " + aliceName); got != aliceName {
				t.Errorf("id %s: %q", aliceName, got)
			}
			if got := dc.exec(t, "samba-tool computer show "+computer+" --attributes=distinguishedName"); !strings.Contains(got, "CN="+computer+",OU=Linux,DC=ad,DC=c3x,DC=test") {
				t.Errorf("the computer account isn't in the OU:\n%s", got)
			}
			if got := sh("test -e /tmp/pwned && echo ran || echo safe"); got != "safe" {
				t.Error("the password ran as a command")
			}
			state, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(state), "Adm1n") {
				t.Error("the password reached state")
			}

			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Errorf("a plan after joining should be clean:\n%s", out)
			}
			created := dc.exec(t, "samba-tool computer show "+computer+" --attributes=whenChanged")
			if out := w.mustConn3x("apply", "-auto-approve", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Errorf("a second apply should change nothing:\n%s", out)
			}
			if got := dc.exec(t, "samba-tool computer show "+computer+" --attributes=whenChanged"); got != created {
				t.Errorf("a second apply joined again: %q, then %q", created, got)
			}

			// on_remove = "leave" takes the host out when the step goes,
			// and the computer account stays.
			write(realmVars{Join: true, OnRemove: "leave"})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := sh("realm list --name-only"); got != "ad.c3x.test" {
				t.Errorf("changing on_remove left the domain: %q", got)
			}
			write(realmVars{})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := sh("realm list --name-only"); got != "" {
				t.Errorf("after removal with on_remove = leave, realm list: %q", got)
			}
			if got := dc.exec(t, "samba-tool computer show "+computer+" --attributes=cn"); !strings.Contains(got, "cn: "+computer) {
				t.Errorf("leaving deleted the computer account:\n%s", got)
			}
		})
	}
}

type domainController struct{ container, ip string }

func (d domainController) exec(t *testing.T, script string) string {
	t.Helper()
	return run(t, "podman", "exec", d.container, "sh", "-c", script)
}

// startDomainController starts a Samba AD DC for ad.c3x.test on a network
// of its own, with an OU named Linux and a user named alice. It's also the
// network's DNS server, forwarding the rest to Podman's.
func startDomainController(t *testing.T) (network string, dc domainController) {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	tag := "localhost/conn3x-e2e-sambadc"
	run(t, "podman", "build", "-q", "-t", tag, filepath.Join(filepath.Dir(here), "testdata", "realm_join", "dc"))
	sub := 100 + rand.IntN(100)
	network = fmt.Sprintf("conn3x-ad-%d", sub)
	run(t, "podman", "network", "create", "--subnet", fmt.Sprintf("10.89.%d.0/24", sub), network)
	t.Cleanup(func() { _ = exec.Command("podman", "network", "rm", "-f", network).Run() })
	dc.ip = fmt.Sprintf("10.89.%d.10", sub)
	provision := fmt.Sprintf(`samba-tool domain provision --realm=AD.C3X.TEST --domain=C3X --server-role=dc --dns-backend=SAMBA_INTERNAL \
  --adminpass='%s' --host-ip=%s --option='dns forwarder = 10.89.%d.1' >/dev/null
samba-tool ou create OU=Linux,DC=ad,DC=c3x,DC=test
samba-tool user create alice 'Al1ce-pass!'
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
exec samba -F`, strings.ReplaceAll(adPass, "'", `'\''`), dc.ip, sub)
	dc.container = strings.TrimSpace(run(t, "podman", "run", "-d", "--privileged", "--network", network, "--ip", dc.ip, "--hostname", "dc1", tag, "sh", "-c", provision))
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("podman", "logs", "--tail", "40", dc.container).CombinedOutput()
			t.Logf("domain controller log:\n%s", out)
		}
		_ = exec.Command("podman", "rm", "-f", dc.container).Run()
	})
	// Ready when LDAP answers with the domain's users.
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(2 * time.Second) {
		out, err := exec.Command("podman", "exec", dc.container, "samba-tool", "user", "list", "-H", "ldap://127.0.0.1", "-U", "Administrator", "--password", adPass).CombinedOutput()
		if err == nil && strings.Contains(string(out), "alice") {
			return network, dc
		}
		if time.Now().After(deadline) {
			t.Fatalf("the domain controller wasn't ready in 3 minutes:\n%s", out)
		}
	}
}
