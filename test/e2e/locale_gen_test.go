// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type localeGenVars struct{ Port, KeyFile, KnownHosts, Package, Locale, State string }

func TestLocaleGen(t *testing.T) {
	for _, image := range []string{"ubuntu2404", "debian13"} {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			langBefore := h.exec("", "sh", "-c", "grep '^LANG=' /etc/default/locale /etc/locale.conf 2>/dev/null || true")

			// Pre-install locales (and a language pack on Ubuntu), plus a
			// second locale compiled directly with localedef (as the official
			// postgres image does) without enabling it in /etc/locale.gen.
			// Neither present nor absent may wipe those unrelated locales.
			pkgs := "locales"
			if image == "ubuntu2404" {
				pkgs = "locales language-pack-fr"
			}
			h.exec("", "sh", "-c", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "+pkgs+
				" >/dev/null && localedef -i en_US -c -f UTF-8 -A /usr/share/locale/locale.alias en_US.UTF-8")

			w := newWorkdir(t, "locale_gen")
			w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "locales", "de_DE.UTF-8", "present"})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			got := strings.ToLower(h.exec("", "locale", "-a"))
			if !strings.Contains(got, "de_de.utf8") {
				t.Fatalf("de_DE.UTF-8 wasn't generated; locale -a:\n%s", got)
			}
			if !strings.Contains(got, "en_us.utf8") {
				t.Fatalf("pre-existing localedef locale en_US.utf8 was wiped by present; locale -a:\n%s", got)
			}
			if image == "ubuntu2404" && !strings.Contains(got, "fr_fr.utf8") {
				t.Fatalf("language-pack-fr locale fr_FR.utf8 was wiped by present; locale -a:\n%s", got)
			}
			if langAfter := h.exec("", "sh", "-c", "grep '^LANG=' /etc/default/locale /etc/locale.conf 2>/dev/null || true"); langAfter != langBefore {
				t.Fatalf("LANG changed: before %q, after %q", langBefore, langAfter)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}

			// Removing the locale updates in place, removes only de_DE.utf8,
			// and keeps both en_US.utf8 and language-pack-fr intact.
			w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "locales", "de_DE.UTF-8", "absent"})
			out := w.mustConn3x("plan", "-no-color")
			if !strings.Contains(out, `conn3x_locale_gen.lang__gen["box"] will be updated in-place`) {
				t.Fatalf("state=absent not planned as an update:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			got = strings.ToLower(h.exec("", "locale", "-a"))
			if strings.Contains(got, "de_de.utf8") {
				t.Fatalf("de_DE.UTF-8 is still listed after absent; locale -a:\n%s", got)
			}
			if !strings.Contains(got, "en_us.utf8") {
				t.Fatalf("pre-existing localedef locale en_US.utf8 was wiped by absent; locale -a:\n%s", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after absent:\n%s", out)
			}

			if image == "ubuntu2404" {
				if !strings.Contains(got, "fr_fr.utf8") {
					t.Fatalf("language-pack-fr locale fr_FR.utf8 was wiped by absent; locale -a:\n%s", got)
				}
				if diff := strings.TrimSpace(h.exec("", "dpkg", "--verify", "language-pack-fr-base")); diff != "" {
					t.Fatalf("language-pack-fr-base files were modified:\n%s", diff)
				}
				// Refuses to remove a language-pack locale and names the package
				// without touching /var/lib/locales/supported.d/*.
				w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "locales", "fr_FR.UTF-8", "absent"})
				out, code := w.conn3x("apply", "-auto-approve", "-no-color")
				if code == 0 {
					t.Fatalf("expected absent on language-pack-fr locale to fail:\n%s", out)
				}
				if !strings.Contains(out, "language-pack-fr-base") {
					t.Fatalf("failure didn't name language-pack-fr-base:\n%s", out)
				}
				if diff := strings.TrimSpace(h.exec("", "dpkg", "--verify", "language-pack-fr-base")); diff != "" {
					t.Fatalf("language-pack-fr-base files were modified after refused absent:\n%s", diff)
				}
			}

			// Implicit-charset entry ("de_DE ISO-8859-1" in /etc/locale.gen)
			// generates and removes cleanly when named with its codeset.
			if image == "debian13" {
				w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "locales", "de_DE.ISO-8859-1", "present"})
				w.mustConn3x("apply", "-auto-approve", "-no-color")
				got = strings.ToLower(h.exec("", "locale", "-a"))
				if !strings.Contains(got, "de_de.iso88591") || !strings.Contains(got, "en_us.utf8") {
					t.Fatalf("expected de_DE.iso88591 and en_US.utf8; locale -a:\n%s", got)
				}
				w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "locales", "de_DE.ISO-8859-1", "absent"})
				w.mustConn3x("apply", "-auto-approve", "-no-color")
				got = strings.ToLower(h.exec("", "locale", "-a"))
				if strings.Contains(got, "de_de.iso88591") {
					t.Fatalf("de_DE.ISO-8859-1 is still listed after absent; locale -a:\n%s", got)
				}
				if !strings.Contains(got, "en_us.utf8") {
					t.Fatalf("en_US.utf8 was wiped by ISO-8859-1 absent; locale -a:\n%s", got)
				}
			}
		})
	}

	t.Run("rocky10", func(t *testing.T) {
		h := startHost(t, "rocky10")
		w := newWorkdir(t, "locale_gen")
		w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "", "de_DE.UTF-8", "present"})
		w.mustConn3x("init", "-no-color")
		out, code := w.conn3x("apply", "-auto-approve", "-no-color")
		if code == 0 {
			t.Fatalf("expected apply to fail without glibc-langpack-de:\n%s", out)
		}
		if !strings.Contains(out, "glibc-langpack-de") {
			t.Fatalf("failure didn't name glibc-langpack-de:\n%s", out)
		}

		// Built-in C.UTF-8 refuses removal cleanly without suggesting a
		// non-existent glibc-langpack-C package.
		w.writeAs("main.circuit.hcl", localeGenVars{h.port, h.keyFile, h.knownHosts, "", "C.UTF-8", "absent"})
		out, code = w.conn3x("apply", "-auto-approve", "-no-color")
		if code == 0 {
			t.Fatalf("expected absent C.UTF-8 to fail:\n%s", out)
		}
		if !strings.Contains(out, "built in") || strings.Contains(out, "glibc-langpack-C") {
			t.Fatalf("unexpected error for absent C.UTF-8:\n%s", out)
		}
	})
}
