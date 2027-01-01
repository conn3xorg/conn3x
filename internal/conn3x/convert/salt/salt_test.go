// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

const fixtures = "testdata/tree"

func TestConvertNginx(t *testing.T) {
	res, err := Convert(fixtures, "nginx")
	if err != nil {
		t.Fatal(err)
	}
	want := `# Converted from the Salt states nginx by conn3x convert salt.
# Search for TODO(convert) to find what still needs a person.
# Salt carries on past a failed state that nothing requires; a circuit runs no later step once one fails.

variable "nginx_hosts" {
  type        = map(string)
  description = "Hosts to apply the Salt states nginx to, as name = address."
}

variable "ssh_user" {
  type        = string
  description = "User Conn3x logs in as."
}

variable "ssh_private_key_file" {
  type        = string
  description = "Private key Conn3x logs in with."
}

circuit "nginx" {
  hosts = var.nginx_hosts

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }

  # Salt: nginx/init.sls line 2, nginx, pkg.installed
  step "nginx_pkg" {
    package {
      name = "nginx"
    }
  }

  # Salt: nginx/init.sls line 3, nginx, service.running
  step "nginx_service" {
    service {
      name    = "nginx"
      state   = "started"
      enabled = true
    }
  }
}
`
	if got := string(res.HCL); got != want {
		t.Errorf("got:\n%s", got)
	}
	if res.Converted != 2 || len(res.Review) != 0 || len(res.Notes) != 0 || res.Unit != "state" {
		t.Errorf("converted %d, review %v, notes %v, unit %q", res.Converted, res.Review, res.Notes, res.Unit)
	}
}

// Each module mapping, as the steps it writes.
func TestConvertModules(t *testing.T) {
	for _, tc := range []struct {
		sls       string
		converted int
		want      []string
		notes     []string
	}{
		{"pkg.installed", 6, []string{
			"step \"curl\" {\n    package {\n      name = \"curl\"\n    }\n  }",
			"step \"newest_jq\" {\n    package {\n      name  = \"jq\"\n      state = \"latest\"\n    }\n  }",
			"step \"tools\" {\n    for_each = [\"git\", \"tree\"]\n    package {\n      name = item.value\n    }\n  }",
			"# Salt: pkg/installed.sls line 16, editors, pkg.installed\n  step \"editors\" {\n    for_each = [\"vim\", \"nano\"]\n    package {\n      name = item.value\n    }\n  }",
			"step \"postgresql\" {\n    package {\n      name = \"postgresql\"\n    }\n  }\n\n  step \"postgresql_hold\" {\n    package_hold {\n      name = \"postgresql\"\n    }\n  }",
			"step \"htop\" {\n    package {\n      name = \"htop\"\n    }\n  }",
		}, []string{"tools (pkg.installed): Salt installs pkgs in one command", "htop (pkg.installed): Salt's refresh is dropped"}},
		{"pkg.removed", 2, []string{
			"step \"telnet\" {\n    package {\n      name  = \"telnet\"\n      state = \"absent\"\n    }\n  }",
			"step \"old_tools\" {\n    for_each = [\"rsh\", \"talk\"]\n    package {\n      name  = item.value\n      state = \"absent\"\n    }\n  }",
		}, []string{"old-tools (pkg.removed): Salt removes pkgs in one command"}},
		{"pkg.latest", 2, []string{
			"step \"openssl\" {\n    package {\n      name  = \"openssl\"\n      state = \"latest\"\n    }\n  }",
			"step \"ca_certificates\" {\n    package {\n      name  = \"ca-certificates\"\n      state = \"latest\"\n    }\n  }",
		}, []string{"ca-certificates (pkg.latest): Salt's refresh is dropped"}},
		{"service.states", 6, []string{
			"step \"sshd\" {\n    service {\n      name    = \"sshd\"\n      state   = \"started\"\n      enabled = true\n    }\n  }",
			"step \"chronyd\" {\n    service {\n      name  = \"chronyd\"\n      state = \"started\"\n    }\n  }",
			"step \"cups\" {\n    service {\n      name    = \"cups\"\n      state   = \"stopped\"\n      enabled = false\n    }\n  }",
			"step \"fstrim_timer\" {\n    service {\n      name    = \"fstrim.timer\"\n      enabled = true\n    }\n  }",
			"step \"avahi\" {\n    service {\n      name    = \"avahi-daemon\"\n      enabled = false\n    }\n  }",
			"step \"workers\" {\n    for_each = [\"worker-a\", \"worker-b\"]\n    service {\n      name  = item.value\n      state = \"started\"\n    }\n  }",
		}, nil},
		{"file.managed", 6, []string{
			"step \"etc_motd\" {\n    file {\n      path    = \"/etc/motd\"\n      content = file(\"${path.module}/files/file/files/motd\")\n      mode    = \"0644\"\n      owner   = \"root\"\n      group   = \"root\"\n    }\n  }",
			"# Salt: file/managed.sls line 9, app-conf, file.managed\n  step \"app_conf\" {\n    file {\n      path    = \"/etc/app/app.conf\"\n      content = \"listen = 8080\\n\"\n      mode    = \"0640\"\n      group   = \"app\"\n    }\n  }",
			"step \"banner\" {\n    file {\n      path    = \"/etc/issue.net\"\n      content = \"Authorised use only.\\nAll activity is logged.\\n\"\n      mode    = \"0644\"\n    }\n  }",
			"step \"node_exporter\" {\n    download {\n      dest   = \"/opt/downloads/node_exporter-1.8.2.linux-amd64.tar.gz\"\n      url    = \"https://github.com/prometheus/node_exporter/releases/download/v1.8.2/node_exporter-1.8.2.linux-amd64.tar.gz\"\n      sha256 = \"6809dd0b3ec45fd6e992c19071d6b5253aed3ead7bf0686885a51d85c6643c66\"\n      mode   = \"0644\"\n      owner  = \"prometheus\"\n    }\n  }",
			"step \"token_name\" {\n    file {\n      path    = \"/etc/app/token-name\"\n      content = \"deploy\"\n    }\n  }",
			"step \"limits\" {\n    for_each = [\"/etc/security/limits.d/90-app.conf\", \"/etc/security/limits.d/91-app.conf\"]\n    file {\n      path    = item.value\n      content = file(\"${path.module}/files/file/files/limits.conf\")\n      mode    = \"0644\"\n    }\n  }",
		}, []string{
			"/etc/motd (file.managed): If the path is a link on the host, Salt writes to the file it points to",
			"banner (file.managed): If the path is a link",
			"node-exporter (file.managed): If the path is a link",
			"token-name (file.managed): Set mode if this file isn't meant to be 0644.",
			"token-name (file.managed): If the path is a link",
			"limits (file.managed): If the path is a link",
		}},
		{"file.directory", 4, []string{
			"step \"srv_app\" {\n    directory {\n      path  = \"/srv/app\"\n      mode  = \"0750\"\n      owner = \"app\"\n      group = \"app\"\n    }\n  }",
			"step \"srv_app_releases\" {\n    directory {\n      path = \"/srv/app/releases\"\n      mode = \"2775\"\n    }\n  }",
			"step \"var_log_app\" {\n    directory {\n      path    = \"/var/log/app\"\n      owner   = \"app\"\n      group   = \"adm\"\n      recurse = true\n    }\n  }",
			"step \"opt_tools_bin\" {\n    directory {\n      path = \"/opt/tools/bin\"\n    }\n  }",
		}, []string{
			"/var/log/app (file.directory): Set mode if this directory isn't meant to be 0755.",
			"/opt/tools/bin (file.directory): Set mode if this directory",
		}},
		{"file.absent", 2, []string{
			"  # TODO(convert): Note 1, for /etc/app/legacy.conf (file/absent.sls line 1) and old-cache (file/absent.sls line 5):\n  # Salt removes whatever is at the path, even a directory and everything in it.",
			"# Salt: file/absent.sls line 1, /etc/app/legacy.conf, file.absent\n  # TODO(convert): See note 1 at the top of the circuit.\n  step",
			"step \"etc_app_legacy_conf\" {\n    file {\n      path  = \"/etc/app/legacy.conf\"\n      state = \"absent\"\n    }\n  }",
			"step \"old_cache\" {\n    file {\n      path  = \"/var/cache/app/old\"\n      state = \"absent\"\n    }\n  }",
		}, []string{
			"/etc/app/legacy.conf (file.absent): Salt removes whatever is at the path",
			"old-cache (file.absent): Salt removes",
		}},
		{"file.replace", 4, []string{
			"# Salt: file/replace.sls line 2, no-root-login, file.replace\n  # TODO(convert): Salt copies the file to its name with .bak added before each change",
			"step \"no_root_login\" {\n    replace {\n      path    = \"/etc/ssh/sshd_config\"\n      regexp  = \"^#?PermitRootLogin .*$\"\n      replace = \"PermitRootLogin no\"\n    }\n  }",
			"step \"etc_app_listen_conf\" {\n    replace {\n      path    = \"/etc/app/listen.conf\"\n      regexp  = \"^listen ([a-z.]+):80$\"\n      replace = \"listen $${1}:8080 $$HOME\"\n    }\n  }",
			"step \"mirrors\" {\n    for_each = [\"/etc/app/a.repo\", \"/etc/app/b.repo\"]\n    replace {\n      path    = item.value\n      regexp  = \"old\\\\.example\\\\.com\"\n      replace = \"new.example.com\"\n    }\n  }",
			"step \"literal\" {\n    replace {\n      path    = \"/etc/app/paths\"\n      regexp  = \"C:old\"\n      replace = \"C:\\\\new\\\\1\"\n    }\n  }",
		}, []string{
			"no-root-login (file.replace): Salt copies the file to its name with .bak added",
			"mirrors (file.replace): Salt copies the file to its name with .orig added",
		}},
		// include runs inc.base, which includes inc.gone, then inc.extra,
		// which includes nginx; exclude drops inc.gone and the ID dropped;
		// extend adds enable to base-svc.
		{"cron.written", 4, []string{
			"step \"backup\" {\n    cron {\n      name     = \"nightly_backup\"\n      schedule = \"15 3 * * *\"\n      command  = \"/usr/local/bin/backup.sh --all\"\n      mode     = \"0600\"\n    }\n  }",
			"step \"warm_cache\" {\n    cron {\n      name     = \"warm_cache\"\n      schedule = \"@reboot\"\n      command  = \"/usr/local/bin/warm-cache\"\n      mode     = \"0600\"\n    }\n  }",
		}, []string{
			"backup (cron.present): Conn3x keeps the job in /etc/cron.d/nightly_backup, 0600, with PATH set to the usual system directories, rather than root's crontab. Delete the line under the comment ending SALT_CRON_IDENTIFIER:nightly-backup from root's crontab, or it runs twice.",
			"backup (cron.present): comment dropped",
			"/usr/local/bin/weekday-report (cron.present): Conn3x keeps the job in /etc/cron.d/usr_local_bin_weekday_report, 0600, with PATH set to the usual system directories, rather than nobody's crontab. Delete the line Salt marked with SALT_CRON_IDENTIFIER and this command from nobody's crontab",
			"warm-cache (cron.present): Conn3x keeps",
			"monthly (cron.present): Conn3x keeps",
		}},
		{"pkgrepo.https", 1, []string{
			"step \"c3x_https\" {\n    repository {\n      name       = \"apt_example_com_c3x_noble_main\"\n      url        = \"https://apt.example.com/c3x\"\n      key        = file(\"${path.module}/files/pkgrepo/files/c3x.asc\")\n      suites     = [\"noble\"]\n      components = [\"main\"]\n    }\n  }",
		}, []string{
			"c3x-https (pkgrepo.managed): Check that pkgrepo/files/c3x.asc is the key at https://apt.example.com/keys/c3x.asc.",
			"c3x-https (pkgrepo.managed): On a host that still has apt-key, Salt adds the key to apt's shared keyring",
			"c3x-https (pkgrepo.managed): Delete the line Salt wrote in /etc/apt/sources.list once",
		}},
		{"pkgrepo.rpm", 2, []string{
			"step \"c3x_rpm\" {\n    repository {\n      name = \"c3x-rpm\"\n      url  = \"https://rpm.example.com/c3x/$releasever/$basearch/\"\n      key  = file(\"${path.module}/files/pkgrepo/files/c3x.asc\")\n    }\n  }",
		}, []string{
			"c3x-rpm (pkgrepo.managed): refresh dropped: on dnf, Salt writes it into the .repo file",
			"c3x-rpm (pkgrepo.managed): Check that pkgrepo/files/c3x.asc is the key at file:///etc/pki/rpm-gpg/c3x.asc.",
			"c3x-rpm (pkgrepo.managed): humanname dropped",
			"c3x-rpm-bool (pkgrepo.managed): Check that",
		}},
		// rev: HEAD, the default, leaves ref to the step's own default.
		{"git.written", 3, []string{
			"step \"file_tmp_conn3x_salt_git_remote_git\" {\n    git {\n      repo = \"file:///tmp/conn3x-salt-git/remote.git\"\n      dest = \"/tmp/conn3x-salt-git/head\"\n    }\n  }",
		}, []string{
			"file:///tmp/conn3x-salt-git/remote.git (git.latest): Salt keeps HEAD on a local branch, for a tag or commit the one it cloned reset to it; a git step checks the commit out detached, and keeps local tags the remote no longer has, which Salt deletes.",
			"file:///tmp/conn3x-salt-git/remote.git (git.latest): Salt stops when",
			"dev-checkout (git.latest): Salt keeps HEAD",
			"tagged (git.latest): Salt keeps HEAD",
			"tagged (git.latest): Salt also discards local changes to a checkout that's already at the commit (force_reset: True)",
		}},
		{"git.notes", 1, []string{
			"step \"deploy\" {\n    git {\n      repo       = \"ssh://deploy@git.example.com/app.git\"\n      dest       = \"/srv/app\"\n      key_file   = \"/home/deploy/.ssh/id_ed25519\"\n      user       = \"deploy\"\n      submodules = true\n    }\n  }",
		}, []string{
			"deploy (git.latest): Salt's ssh wrapper skips the host key check",
			"deploy (git.latest): Salt updates submodules only when it clones or moves the checkout",
			"deploy (git.latest): Salt keeps HEAD on a local branch, for a tag or commit the one it cloned reset to it; a git step checks the commit out detached.",
			"deploy (git.latest): Salt fetches without tags",
			"deploy (git.latest): Salt stops when the remote moved by more than a fast-forward",
		}},
		{"inc", 6, []string{
			"# Salt: inc/base.sls line 5, base-pkg, pkg.installed\n  step \"base_pkg\" {",
			"step \"base_svc\" {\n    service {\n      name    = \"base\"\n      state   = \"started\"\n      enabled = true\n    }\n  }\n\n  # Salt: nginx/init.sls line 2, nginx, pkg.installed\n  step \"nginx_pkg\" {",
			"step \"nginx_service\" {",
			"# Salt: inc/extra.sls line 5, extra, pkg.installed\n  step \"extra\" {",
			"step \"own\" {\n    package {\n      name = \"own\"\n    }\n  }\n}",
		}, nil},
	} {
		t.Run(tc.sls, func(t *testing.T) {
			res, err := Convert(fixtures, tc.sls)
			if err != nil {
				t.Fatal(err)
			}
			got := string(res.HCL)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("no\n%s\nin:\n%s", w, got)
				}
			}
			if res.Converted != tc.converted || len(res.Review) != 0 {
				t.Errorf("converted %d, review %v", res.Converted, res.Review)
			}
			var notes []string
			for _, n := range res.Notes {
				notes = append(notes, n.Task+": "+n.Reason)
				if !strings.Contains(got, "# TODO(convert): "+n.Reason) && !sharedNote(got, n) {
					t.Errorf("note %q isn't in the output", n.Reason)
				}
			}
			if len(notes) != len(tc.notes) {
				t.Fatalf("notes %q", notes)
			}
			for i, w := range tc.notes {
				if !strings.HasPrefix(notes[i], w) {
					t.Errorf("note %d is %q, want %q...", i, notes[i], w)
				}
			}
			if strings.Contains(got, ", dropped, ") || strings.Contains(got, ", gone, ") {
				t.Errorf("an excluded state is in the output:\n%s", got)
			}
		})
	}
}

// sharedNote says whether n is a note at the top of the circuit that names
// n's state, and the state's own TODO(convert) line points to it.
func sharedNote(hcl string, n convert.Issue) bool {
	m := regexp.MustCompile(`# TODO\(convert\): Note (\d+), for (.*):\n  # ` + regexp.QuoteMeta(n.Reason) + "\n").FindStringSubmatch(hcl)
	if m == nil || !strings.Contains(m[2], fmt.Sprintf("(%s line %d)", n.File, n.Line)) {
		return false
	}
	_, after, _ := strings.Cut(hcl, fmt.Sprintf("# Salt: %s line %d, ", n.File, n.Line))
	head, _, _ := strings.Cut(after, "{")
	return strings.Contains(head, "# TODO(convert): See note "+m[1]+" at the top of the circuit.\n")
}

// Each reason a state, or a whole file, stays for review.
func TestConvertReview(t *testing.T) {
	for _, tc := range []struct {
		sls       string
		converted int
		review    map[string]string // task => part of the reason
	}{
		{"pkg.purged", 0, map[string]string{"exim4 (pkg.purged)": "also deletes the package's configuration files"}},
		// reload outside a watch does nothing in Salt, so reloading converts.
		{"review.args", 1, map[string]string{
			"pinned (pkg.installed)":         "sets version, which Salt compares",
			"from-backports (pkg.installed)": "sets fromrepo",
			"again (pkg.installed)":          "sets reinstall, which a package step has no exact equivalent for",
			"unheld (pkg.installed)":         "sets hold to False",
			"some-removed (pkg.removed)":     "sets version, and a package step removes",
			"yes-enable (service.running)":   "sets enable to yes",
			"guarded (pkg.installed)":        "sets unless, which a package step has no exact equivalent for",
			"/etc/motd (file.symlink)":       "uses file.symlink, which the converter doesn't convert yet",
			"pinned-pkgs (pkg.installed)":    "has a pkgs entry with a version",
			"names-and-pkgs (pkg.installed)": "sets both names and pkgs",
		}},
		{"review.cron", 1, map[string]string{
			"percent (cron.present)":   "has a % in its command, which cron reads as a newline",
			"disabled (cron.present)":  "sets commented: True",
			"randomly (cron.present)":  "sets minute to random, for which Salt picks a random time once",
			"ranged (cron.present)":    "sets hour to 2:5, for which Salt picks a random time once",
			"macro (cron.present)":     "can't be a cron step: schedule \"@every_minute\"",
			"with-env (cron.present)":  "sets env, which a cron step has no exact equivalent for",
			"listed (cron.present)":    "sets names, and the converter writes one cron step for each state",
			"same_file (cron.present)": "would keep its job in /etc/cron.d/shared, which another cron state's step already writes",
		}},
		{"review.pkgrepo", 0, map[string]string{
			"keyserver (pkgrepo.managed)":      "looks its key up on a keyserver",
			"plain-http-key (pkgrepo.managed)": "fetches its key over plain http (key_url)",
			"no-signed-by (pkgrepo.managed)":   "doesn't name its key file with signed-by=/path",
			"arch (pkgrepo.managed)":           "sets the apt option \"arch=amd64\"",
			"key-not-saved (pkgrepo.managed)":  "save https://apt.example.com/missing.asc as review/files/missing.asc in the state tree",
			"ppa (pkgrepo.managed)":            "adds a Launchpad PPA",
			"switched-off (pkgrepo.managed)":   "sets enabled: False",
			"no-gpgcheck (pkgrepo.managed)":    "doesn't set gpgcheck: 1",
			"mirrors (pkgrepo.managed)":        "sets mirrorlist, and a repository step has one baseurl",
			"other-family (pkgrepo.managed)":   "sets file, which is for the other package manager's repositories",
		}},
		{"review.git", 0, map[string]string{
			"branched (git.latest)":       "sets branch, the local branch Salt checks out into",
			"login (git.latest)":          "logs in over HTTPS with https_user and https_pass",
			"bare (git.latest)":           "makes a bare clone",
			"clobber (git.latest)":        "empties a target that isn't a checkout",
			"keys (git.latest)":           "lists more than one identity",
			"key-from-salt (git.latest)":  "fetches its identity from the Salt file server",
			"key-over-https (git.latest)": "can't be a git step: key_file is for an ssh repo",
			"upstream (git.latest)":       "names its remote upstream",
			"no-target (git.latest)":      "has no target, which Salt requires",
		}},
		{"review.user", 0, map[string]string{
			"gone (user.absent)":               "is user.absent, and a user step has no state that removes one",
			"gone-group (group.absent)":        "is group.absent, and a group step has no state",
			"gid-number (user.present)":        "sets gid to a number, and a user step's group takes the group's name",
			"uid-text (user.present)":          "sets uid to 1000, which isn't a whole number",
			"optional (user.present)":          "sets optional_groups, which a user step has no exact equivalent for",
			"own-group (user.present)":         "sets usergroup",
			"no-groups (user.present)":         "sets groups to an empty list",
			"primary-listed (user.present)":    "lists wheel in groups, which Salt leaves out",
			"comma (user.present)":             "sets fullname with a comma, which Salt refuses",
			"not-a-hash (user.present)":        "sets password to something that isn't a crypt hash",
			"empty-password (user.present)":    "sets empty_password",
			"dated (user.present)":             "sets expire to 2030-01-01, which isn't a whole number",
			"mindays (user.present)":           "sets mindays",
			"moved-home (user.present)":        "sets persist_home",
			"from-name (user.present)":         "sets gid_from_name",
			"group-members (group.present)":    "sets members, and a group step has no members",
			"group-add (group.present)":        "sets addusers, and a group step has no members",
			"group-del (group.present)":        "sets delusers, and a group step has no members",
			"group-gid-0 (group.present)":      "sets gid to 0, which root's group has",
			"group-text-gid (group.present)":   "sets gid to 990, which isn't a whole number",
			"group-non-unique (group.present)": "sets non_unique",
		}},
		{"review.file", 0, map[string]string{
			"tmpl-jinja (file.managed)":          "renders https://example.com/a with Jinja; only a salt:// source in the state tree converts as a template",
			"tmpl-mako (file.managed)":           "renders its file with the mako template engine, which Conn3x has no form for",
			"from-pillar (file.managed)":         "reads its contents from pillar (contents_pillar), which becomes host data",
			"from-grains (file.managed)":         "reads its contents from a grain (contents_grains)",
			"both (file.managed)":                "sets both source and contents, which Salt refuses",
			"neither (file.managed)":             "has neither source nor contents",
			"fallback (file.managed)":            "lists fallback sources",
			"on-minion (file.managed)":           "copies a source that isn't salt:// or http(s); only a salt:// source in the state tree",
			"ftp (file.managed)":                 "copies a source that isn't salt:// or http(s); only",
			"saltenv (file.managed)":             "copies salt://file/files/motd?saltenv=dev, whose query, such as saltenv, picks another environment",
			"outside (file.managed)":             "copies salt://file/../../a, which isn't a plain path in the state tree",
			"missing (file.managed)":             "copies salt://file/files/nope, which isn't a file in the state tree",
			"binary (file.managed)":              "copies salt://file/files/binary, which isn't UTF-8 text",
			"decomposed (file.managed)":          "copies salt://file/files/nfd, which has text that isn't in Unicode NFC",
			"no-hash (file.managed)":             "downloads its source without a source_hash",
			"md5 (file.managed)":                 "has a source_hash that isn't a SHA-256",
			"hash-file (file.managed)":           "has a source_hash that isn't a SHA-256",
			"login (file.managed)":               "has a login in its source URL",
			"unverified (file.managed)":          "sets skip_verify, so Salt keeps a download whatever its hash",
			"etag (file.managed)":                "sets use_etag, which a file step has no exact equivalent for",
			"no-replace (file.managed)":          "sets replace: False",
			"no-create (file.managed)":           "sets create: False",
			"backed-up (file.managed)":           "sets backup, so Salt keeps the old file in the minion's cache",
			"keep-mode (file.managed)":           "sets mode: keep",
			"hex-mode (file.managed)":            "sets mode to 0x1a4, which isn't an octal mode",
			"parents-owned (file.managed)":       "sets makedirs, so Salt gives the parent directories it creates the state's user, group and a mode",
			"parents-mode (file.managed)":        "sets makedirs",
			"checked (file.managed)":             "sets check_cmd, which a file step has no exact equivalent for",
			"relative (file.managed)":            "has the path etc/a, which isn't absolute",
			"home (file.managed)":                "has the path ~/a, which Salt expands for the user it runs as",
			"no-lines (file.managed)":            "has an empty list of contents, which Salt refuses",
			"number (file.managed)":              "has contents Salt's YAML reads as something other than text",
			"decomposed-contents (file.managed)": "has contents with text that isn't in Unicode NFC",
			"yes-follow (file.managed)":          "sets follow_symlinks to yes, which the converter reads only as True or False",
			"not-empty (file.managed)":           "sets allow_empty: False with empty contents, which Salt refuses",
			"cleaned (file.directory)":           "sets clean, so Salt deletes everything in the directory",
			"forced (file.directory)":            "sets force",
			"followed (file.directory)":          "sets follow_symlinks, and a directory step never follows a link",
			"recurse-mode (file.directory)":      "recurses with mode",
			"recurse-ignore (file.directory)":    "recurses with ignore_dirs",
			"recurse-unset (file.directory)":     "recurses with user without setting user, which Salt refuses",
			"recurse-part (file.directory)":      "sets user without recursing with it",
			"recurse-text (file.directory)":      "sets recurse to something other than a list",
			"dir-parents (file.directory)":       "sets makedirs",
			"dir-mode (file.directory)":          "sets mode to u+rwx, which isn't an octal mode",
			"depth (file.directory)":             "sets max_depth, which a directory step has no exact equivalent for",
			"remove-root (file.absent)":          "removes /, which Salt refuses",
		}},
		{"review.line", 0, map[string]string{
			"line-delete (file.line)":   "deletes only the lines equal to the first line match finds",
			"line-replace (file.line)":  "replaces the first line match finds, and adds nothing when none does",
			"line-end (file.line)":      "inserts the line at location again on every run",
			"line-between (file.line)":  "inserts the line before the line before matches again on every run",
			"line-after (file.line)":    "looks for the line only beside the line before or after matches",
			"line-before (file.line)":   "looks for the line only beside the line before or after matches",
			"line-nowhere (file.line)":  "has mode ensure without before or after, which Salt refuses",
			"line-no-mode (file.line)":  "has no mode, which Salt refuses",
			"line-bad-mode (file.line)": "has mode append, which Salt refuses",
		}},
		{"review.replace", 0, map[string]string{
			"appended (file.replace)":       "sets append_if_not_found",
			"prepended (file.replace)":      "sets prepend_if_not_found",
			"maybe-missing (file.replace)":  "sets ignore_if_missing, so Salt passes over a missing file",
			"yes-missing (file.replace)":    "sets ignore_if_missing to yes",
			"yes-literal (file.replace)":    "sets backslash_literal to yes",
			"no-pattern (file.replace)":     "has no pattern",
			"no-repl (file.replace)":        "has no repl",
			"number-repl (file.replace)":    "has no repl, or one Salt's YAML reads as something other than text",
			"counted (file.replace)":        "sets count",
			"null-count (file.replace)":     "sets count",
			"ignorecase (file.replace)":     "sets flags other than MULTILINE",
			"dotall (file.replace)":         "sets flags other than MULTILINE",
			"no-flags (file.replace)":       "sets flags other than MULTILINE",
			"buffered (file.replace)":       "sets bufsize to something other than 1 or file",
			"encoded (file.replace)":        "sets encoding, so Salt matches text rather than bytes",
			"same (file.replace)":           "has the same pattern and repl, so Salt never writes the file",
			"digit (file.replace)":          `has a pattern using \d`,
			"lookahead (file.replace)":      "has a pattern using (?=",
			"empty-match (file.replace)":    "a pattern that can match nothing",
			"accented (file.replace)":       "has a pattern with a character outside ASCII",
			"one-dot (file.replace)":        "uses . or a negated class in its pattern other than once",
			"lazy (file.replace)":           "uses . or a negated class in its pattern other than once",
			"two-stars (file.replace)":      "uses . or a negated class in its pattern other than once",
			"no-group (file.replace)":       "has a repl naming group 3, which pattern doesn't have, so Salt fails",
			"odd-escape (file.replace)":     `has a repl with \q`,
			"lone-backslash (file.replace)": `has a repl ending in a lone \, which Salt fails on`,
			"grows (file.replace)":          "never settles",
			"backup-true (file.replace)":    "sets backup to something other than a suffix or False",
			"owned (file.replace)":          "sets user, which a replace step has no exact equivalent for",
		}},
		{"review.names", 1, map[string]string{"pair (pkg.installed)": "has names Salt runs apart, with other states between them"}},
		{"review.anchors", 0, map[string]string{"SLS review.anchors": "uses YAML anchors or aliases"}},
		{"review.requisites", 7, map[string]string{
			"app (service.running)":           "uses both watch and listen, and Salt restarts it at two moments where a handler has one",
			"trigger (pkg.installed)":         "uses onchanges, and only a command step, from cmd.run, runs when another step changed",
			"late-prereq (pkg.installed)":     "has prereq, and Salt runs other states before it",
			"watch-failed (pkg.installed)":    "uses onfail, and app, which it watches, isn't a step the circuit has",
			"mixed (pkg.installed)":           "uses onfail and onfail_any, and Salt runs it only when a state in each has failed",
			"guarded (pkg.installed)":         "uses onfail, and needs-rescue waits for it",
			"rescue-requires (pkg.installed)": "uses onfail with other requisites",
			"both-kinds (pkg.installed)":      "uses both prereq and onfail",
			"held-rescue (pkg.installed)":     "becomes more than one step, and a rescue block is one",
			"use-scalar (pkg.installed)":      "sets use to something other than a list of states",
			"anyof (pkg.installed)":           "uses require_any, which has no Conn3x form yet",
			"globbed (pkg.installed)":         "names pkg: app-* by a pattern, which the converter doesn't match yet",
		}},
		{"review.watch", 2, map[string]string{
			"full (service.running)":           "sets full_restart, and a handler only restarts or reloads",
			"delayed (service.running)":        "sets init_delay",
			"enabled (service.enabled)":        "uses watch, and Salt fails service.enabled whenever a state it watches changed",
			"both (service.running)":           "uses both watch and listen",
			"listen-dead (service.dead)":       "uses listen, and Salt then calls mod_watch at the end of the run, which converts to a handler only for service.running",
			"listen-file (file.managed)":       "uses listen, and Salt then calls mod_watch",
			"onchanges-pkg (pkg.installed)":    "uses onchanges, and only a command step, from cmd.run, runs when another step changed",
			"unguarded (cmd.run)":              "has no creates, unless, onlyif or onchanges; Salt runs it on every highstate, a command step only once",
			"guarded-onchanges (cmd.run)":      "uses onchanges with creates, unless or onlyif",
			"runas (cmd.run)":                  "sets runas, and Salt runs the command and its guards in that user's login environment",
			"shelled (cmd.run)":                "sets shell, and a command step always runs /bin/sh",
			"relative (cmd.run)":               "has a creates path that isn't absolute",
			"func-guard (cmd.run)":             "sets unless to something other than text or a list of it, such as a fun: call",
			"commented-guard (cmd.run)":        "has an unless command with more than one line or a #",
			"relative-cwd (cmd.run)":           "sets cwd to something other than an absolute path",
			"numeric-env (cmd.run)":            "sets env to something other than variable names and text values",
			"watches-review (service.running)": "watches unguarded, which isn't a step the circuit has",
			"reload-text (service.running)":    "sets reload to maybe, which the converter reads only as True or False",
			"names-svc (service.running)":      "has names, and a handler acts on one service",
			"each-site (cmd.run)":              "has onchanges on sites, which becomes a step for each name",
		}},
		{"review.prereq", 2, map[string]string{"drain (pkg.installed)": "has prereq, and Salt runs other states before it, where a Conn3x prereq runs before every step"}},
		{"review.prereq_waited", 2, map[string]string{"stop-app (pkg.installed)": "has prereq, and after-stop waits for it"}},
		{"review.jinja", 0, map[string]string{"SLS review.jinja": "uses Jinja other than {% if %} on a grain around whole states: {% set web = 'nginx' %} (line 1), so none of its states are converted"}},
		{"review.py", 0, map[string]string{"SLS review.py": "starts with the renderer line #!py, and only YAML converts, so none of its states are converted"}},
		{"review.renderer", 0, map[string]string{"SLS review.renderer": "starts with the renderer line #!jinja|yaml"}},
	} {
		t.Run(tc.sls, func(t *testing.T) {
			res, err := Convert(fixtures, tc.sls)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range res.Review {
				got[r.Task] = r.Reason
				if !strings.Contains(string(res.HCL), r.Reason+".") {
					t.Errorf("%s: the reason isn't in the output:\n%s", r.Task, res.HCL)
				}
			}
			for task, want := range tc.review {
				if !strings.Contains(got[task], want) {
					t.Errorf("%s: reason %q, want %q", task, got[task], want)
				}
			}
			if len(got) != len(tc.review) || res.Converted != tc.converted {
				t.Errorf("converted %d, review %q", res.Converted, got)
			}
			// A state left for review copies nothing beside the circuit.
			if len(res.Files) > 0 {
				t.Errorf("files %q", res.Files)
			}
		})
	}
}

// Trees Salt itself refuses, which the fixture check can't hold, still
// leave the converter with a reason rather than a guess.
func TestConvertReviewSaltRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ files, review map[string]string }{
		"missing include": {map[string]string{"a.sls": "include:\n  - nope\n  - b*\n  - {dev: c}\n  - ...up\nx:\n  pkg.installed: []\n"}, map[string]string{
			"include nope": "isn't in the state tree", "include b*": "includes by a pattern", "include": "names an include by environment", "include ...up": "goes above the top",
		}},
		"duplicate ID":   {map[string]string{"a.sls": "include: [b]\nx:\n  pkg.installed: []\n", "b.sls": "x:\n  pkg.removed: []\n"}, map[string]string{"SLS b": "has the ID x, which a has too"}},
		"extend nothing": {map[string]string{"a.sls": "extend:\n  nope:\n    pkg.installed: []\nx:\n  pkg.installed: []\n"}, map[string]string{"extend nope": "extends a state that isn't among"}},
		"bad exclude":    {map[string]string{"a.sls": "exclude:\n  - {what: x}\nx:\n  pkg.installed: []\n"}, map[string]string{"exclude": "isn't an sls or id"}},
		"not YAML":       {map[string]string{"a.sls": "x: [\n"}, map[string]string{"SLS a": "isn't YAML the converter can read"}},
		"not a mapping":  {map[string]string{"a.sls": "- x\n"}, map[string]string{"SLS a": "isn't a mapping of IDs"}},
		"bad states": {map[string]string{"a.sls": "yes:\n  pkg.installed: []\nx:\n  pkg.installed: {}\ny:\n  pkg: [installed, removed]\nz: 3\nw:\n  pkg.installed:\n    - name: on\nv:\n  pkg.installed:\n    - require: [nope]\nu:\n  pkg.installed:\n    - require_in: [nope]\nt:\n  pkg.installed:\n    - pkgs: git\nr:\n  pkg.installed:\n    - names: git\n"}, map[string]string{
			"yes (.)": "has an ID that Salt's YAML reads", "x (pkg.installed)": "isn't a list of arguments", "y (pkg.removed)": "has more than one function",
			"z (.)": "isn't a state Salt can read", "w (pkg.installed)": "has a name Salt's YAML reads", "v (pkg.installed)": "requires nope, which isn't among",
			"u (pkg.installed)": "names nope in require_in, which isn't among",
			"t (pkg.installed)": "sets pkgs to something other than a list",
			"r (pkg.installed)": "sets names to something other than a list",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, src := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Convert(dir, "a")
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range res.Review {
				got[r.Task] = r.Reason
			}
			for task, want := range tc.review {
				if !strings.Contains(got[task], want) {
					t.Errorf("%s: reason %q, want %q", task, got[task], want)
				}
			}
			if len(got) != len(tc.review) {
				t.Errorf("review %q", got)
			}
		})
	}
}

func TestIncludedSLSOverSizeLimit(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"a.sls": "include:\n  - b\nroot:\n  pkg.installed: []\n",
		"b.sls": "included:\n  pkg.installed: []\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(filepath.Join(dir, "b.sls"), maxSLS+1); err != nil {
		t.Fatal(err)
	}

	res, err := Convert(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 1 {
		t.Errorf("converted %d states, want 1", res.Converted)
	}
	for _, review := range res.Review {
		if review.Task == "include b" {
			if !strings.Contains(review.Reason, "b.sls is larger than 10 MiB") {
				t.Errorf("include reason %q, want the size limit", review.Reason)
			}
			return
		}
	}
	t.Fatalf("no review reason for include b: %+v", res.Review)
}

// The states the converter writes come in the order Salt runs them, which
// salt.gen.py read from state.show_lowstate into order.salt.json: includes
// first, then file order, then order:, then require and require_in. A
// state in a Jinja if counts where its when holds on that host.
func TestOrderMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "order.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][][3]string
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	// Each SLS file under tree is in the file, so a new fixture is checked
	// against Salt too.
	var files []string
	err = filepath.WalkDir(fixtures, func(p string, _ os.DirEntry, err error) error {
		if strings.HasSuffix(p, ".sls") {
			rel, _ := filepath.Rel(fixtures, strings.TrimSuffix(strings.TrimSuffix(p, ".sls"), "/init"))
			files = append(files, strings.ReplaceAll(filepath.ToSlash(rel), "/", "."))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	if got := slices.Sorted(func(yield func(string) bool) {
		for k := range want {
			if !yield(k) {
				return
			}
		}
	}); !slices.Equal(got, files) {
		t.Fatalf("order.salt.json has %q, tree has %q; run salt.gen.py", got, files)
	}
	// The salt-fixtures job writes jinja.salt.json on the same host.
	host := recordedFacts(t, "jinja.salt.json")
	for sls, states := range want {
		tr, err := load(fixtures, sls)
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.res.Review) > 0 && strings.HasPrefix(tr.res.Review[0].Task, "SLS "+sls) {
			continue // a whole file left for review has no states to order
		}
		chunks, err := tr.compile()
		if err != nil {
			t.Fatal(err)
		}
		var got [][3]string
		for _, c := range chunks {
			if c.d.when != "" && !holds(t, c.d.when, host) {
				continue // a Jinja if leaves it out on the host Salt ran on
			}
			got = append(got, [3]string{c.d.id, c.name, c.d.mod + "." + c.d.fun})
		}
		if !slices.Equal(got, states) {
			t.Errorf("%s: converter's order\n%q\nSalt's\n%q", sls, got, states)
		}
	}
}

func TestConvertErrors(t *testing.T) {
	for sls, want := range map[string]string{
		"missing":  "no SLS missing in testdata/tree: neither missing.sls nor missing/init.sls",
		"../salt":  "isn't an SLS name",
		"inc/base": "isn't an SLS name",
	} {
		if _, err := Convert(fixtures, sls); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", sls, err)
		}
	}
}

// cmd.run with a credential in it, or a guard Salt 3008.6 doesn't run as
// a shell command, stays for review; a reason names where the secret is,
// never the secret.
func TestConvertCmdReview(t *testing.T) {
	sls := `aws:
  cmd.run:
    - name: aws s3 ls
    - creates: /x
    - env:
      - AWS_SECRET_ACCESS_KEY: plainvalue1
token-value:
  cmd.run:
    - name: gh repo list
    - creates: /x
    - env:
      - GH: ghp_abcdefghijklmnopqrstuvwxyz0123456789
in-url:
  cmd.run:
    - name: curl -o /x https://user:hunter2@example.com/x
    - creates: /x
in-guard:
  cmd.run:
    - name: echo x
    - unless: curl -f https://user:hunter3@example.com/ok
in-cwd:
  cmd.run:
    - name: echo x
    - creates: /x
    - cwd: /srv/ghp_abcdefghijklmnopqrstuvwxyz0123456789
empty-onlyif:
  cmd.run:
    - name: echo x
    - onlyif: []
empty-unless:
  cmd.run:
    - name: echo x
    - unless: []
    - creates: /x
empty-creates:
  cmd.run:
    - name: echo x
    - creates: []
blank-onlyif:
  cmd.run:
    - name: echo x
    - onlyif: ''
blank-unless:
  cmd.run:
    - name: echo x
    - unless: ['true', ' ']
plain:
  cmd.run:
    - name: echo x
    - creates: /x
    - env:
      - LANG: C.UTF-8
`
	res, err := Convert(writeTree(t, map[string]string{"a.sls": sls}), "a")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] = r.Reason
	}
	for task, want := range map[string]string{
		"aws (cmd.run)":           "sets env AWS_SECRET_ACCESS_KEY, a name that looks like a secret's; a command step's command, environment and guards are in plans and state, so pass the secret in stdin_wo, from an ephemeral variable, and have the command read it from standard input",
		"token-value (cmd.run)":   "sets env GH to a value that looks like a secret; a command step's",
		"in-url (cmd.run)":        "has a command line that looks like it holds a secret, such as a password in a URL or an API token; a command step's",
		"in-guard (cmd.run)":      "has an unless that looks like it holds a secret; a command step's guards and working directory are in plans and state, and stdin_wo never reaches them, so keep the secret out of them",
		"in-cwd (cmd.run)":        "has a cwd that looks like it holds a secret",
		"empty-onlyif (cmd.run)":  "sets onlyif to an empty list, which Salt 3008.6 fails the state on",
		"empty-unless (cmd.run)":  "sets unless to an empty list, which Salt 3008.6 fails the state on",
		"empty-creates (cmd.run)": "sets creates to an empty list, which Salt takes as every path there, so it never runs the command",
		"blank-onlyif (cmd.run)":  "has an empty onlyif command, which Salt 3008.6 fails the state on",
		"blank-unless (cmd.run)":  "has an empty unless command, which Salt 3008.6 fails the state on",
	} {
		if !strings.Contains(got[task], want) {
			t.Errorf("%s: reason %q, want %q", task, got[task], want)
		}
	}
	if len(got) != 10 || res.Converted != 1 {
		t.Errorf("converted %d, review %q", res.Converted, got)
	}
	out := string(res.HCL)
	for _, secret := range []string{"plainvalue1", "ghp_", "hunter"} {
		if strings.Contains(out, secret) {
			t.Errorf("%s is in the output:\n%s", secret, out)
		}
	}
}

// A guard that isn't whole shell text would break the unless it's folded
// into, where Salt runs it alone, so it stays for review.
func TestBrokenGuards(t *testing.T) {
	for g, want := range map[string]bool{
		`echo 'a`: false, `test -e /x\`: false, `echo "a`: false, `echo $(date`: false, "echo `date": false,
		`grep a |`: false, `true &&`: false, `; true`: false, `| true`: false, `echo a)`: false,
		`echo 'a'`: true, `echo "a'b"`: true, `echo \'`: true, `test "$(id -u)" = 0`: true, `echo $((1+2))`: true,
		`a | b && c || d`: true, `sleep 1 &`: true, `echo 'a\'`: true, `echo "a\"b"`: true, "echo `date`": true,
	} {
		if convert.ShellWhole(g) != want {
			t.Errorf("%s: %v", g, !want)
		}
	}
	res, err := Convert(writeTree(t, map[string]string{"a.sls": `a:
  cmd.run:
    - name: echo x
    - onlyif: "echo 'a"
b:
  cmd.run:
    - name: echo x
    - unless: ['true', 'test -e /x\']
`}), "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 2 || res.Review[0].Reason != "has an onlyif command that isn't whole shell text, such as an unclosed quote or a trailing backslash, which would break the other guards it's joined with" ||
		!strings.HasPrefix(res.Review[1].Reason, "has an unless command that isn't whole") {
		t.Errorf("review %v", res.Review)
	}
}
