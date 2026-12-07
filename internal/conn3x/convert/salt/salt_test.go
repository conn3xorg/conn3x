// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
		// include runs inc.base, which includes inc.gone, then inc.extra,
		// which includes nginx; exclude drops inc.gone and the ID dropped;
		// extend adds enable to base-svc.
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
				if !strings.Contains(got, "# TODO(convert): "+n.Reason) {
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

// Each reason a state, or a whole file, stays for review.
func TestConvertReview(t *testing.T) {
	for _, tc := range []struct {
		sls       string
		converted int
		review    map[string]string // task => part of the reason
	}{
		{"pkg.purged", 0, map[string]string{"exim4 (pkg.purged)": "also deletes the package's configuration files"}},
		{"review.args", 0, map[string]string{
			"pinned (pkg.installed)":         "sets version, which Salt compares",
			"from-backports (pkg.installed)": "sets fromrepo",
			"again (pkg.installed)":          "sets reinstall, which a package step has no exact equivalent for",
			"unheld (pkg.installed)":         "sets hold to False",
			"some-removed (pkg.removed)":     "sets version, and a package step removes",
			"yes-enable (service.running)":   "sets enable to yes",
			"reloading (service.running)":    "sets reload, which a service step has no exact equivalent for",
			"guarded (pkg.installed)":        "sets unless, which a package step has no exact equivalent for",
			"/etc/motd (file.managed)":       "uses file.managed, which the converter doesn't convert yet",
			"pinned-pkgs (pkg.installed)":    "has a pkgs entry with a version",
			"names-and-pkgs (pkg.installed)": "sets both names and pkgs",
		}},
		{"review.names", 1, map[string]string{"pair (pkg.installed)": "has names Salt runs apart, with other states between them"}},
		{"review.anchors", 0, map[string]string{"SLS review.anchors": "uses YAML anchors or aliases"}},
		{"review.requisites", 1, map[string]string{
			"app (service.running)":     "uses watch, which becomes a handler in a later version of the converter",
			"notifier (pkg.installed)":  "uses listen_in, which becomes a handler",
			"trigger (pkg.installed)":   "uses onchanges, which becomes a trigger",
			"fallback (pkg.installed)":  "uses onfail, which becomes a rescue",
			"copied (pkg.installed)":    "uses use, which becomes copied arguments",
			"anyof (pkg.installed)":     "uses require_any, which has no Conn3x form yet",
			"globbed (pkg.installed)":   "names pkg: app-* by a pattern, which the converter doesn't match yet",
			"watcher (pkg.installed)":   "uses watch_in, which becomes a handler",
			"watched (service.running)": "gets watch from the watch_in of watcher, and watch becomes a handler in a later version of the converter",
		}},
		{"review.jinja", 0, map[string]string{"SLS review.jinja": "is rendered with Jinja, which the converter doesn't run yet, so none of its states are converted"}},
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

// The states the converter writes come in the order Salt runs them, which
// salt.gen.py read from state.show_lowstate into order.salt.json: includes
// first, then file order, then order:, then require and require_in.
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
