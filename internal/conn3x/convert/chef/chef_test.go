// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

const cookbooks = "testdata/cookbooks"

func TestConvertWeb(t *testing.T) {
	res, err := Convert(filepath.Join(cookbooks, "web"), "", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	want := `# Converted from the Chef recipe web by conn3x convert chef.
# Search for TODO(convert) to find what still needs a person.

variable "web_hosts" {
  type        = map(string)
  description = "Hosts to apply the Chef recipe web to, as name = address."
}

variable "ssh_user" {
  type        = string
  description = "User Conn3x logs in as."
}

variable "ssh_private_key_file" {
  type        = string
  description = "Private key Conn3x logs in with."
}

circuit "web" {
  hosts = var.web_hosts

  ssh {
    user             = var.ssh_user
    private_key_file = var.ssh_private_key_file
    become           = true
  }

  # Chef: web/recipes/default.rb line 1, package[nginx]
  step "nginx_package" {
    package {
      name = "nginx"
    }
  }

  # Chef: web/recipes/default.rb line 3, service[nginx]
  step "nginx_service" {
    service {
      name    = "nginx"
      state   = "started"
      enabled = true
    }
  }

  # Chef: web/recipes/default.rb line 7, package[telnet]
  step "telnet_package" {
    package {
      name  = "telnet"
      state = "absent"
    }
  }

  # Chef: web/recipes/default.rb line 11, package[ca-certificates]
  step "ca_certificates_package" {
    package {
      name  = "ca-certificates"
      state = "latest"
    }
  }
}
`
	if got := string(res.HCL); got != want {
		t.Errorf("got:\n%s", got)
	}
	if res.Converted != 4 || len(res.Review) != 0 || len(res.Notes) != 0 || res.Unit != "resource" {
		t.Errorf("converted %d, review %v, notes %v, unit %q", res.Converted, res.Review, res.Notes, res.Unit)
	}
}

var chefComment = regexp.MustCompile(`(?m)^  # Chef: \S+ line \d+, (\S+)`)

// TestOrderMatchesCinc holds the order of the converted resources to the
// order Cinc Client converged them in, as chef.gen.sh recorded it.
func TestOrderMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "order.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][][2]any
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) == 0 {
		t.Fatal("order.cinc.json is empty")
	}
	for recipe, resources := range want {
		res, err := Convert(filepath.Join(cookbooks, strings.Split(recipe, "::")[0]), recipe, []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) > 0 {
			t.Fatalf("%s: %v", recipe, res.Review)
		}
		var got, cinc []string
		for _, m := range chefComment.FindAllStringSubmatch(string(res.HCL), -1) {
			got = append(got, strings.TrimSuffix(m[1], ","))
		}
		for _, r := range resources {
			cinc = append(cinc, r[0].(string))
		}
		if !slices.Equal(got, cinc) {
			t.Errorf("%s: converter's order\n%q\nCinc's\n%q", recipe, got, cinc)
		}
	}
}

// cookbook writes a cookbook a, with files at their paths in it, into a
// new cookbook path, and converts its default recipe.
func cookbook(t *testing.T, files map[string]string) (convert.Result, error) {
	t.Helper()
	path := t.TempDir()
	if _, ok := files["metadata.rb"]; !ok {
		files["metadata.rb"] = "name 'a'\n"
	}
	for p, src := range files {
		full := filepath.Join(path, "a", filepath.FromSlash(p))
		if strings.HasPrefix(p, "../") {
			full = filepath.Join(path, filepath.FromSlash(p[3:]))
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Convert(filepath.Join(path, "a"), "", []string{path})
}

// Each resource and property the converter knows, as the step it writes.
func TestResources(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"package", "package 'git'", `name = "git"`},
		{"package_name", "package 'web server' do\n  package_name 'nginx'\nend", `step "web_server_package" {
    package {
      name = "nginx"
    }
  }`},
		{"install", "package 'git' do\n  action :install\nend", `name = "git"
    }`},
		{"upgrade", "package 'git' do\n  action :upgrade\nend", `state = "latest"`},
		{"remove", "package 'git' do\n  action [:remove]\nend", `state = "absent"`},
		{"last action wins", "package 'git' do\n  action :remove\n  action :upgrade\nend", `state = "latest"`},
		{"package nothing", "package 'git' do\n  action :nothing\nend", "# Chef: a/recipes/default.rb line 1, package[git], does nothing unless notified, and no resource that converts notifies it."},
		{"package no actions", "package 'git' do\n  action []\nend", "package[git], does nothing unless notified"},
		{"service no actions", "service 'nginx' do\n  action []\nend", "service[nginx], does nothing unless notified"},
		{"service nothing", "service 'nginx'", "service[nginx], does nothing unless notified"},
		{"service start", "service 'nginx' do\n  action :start\nend", `name  = "nginx"
      state = "started"`},
		{"service stop disable", "service 'cups' do\n  action [:disable, :stop]\nend", `name    = "cups"
      state   = "stopped"
      enabled = false`},
		{"service enable", "service 'nginx' do\n  action :enable\nend", `name    = "nginx"
      enabled = true`},
		{"service_name", "service 'web' do\n  service_name 'nginx'\n  action :start\nend", `step "web_service" {
    service {
      name  = "nginx"`},
		{"same name twice", "package 'nginx'\npackage 'nginx' do\n  action :upgrade\nend", `step "nginx_package_2"`},
		{"file", "file '/etc/motd' do\n  content \"hi\\n\"\n  mode '640'\n  owner 'root'\n  group 'adm'\n  backup 5\nend", `step "etc_motd_file" {
    file {
      path    = "/etc/motd"
      content = "hi\n"
      mode    = "0640"
      owner   = "root"
      group   = "adm"
    }
  }`},
		{"file path", "file 'motd' do\n  path '/etc/motd'\n  content 'hi'\n  mode 0600\nend", `path    = "/etc/motd"
      content = "hi"
      mode    = "0600"`},
		{"file delete", "file '/etc/motd' do\n  action :delete\nend", `path  = "/etc/motd"
      state = "absent"`},
		{"file nothing", "file '/etc/motd' do\n  action :nothing\nend", "file[/etc/motd], does nothing unless notified"},
		{"file nothing with content", "file '/etc/motd' do\n  content 'x'\n  action :nothing\nend", "file[/etc/motd], does nothing unless notified"},
		{"file escaped", "file '/etc/motd' do\n  content '${x} %{y} \"q\"'\n  mode '0644'\nend", `content = "$${x} %%{y} \"q\""`},
		{"remote_file escaped", "remote_file '/opt/a' do\n  source 'https://example.com/a${b}\"c'\n  checksum '" + strings.Repeat("ab", 32) + "'\nend", `url    = "https://example.com/a$${b}\"c"`},
		{"file sensitive", "file '/etc/token' do\n  content 'abc'\n  sensitive true\nend", `path       = "/etc/token"
      content_wo = "abc"
      mode       = "0644"`},
		{"directory", "directory '/srv/app' do\n  owner 'app'\n  mode '0750'\n  recursive true\nend", `path  = "/srv/app"
      mode  = "0750"
      owner = "app"`},
		{"directory delete", "directory '/srv/app' do\n  recursive false\n  action :delete\nend", `path  = "/srv/app"
      state = "absent"`},
		{"link", "link '/usr/local/bin/py' do\n  to '/usr/bin/python3'\n  link_type :symbolic\nend", `step "usr_local_bin_py_link" {
    link {
      path   = "/usr/local/bin/py"
      target = "/usr/bin/python3"
    }
  }`},
		{"link target_file", "link 'py' do\n  target_file '/usr/local/bin/py'\n  to 'python3'\nend", `path   = "/usr/local/bin/py"`},
		{"link delete", "link '/usr/local/bin/py' do\n  action :delete\nend", `state = "absent"`},
		{"remote_file", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '" + strings.Repeat("AB", 32) + "'\n  headers 'Accept' => 'application/octet-stream'\n  mode '0600'\nend", `step "opt_a_tgz_remote_file" {
    download {
      dest   = "/opt/a.tgz"
      url    = "https://example.com/a.tgz"
      sha256 = "` + strings.Repeat("ab", 32) + `"
      headers = {
        Accept = "application/octet-stream"
      }
      mode = "0600"
    }
  }`},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), c.want) {
				t.Errorf("review %v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A login in a remote_file source is never quoted, however the URL is
// written, even where url.Parse finds no host or refuses it.
func TestRemoteFileLogin(t *testing.T) {
	for _, src := range []string{
		`'http:/user:SECRET4@host/x'`,
		`'HTTP:\\\\user:SECRET3@host\\x'`, // HTTP:\\user:SECRET3@host\x
		`'user:SECRETA@host/x'`,
		`'https:user:SECRETB@host/x'`,
		`'http://deploy:SECRET pa ss@example.com/a.tgz'`,
	} {
		t.Run(src, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": "remote_file '/opt/a' do\n  source " + src + "\n  checksum '" + strings.Repeat("ab", 32) + "'\nend\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, "has a login in its source URL") {
				t.Fatalf("%+v", res.Review)
			}
			if strings.Contains(fmt.Sprint(res.Review), "SECRET") || strings.Contains(string(res.HCL), "SECRET") {
				t.Errorf("the login is shown: %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A source with no host, or another scheme, is named by its scheme only:
// text in its path can look like a login that nothing else recognises.
func TestRemoteFileHostless(t *testing.T) {
	for src, want := range map[string]string{
		`'http:/ /user:SECRET9@host/x'`:  "has a source whose scheme is http,",
		`'http:/a/user:SECRET11@host/x'`: "has a source whose scheme is http,",
		`'ftp://h/SECRET12'`:             "has a source whose scheme is ftp,",
		`'/srv/SECRET13'`:                "has a source with no scheme",
	} {
		t.Run(src, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": "remote_file '/opt/a' do\n  source " + src + "\n  checksum '" + strings.Repeat("ab", 32) + "'\nend\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, want) {
				t.Fatalf("%+v", res.Review)
			}
			// Everything the converter prints: the report, with reviews and
			// notes, the HCL, and any file it writes.
			var out strings.Builder
			convert.Report(res, &out, true)
			fmt.Fprintf(&out, "%+v %+v %v\n%s", res.Review, res.Notes, res.Variables, res.HCL)
			for p, b := range res.Files {
				fmt.Fprintf(&out, "%s\n%s", p, b)
			}
			if strings.Contains(out.String(), "SECRET") {
				t.Errorf("the source is shown:\n%s", out.String())
			}
		})
	}
}

// A source whose query holds a secret goes to review: the URL is in the
// plan and state. A plain query converts.
func TestRemoteFileQuerySecret(t *testing.T) {
	for src, review := range map[string]bool{
		`'https://example.com/a?access_token=SECRET21'`:                                            true,
		`'https://b.s3.amazonaws.com/a?X-Amz-Credential=AKID%2F20261214&X-Amz-Signature=SECRET22'`: true,
		`'https://acct.blob.core.windows.net/c/a?sv=2024-01-01&sig=SECRET23'`:                      true,
		`'https://storage.googleapis.com/b/a?X-Goog-Signature=SECRET24'`:                           true,
		`'https://example.com/a?api%5Fkey=SECRET25'`:                                               true,
		`'https://f.backblazeb2.com/file/b/a?Authorization=SECRET26'`:                              true,
		`'https://example.com/a#access_token=SECRET27'`:                                            true,
		`'https://cdn.example.com/a?st=SECRET28&e=1700000000'`:                                     true,
		`'https://cdn.example.com/a?hdnea=exp=1~hmac=SECRET29'`:                                    true,
		`'https://files.pythonhosted.org/a.tar.gz#sha256=` + strings.Repeat("ab", 32) + `'`:        false,
		`'https://files.pythonhosted.org/a.tar.gz#md5=` + strings.Repeat("ab", 16) + `'`:           false,
		`'https://example.com/a?version=1.2&arch=amd64'`:                                           false,
	} {
		t.Run(src, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": "remote_file '/opt/a' do\n  source " + src + "\n  checksum '" + strings.Repeat("ab", 32) + "'\nend\n"})
			if err != nil {
				t.Fatal(err)
			}
			if got := len(res.Review) == 1 && strings.HasPrefix(res.Review[0].Reason, "has a secret in its source URL's query or fragment"); got != review {
				t.Fatalf("review %v, want %v: %+v", got, review, res.Review)
			}
			if strings.Contains(fmt.Sprint(res.Review), "SECRET") || review && strings.Contains(string(res.HCL), "SECRET") {
				t.Errorf("the secret is shown: %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// Each value of a known resource the converter doesn't convert, a property
// Chef has that it doesn't know, and a resource Chef has that it doesn't
// take, leaves that resource for review, and the rest converts.
func TestResourceReview(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"guard as a user", "package 'git' do\n  not_if 'test -x /usr/bin/git', user: 'app'\nend", "runs its not_if at line 2 as another user, where the step's guard runs as the login"},
		{"ignore_failure", "package 'git' do\n  ignore_failure true\nend", "sets ignore_failure at line 2, and a failed step stops the host's later steps"},
		{"ignore_failure quiet", "package 'git' do\n  ignore_failure :quiet\nend", "sets ignore_failure at line 2"},
		{"guard on a handler target", "service 'git' do\n  only_if 'true'\nend", "has a guard, which a handler can't have"},
		{"several names", "package %w(git curl)", "has a name that isn't plain text, which the converter doesn't convert yet"},
		{"two names", "package 'git', 'curl'", "names 2 resources, where the converter takes one"},
		{"array name", "package ['git', 'curl']", "has a name that isn't plain text, which the converter doesn't convert yet"},
		{"node read name", "package node['pkg']", "reads node['pkg'] at line 1, which no attribute file or recipe of the run sets"},
		{"interpolated name", "package \"#{node['pkg']}\"", "reads node['pkg'] at line 1, which no attribute file or recipe of the run sets"},
		{"version", "package 'git' do\n  version '2.47'\nend", "sets version at line 2, which the converter doesn't convert yet"},
		{"purge", "package 'git' do\n  action :purge\nend", "has action :purge, which the converter doesn't convert"},
		{"two package actions", "package 'git' do\n  action [:install, :upgrade]\nend", "has actions :install, :upgrade, where the converter takes one"},
		{"action string", "package 'git' do\n  action 'install'\nend", "gives action something other than symbols at line 2"},
		{"package_name node", "package 'git' do\n  package_name node['p']\nend", "reads node['p'] at line 2, which no attribute file or recipe of the run sets"},
		{"package_name two", "package 'git' do\n  package_name 'a', 'b'\nend", "gives package_name 2 values at line 2"},
		{"restart", "service 'nginx' do\n  action :restart\nend", "has action :restart, which Chef runs on every converge and a service step never does"},
		{"reload", "service 'nginx' do\n  action [:enable, :reload]\nend", "has action :reload, which Chef runs on every converge and a service step never does"},
		{"stop start", "service 'nginx' do\n  action [:stop, :start]\nend", "has actions :stop, :start, which Chef runs one after the other on every converge"},
		{"enable disable", "service 'nginx' do\n  action [:enable, :disable]\nend", "has actions :enable, :disable, which Chef runs one after the other on every converge"},
		{"nothing and start", "service 'nginx' do\n  action [:nothing, :start]\nend", "has actions :nothing, :start, :nothing among others"},
		{"mask", "service 'nginx' do\n  action :mask\nend", "has action :mask, which the converter doesn't convert"},
		{"empty name", "package ''", "has an empty name"},
		{"empty package_name", "package 'git' do\n  package_name ''\nend", "has an empty name"},
		{"empty service_name", "service 'x' do\n  service_name ''\n  action :start\nend", "has an empty name"},
		{"secret name", "package 'https://u:hunter2@example.com/a.deb'", "has a name that looks like it holds a secret"},
		{"secret title", "package 'https://deploy:hunter2@repo.example.com/app.deb' do\n  package_name 'app'\nend", "has a name that looks like it holds a secret"},
		{"secret service title", "service 'https://deploy:hunter2@repo.example.com/x' do\n  service_name 'nginx'\n  action :start\nend", "has a name that looks like it holds a secret"},
		{"create_if_missing", "file '/etc/motd' do\n  content 'x'\n  action :create_if_missing\nend", "has action :create_if_missing, which the converter doesn't convert"},
		{"touch", "file '/etc/motd' do\n  action :touch\nend", "has action :touch, which the converter doesn't convert"},
		{"two file actions", "file '/etc/motd' do\n  action [:create, :delete]\nend", "has actions :create, :delete, where the converter takes one"},
		{"relative path", "file 'etc/motd' do\n  content 'x'\nend", "has the path etc/motd, which isn't absolute and clean, as a step's path must be"},
		{"unclean path", "directory '/srv//app'", "has the path /srv//app, which isn't absolute and clean"},
		{"path node", "file 'motd' do\n  path node['p']\nend", "reads node['p'] at line 2, which no attribute file or recipe of the run sets"},
		{"no content", "file '/etc/motd'", "has no content, which a file step needs, to write the whole file"},
		{"content node", "file '/etc/motd' do\n  content node['motd']\nend", "reads node['motd'] at line 2, which no attribute file or recipe of the run sets"},
		{"content not NFC", "file '/etc/motd' do\n  content 'café'\nend", "has content with text that isn't in Unicode NFC"},
		{"content secret", "file '/etc/app.conf' do\n  content 'url = https://deploy:hunter2@db.example.com/app'\nend", "has content that looks like it holds a secret, such as a private key, and isn't marked sensitive"},
		{"sensitive text", "file '/etc/motd' do\n  content 'x'\n  sensitive 'yes'\nend", "gives sensitive something other than true or false at line 3"},
		{"backup", "file '/etc/motd' do\n  content 'x'\n  backup false\nend", "sets backup at line 3 to something other than 5, Chef's default"},
		{"manage_symlink_source", "file '/etc/motd' do\n  content 'x'\n  manage_symlink_source true\nend", "sets manage_symlink_source at line 3, which the converter doesn't convert yet"},
		{"mode setuid", "file '/etc/motd' do\n  content 'x'\n  mode '4755'\nend", "gives mode something other than three octal digits at line 3"},
		{"mode decimal", "file '/etc/motd' do\n  content 'x'\n  mode 644\nend", "gives mode something other than three octal digits at line 3"},
		{"mode symbolic", "directory '/srv/app' do\n  mode 'u=rwx'\nend", "gives mode something other than three octal digits at line 2"},
		{"owner number", "file '/etc/motd' do\n  content 'x'\n  owner 1000\nend", "gives owner something other than a name at line 3"},
		{"group empty", "directory '/srv/app' do\n  group ''\nend", "gives group something other than a name at line 2"},
		{"delete with content", "file '/etc/motd' do\n  content 'x'\n  action :delete\nend", "sets content at line 2, which the converter doesn't convert yet"},
		{"recursive text", "directory '/srv/app' do\n  recursive 'yes'\nend", "gives recursive something other than true or false at line 2"},
		{"delete recursive", "directory '/srv/app' do\n  recursive true\n  action :delete\nend", "deletes with recursive at line 2, so Chef deletes everything in the directory"},
		{"link without to", "link '/usr/local/bin/py'", "has no to, the path the link points to, which Chef needs"},
		{"link to node", "link '/usr/local/bin/py' do\n  to node['py']\nend", "reads node['py'] at line 2, which no attribute file or recipe of the run sets"},
		{"hard link", "link '/usr/local/bin/py' do\n  to '/usr/bin/python3'\n  link_type :hard\nend", "sets link_type at line 3 to something other than :symbolic"},
		{"link owner", "link '/usr/local/bin/py' do\n  to '/usr/bin/python3'\n  owner 'app'\nend", "sets owner at line 3, which the converter doesn't convert yet"},
		{"no source", "remote_file '/opt/a.tgz' do\n  checksum 'ab'\nend", "has no source, which Chef needs"},
		{"sources", "remote_file '/opt/a.tgz' do\n  source ['https://a.example.com/a.tgz', 'https://b.example.com/a.tgz']\nend", "gives source something other than one URL at line 2"},
		{"login", "remote_file '/opt/a.tgz' do\n  source 'https://deploy:hunter2@example.com/a.tgz'\nend", "has a login in its source URL"},
		{"login url.Parse refuses", "remote_file '/opt/a.tgz' do\n  source 'http://deploy:hunter2 x@example.com/a.tgz'\nend", "has a login in its source URL"},
		{"login without password", "remote_file '/opt/a.tgz' do\n  source 'https://hunter2@example.com/a.tgz'\nend", "has a login in its source URL"},
		{"unreadable URL", "remote_file '/opt/a.tgz' do\n  source 'http://exa mple.com/a.tgz'\nend", "has a source that isn't a URL the converter can read"},
		{"ftp", "remote_file '/opt/a.tgz' do\n  source 'ftp://example.com/a.tgz'\nend", "has a source whose scheme is ftp, where only an http or https URL with a host converts"},
		{"file URL", "remote_file '/opt/a.tgz' do\n  source 'file:///tmp/a.tgz'\nend", "has a source whose scheme is file, where only an http or https URL with a host converts"},
		{"no checksum", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\nend", "has no checksum, and a download step keeps only a file whose SHA-256 it's given"},
		{"short checksum", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '3f3d9e00'\nend", "has a checksum shorter than a SHA-256's 64 hex digits at line 3, which Chef refuses"},
		{"md5 checksum", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum 'md5:abc'\nend", "gives checksum something other than a SHA-256's 64 hex digits at line 3"},
		{"headers text", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '" + strings.Repeat("ab", 32) + "'\n  headers 'x'\nend", "gives headers something other than a hash of text at line 4"},
		{"credential header", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '" + strings.Repeat("ab", 32) + "'\n  headers 'Authorization' => 'Bearer hunter2'\nend", "sends a header that looks like a credential at line 4"},
		{"remote delete", "remote_file '/opt/a.tgz' do\n  action :delete\nend", "has action :delete, which a download step has no form for"},
		{"conditional get", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '" + strings.Repeat("ab", 32) + "'\n  use_conditional_get true\nend", "sets use_conditional_get at line 4, which the converter doesn't convert yet"},
		{"remote_user", "remote_file '/opt/a.tgz' do\n  source 'https://example.com/a.tgz'\n  checksum '" + strings.Repeat("ab", 32) + "'\n  remote_user 'deploy'\nend", "sets remote_user at line 4, which the converter doesn't convert yet"},
		{"unknown property", "package 'git' do\n  options '--no-install-recommends'\nend", "sets options at line 2, which the converter doesn't convert yet"},
		{"retries", "service 'x' do\n  retries 3\nend", "sets retries at line 2, which the converter doesn't convert yet"},
		{"unknown property, action nothing", "package 'git' do\n  options '-q'\n  action :nothing\nend", "sets options at line 2, which the converter doesn't convert yet"},
		{"unknown resource", "log 'hello'", "is a resource the converter doesn't convert yet"},
		{"unknown resource block", "log 'hello' do\n  level :warn\n  notifies :restart, 'service[x]'\n  only_if 'true'\nend", "is a resource the converter doesn't convert yet"},
		{"apt_update", "apt_update 'update' do\n  action :periodic\nend", "is a resource the converter doesn't convert yet"},
		{"other platform", "windows_feature 'x'", "is a resource Chef has for another platform only; Cinc fails the run at it on Debian, so Chef doesn't run the steps after it there, though they convert"},
		{"other platform with action", "windows_feature 'x' do\n  action :install\nend", "is a resource Chef has for another platform only; Cinc fails the run at it on Debian, so Chef doesn't run the steps after it there, though they convert"},
		{"other platform guarded", "windows_feature 'x' do\n  only_if 'true'\nend", "is a resource the converter doesn't convert yet"},
		{"other platform ignore_failure", "windows_feature 'x' do\n  ignore_failure true\nend", "is a resource the converter doesn't convert yet"},
		{"other platform nothing", "windows_feature 'x' do\n  action :nothing\nend", "is a resource the converter doesn't convert yet"},
		{"compile_time false", "package 'git' do\n  compile_time false\nend", "sets compile_time at line 2, which the converter doesn't convert yet"},
		{"hostname not at compile time", "hostname 'web-new' do\n  compile_time false\nend", "is a resource the converter doesn't convert yet"},
		{"ksh title", "ksh 'mysql -phunter2 -e x'", "is a resource the converter doesn't convert yet"},
		{"python title", "python 'print(\"hunter2\")'", "is a resource the converter doesn't convert yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\npackage 'tree'\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || res.Review[0].Line != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || res.Converted != 1 {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			hcl := string(res.HCL)
			if strings.Contains(fmt.Sprint(res.Review), "hunter2") {
				t.Errorf("review shows the secret: %+v", res.Review)
			}
			if !strings.Contains(hcl, "# TODO(convert): Resource ") || !strings.Contains(hcl, `step "tree_package"`) || strings.Contains(hcl, "hunter2") {
				t.Errorf("%s", hcl)
			}
		})
	}
}

// Anything in a recipe the converter doesn't know, at any depth, leaves
// the whole file for review: what Ruby runs could change every resource
// in it.
func TestRecipeReview(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"unknown resource", "c3x_nothing 'hello'", "1: calls c3x_nothing, which the converter doesn't know"},
		{"later resource", "package 'git'\nc3x_nothing 'hello' do\n  level :warn\nend", "2: calls c3x_nothing, which the converter doesn't know"},
		{"property Chef doesn't have", "file '/a' do\n  c3x_nothing true\nend", "2: calls c3x_nothing in a file block, which the converter doesn't know"},
		{"property of another resource", "log 'x' do\n  content 'x'\nend", "2: calls content in a log block, which the converter doesn't know"},
		// They converge as Chef compiles the run: hostname reloads Ohai, so
		// a read of node['hostname'] after it reads the new name.
		{"hostname", "hostname 'web-new'\nfile '/etc/motd' do\n  content node['hostname']\nend", "1: makes hostname converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"ohai_hint", "ohai_hint 'x'", "1: makes ohai_hint converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"compile_time true", "package 'git' do\n  compile_time true\nend", "2: makes package converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"compile_time read", "log 'x' do\n  compile_time node['now']\nend", "2: makes log converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"compile_time last wins", "log 'x' do\n  compile_time false\n  compile_time true\nend", "3: makes log converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"hostname compile_time true", "hostname 'x' do\n  compile_time false\n  compile_time 'yes'\nend", "3: makes hostname converge as Chef compiles the run, with compile_time, which can change what the resources after it read"},
		{"send in unknown resource", "log 'x' do\n  send :message, 'x'\nend", "2: calls send in a log block, which the converter doesn't know"},
		{"send", "send 'package', 'git'", "1: calls send, which the converter doesn't know"},
		{"eval", "eval 'package \"git\"'", "1: calls eval, which the converter doesn't know"},
		{"system", "system 'rm -rf /tmp/x'", "1: calls system, which the converter doesn't know"},
		{"require", "require 'fileutils'", "1: calls require, which the converter doesn't know"},
		{"lambda", "lambda 'x'", "1: calls lambda, which the converter doesn't know"},
		{"unknown file property", "file '/etc/sudoers.d/a' do\n  content 'x'\n  verify 'visudo -cf %{path}'\nend", "3: calls verify in a file block, which the converter doesn't know"},
		{"notifies with a block", "package 'git' do\n  notifies :restart, 'service[x]' do\n  end\nend", "2: passes notifies a do block, which is Ruby the converter doesn't run"},
		// A block guard is Ruby, which Chef runs as it converges.
		{"block guard", "execute 'make' do\n  not_if { ::File.exist?('/x') }\nend", "2: passes not_if a { } block, which is Ruby the converter doesn't run"},
		{"do block guard", "execute 'make' do\n  only_if do\n    true\n  end\nend", "2: passes only_if a do block, which is Ruby the converter doesn't run"},
		{"send in block", "package 'git' do\n  send :action, :remove\nend", "2: calls send in a package block, which the converter doesn't know"},
		{"block in block", "package 'git' do\n  action :install do\n  end\nend", "2: passes action a do block, which is Ruby the converter doesn't run"},
		{"if in block", "package 'git' do\n  if platform?('debian')\n    action :remove\n  end\nend", "2: uses Ruby's if"},
		{"include in a branch", "if platform_family?('debian')\n  include_recipe 'a::b'\nend", "2: calls include_recipe in an if, case or loop, which the converter doesn't convert yet"},
		{"attribute without node", "default['a'] = 1", "1: sets an attribute without node., which Chef takes only in an attribute file"},
		{"include node read", "include_recipe node['x']", "1: calls include_recipe with something other than one recipe's name"},
		{"include two", "include_recipe 'a', 'a::b'", "1: calls include_recipe with something other than one recipe's name"},
		{"include relative", "include_recipe '::b'", "1: calls include_recipe with something other than one recipe's name"},
		{"include path", "include_recipe 'a::../x'", "1: calls include_recipe with something other than one recipe's name"},
		{"reader refuses", "users = %w(a b)\npackage 'git'", "1: assigns the local variable users"},
		{"filename", "package filename", "1: uses filename, a local variable where Chef loads the file"},
		{"recipe local", "package 'git' do\n  action :install\nend\nrecipe", "4: uses recipe, a local variable where chef-apply loads the file"},
		{"run_context", "run_context", "1: uses run_context, a local variable where chef-apply loads the file"},
		{"runner", "package runner", "1: uses runner, a local variable where chef-apply loads the file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			line, why, _ := strings.Cut(c.want, ": ")
			if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].Task != "recipe[a::default]" || res.Review[0].File != "a/recipes/default.rb" ||
				strconv.Itoa(res.Review[0].Line) != line || !strings.HasPrefix(res.Review[0].Reason, why+"; that could add, drop or change resources in it or any recipe of the run, so the whole file, with ") {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if strings.Contains(string(res.HCL), "step ") {
				t.Errorf("%s", res.HCL)
			}
		})
	}
}

// A recipe left for review counts the resources it holds, and the
// recipes it includes aren't followed from it.
func TestRecipeReviewCounts(t *testing.T) {
	res, err := cookbook(t, map[string]string{
		"recipes/default.rb": "include_recipe 'a::b'\npackage 'git'\nif platform?('debian')\n  package 'x'\nelse\n  package 'y'\nend\nc3x_nothing 'hello'\n",
		"recipes/b.rb":       "package 'tree'\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 || !strings.HasSuffix(res.Review[0].Reason, "the whole file, with 4 resources, is left for review, and no recipe of the run converts") {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	// Included from a recipe that would convert, the reviewed recipe is
	// still one file left, but Ruby in it could change any resource of the
	// run, so none converts.
	res, err = cookbook(t, map[string]string{
		"recipes/default.rb": "package 'git'\ninclude_recipe 'a::b'\npackage 'curl'\n",
		"recipes/b.rb":       "c3x_nothing 'hello'\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].File != "a/recipes/b.rb" || !strings.Contains(res.Review[0].Reason, "with 1 resource, is left for review") || strings.Contains(string(res.HCL), "step ") {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, res.HCL)
	}
}

// A resource for another platform in a platform branch may never run on
// Debian, so its reason doesn't say Chef fails the run there.
func TestOtherPlatformBranch(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "if platform?('windows')\n  windows_feature 'x'\nend\npackage 'tree'\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Reason != "is a resource the converter doesn't convert yet" {
		t.Fatalf("review %+v", res.Review)
	}
}

// A loop in a loop counts its body once per item of each, with reads of
// the outer loop's variable, and stops counting past maxResources.
func TestRecipeReviewNestedLoopCount(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "%w(a b).each do |x|\n  %w(c d e).each do |y|\n    package x\n  end\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "with 6 resources, is left") {
		t.Fatalf("review %+v", res.Review)
	}
	deep := strings.Repeat("%w(a b c d e f g h i j).each do |x|\n", 40) + "package 'git'\n" + strings.Repeat("end\n", 40)
	if res, err = cookbook(t, map[string]string{"recipes/default.rb": deep}); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("with more than %d resources, is left", maxResources); len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, want) {
		t.Fatalf("review %+v", res.Review)
	}
}

// A loop over an attribute, which the reader refuses, counts what's in
// its body once.
func TestRecipeReviewLoopCount(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "node['x'].each do |p|\n  package p\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Reason != "loops over an attribute, not a literal list; that could add, drop or change resources in it or any recipe of the run, so the whole file, with 1 resource, is left for review, and no recipe of the run converts" {
		t.Fatalf("review %+v", res.Review)
	}
}

// TestScopeMatchesCinc holds chefResources to the resources and properties
// Cinc has, and the scope cookbook's recipes to what Cinc did with them,
// as recorded in testdata/scope.cinc.json: resources the converter doesn't
// take converge in place, so the rest converts around them, and a name or
// property Chef doesn't have fails the whole run.
func TestScopeMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "scope.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var runs map[string]struct {
		OK        bool              `json:"ok"`
		Resources [][]any           `json:"resources"`
		Files     map[string]string `json:"files"`
		Said      []string          `json:"said"`
	}
	if err := json.Unmarshal(b, &runs); err != nil {
		t.Fatal(err)
	}
	for n := range elsewhere {
		if !slices.Contains(runs["scope::windows"].Said, "Error executing action `install` on resource '"+n+"[x]'") {
			t.Errorf("Cinc didn't record failing the run at %s", n)
		}
	}
	if resourcesTxt != runs["scope::resources"].Files["resources"] {
		t.Errorf("resources.txt isn't what Cinc recorded in scope::resources")
	}
	var now []string
	for n := range compileTime {
		now = append(now, n)
	}
	slices.Sort(now)
	if got, want := strings.Join(now, "\n")+"\n", runs["scope::resources"].Files["compile_time"]; got != want {
		t.Errorf("compileTime is %q, where Cinc recorded %q", got, want)
	}
	for _, c := range []struct {
		recipe string
		steps  []string // the file steps, in order, with the whole run converting
	}{
		{"default", []string{"/srv/c3x-scope/a", "/srv/c3x-scope/b"}},
		{"unknown", nil},
		{"property", nil},
		{"windows", []string{"/srv/c3x-scope/a", "/srv/c3x-scope/b"}},
	} {
		run := runs["scope::"+c.recipe]
		res, err := Convert(filepath.Join(cookbooks, "scope"), "scope::"+c.recipe, []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		hcl := string(res.HCL)
		var paths []string
		for _, m := range regexp.MustCompile(`path\s*=\s*"([^"]+)"`).FindAllStringSubmatch(hcl, -1) {
			paths = append(paths, m[1])
		}
		if !slices.Equal(paths, c.steps) || res.Converted != len(c.steps) {
			t.Errorf("%s: converted %d, steps %q, want %q\n%s", c.recipe, res.Converted, paths, c.steps, hcl)
		}
		// Cinc failed the run before anything converged, leaving no file,
		// where the converter leaves the whole file.
		whole := c.steps == nil
		if whole != (len(run.Files) == 0) || whole && run.OK {
			t.Errorf("%s: whole file %v, but Cinc ok %v and left %v", c.recipe, whole, run.OK, run.Files)
		}
		for _, r := range res.Review {
			if whole != strings.HasPrefix(r.Task, "recipe[") {
				t.Errorf("%s: %+v", c.recipe, r)
			}
		}
	}
	// Cinc converged them in the order written, between the files.
	var got []string
	for _, r := range runs["scope::default"].Resources {
		got = append(got, r[0].(string))
	}
	if want := []string{"apt_update[update]", "log[installing]", "file[/srv/c3x-scope/a]", "log[between]", "file[/srv/c3x-scope/b]"}; !slices.Equal(got, want) {
		t.Errorf("Cinc converged %q", got)
	}
}

// Ruby Chef loads into the run before any recipe, from any cookbook of
// the run, leaves every recipe for review.
func TestRunReview(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
		want  string
	}{
		{"library", map[string]string{"libraries/helpers.rb": "module X; end\n"}, "a/libraries/", "is Ruby Chef loads into the run before any recipe, which the converter doesn't read"},
		{"custom resource", map[string]string{"resources/site.rb": "property :x\n"}, "a/resources/", "is Ruby Chef loads into the run"},
		{"ohai plugin", map[string]string{"ohai/x.rb": "Ohai.plugin(:X) {}\n"}, "a/ohai/", "is Ruby Chef loads into the run"},
		{"attribute call", map[string]string{"attributes/default.rb": "default['a'] = 1\nsystem 'id'\n"}, "a/attributes/default.rb", "line 2 calls system, where the converter takes only attributes being set; Chef loads it into the run before any recipe"},
		{"attribute refused", map[string]string{"attributes/x.rb": "x = 1\n"}, "a/attributes/x.rb", "line 1 assigns the local variable x"},
		{"dependency's library", map[string]string{"metadata.rb": "name 'a'\ndepends 'b'\n", "../b/metadata.rb": "name 'b'\n", "../b/libraries/x.rb": "x\n"}, "b/libraries/", "is Ruby Chef loads"},
		{"metadata gem", map[string]string{"metadata.rb": "name 'a'\ngem 'x'\n"}, "a/metadata.rb", "line 2 calls gem, which the converter doesn't know"},
		{"metadata refused", map[string]string{"metadata.rb": "name 'a'\nv = 1\n"}, "a/metadata.rb", "line 2 assigns the local variable v"},
		{"metadata node", map[string]string{"metadata.rb": "name node['x']\n"}, "a/metadata.rb", "line 1 gives name something other than text"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.files["recipes/default.rb"] = "package 'git'\n"
			res, err := cookbook(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].File != c.file || !strings.HasPrefix(res.Review[0].Reason, c.want) || !strings.HasSuffix(res.Review[0].Reason, ", so no recipe of the run converts") {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if hcl := string(res.HCL); strings.Contains(hcl, "step ") || !strings.Contains(hcl, "# TODO(convert): "+c.file) {
				t.Errorf("%s", hcl)
			}
		})
	}
	// Attribute files that only set attributes are fine, and so are other
	// files in attributes/.
	res, err := cookbook(t, map[string]string{"attributes/default.rb": "default['a']['b'] = 1\noverride['c'] = node['a']\n", "attributes/README.md": "x\n", "recipes/default.rb": "package 'git'\n"})
	if err != nil || res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("%v: converted %d, review %+v", err, res.Converted, res.Review)
	}
}

func TestConvertErrors(t *testing.T) {
	for _, c := range []struct {
		name   string
		files  map[string]string
		recipe string
		want   string
	}{
		{"no metadata", map[string]string{"metadata.rb": ""}, "", "has no name, which Chef needs"},
		{"metadata.json", map[string]string{"metadata.json": "{}"}, "", "has a metadata.json, which Chef reads instead of metadata.rb"},
		{"missing dependency", map[string]string{"metadata.rb": "name 'a'\ndepends 'b'\n"}, "", "a depends on the cookbook b, which isn't in"},
		{"dependency misnamed", map[string]string{"metadata.rb": "name 'a'\ndepends 'b'\n", "../b/metadata.rb": "name 'c'\n"}, "", "b/metadata.rb names the cookbook c, not b"},
		{"dependency path", map[string]string{"metadata.rb": "name 'a'\ndepends '../b'\n"}, "", ""},
		{"missing recipe", map[string]string{}, "a::nope", "Chef can't load the recipe a::nope"},
		{"other cookbook", map[string]string{}, "b::default", "b::default is in the cookbook b, but"},
		{"bad recipe name", map[string]string{}, "a::../x", "isn't a recipe name"},
		{"dot cookbook name", map[string]string{"metadata.rb": "name 'a'\ndepends '..'\n"}, "", ""},
		{"recipe case", map[string]string{"recipes/Default.rb": "package 'git'\n", "recipes/default.rb": "-"}, "", "a has no recipes/default.rb"},
		{"include outside the run", map[string]string{"recipes/default.rb": "include_recipe 'b'\n", "../b/metadata.rb": "name 'b'\n"}, "", "a/recipes/default.rb line 1 includes b, but b isn't the cookbook converted or one it depends on, so Chef can't find it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := t.TempDir()
			files := c.files
			if _, ok := files["metadata.rb"]; !ok {
				files["metadata.rb"] = "name 'a'\n"
			}
			if _, ok := files["recipes/default.rb"]; !ok {
				files["recipes/default.rb"] = "package 'git'\n"
			}
			for p, src := range files {
				full := filepath.Join(path, "a", filepath.FromSlash(p))
				if strings.HasPrefix(p, "../") {
					full = filepath.Join(path, filepath.FromSlash(p[3:]))
				}
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if src == "-" {
					continue // not written
				}
				if err := os.WriteFile(full, []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Convert(filepath.Join(path, "a"), c.recipe, []string{path})
			if c.want == "" {
				// A name that isn't a cookbook's is left for review, never
				// looked up as a path.
				if err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "gives depends something other than a cookbook name") || res.Converted != 0 {
					t.Fatalf("%v, %+v", err, res.Review)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// TestLayoutMatchesCinc shows, from what Cinc Client ran, that Chef runs
// something other than recipes/default.rb with only attributes/*.rb
// loaded from each of these layouts: a recipe.rb at the top, an
// attributes.rb at the top, an attribute file in a subdirectory of
// attributes/, or a recipe in a subdirectory of recipes/. The converter
// refuses the whole run for each but attributes.rb, which it reads as an
// attribute file, so the package it names converts, as Cinc ran it.
func TestLayoutMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "layout.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][][2]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for book, want := range map[string]struct{ cinc, file string }{
		"rootrecipe":  {"package[tree]", "rootrecipe/recipe.rb"},      // not recipes/default.rb's bc
		"rootattrs":   {"package[file]", ""},                          // the attributes.rb value
		"nestedattrs": {"package[jq]", "nestedattrs/attributes/sub/"}, // attributes/sub/pkg.rb's value
		// recipes/sub/nested.rb, by its base name; a recipes/sub/default.rb
		// beside recipes/default.rb would race Cinc's cookbook sync.
		"nestedrecipes::nested": {"package[diffutils]", "nestedrecipes/recipes/sub/"},
	} {
		if len(got[book]) != 1 || got[book][0][0] != want.cinc {
			t.Errorf("%s: Cinc ran %v, want %s", book, got[book], want.cinc)
		}
		dir, _, _ := strings.Cut(book, "::")
		res, err := Convert(filepath.Join(cookbooks, dir), "", []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		if want.file == "" {
			if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(string(res.HCL), `step "file_package"`) {
				t.Errorf("%s: converted %d, review %+v\n%s", book, res.Converted, res.Review, res.HCL)
			}
			continue
		}
		if res.Converted != 0 || len(res.Review) == 0 || !slices.ContainsFunc(res.Review, func(i convert.Issue) bool { return i.File == want.file }) {
			t.Errorf("%s: converted %d, review %+v", book, res.Converted, res.Review)
		}
	}
}

// Recipe and attribute files Chef finds outside recipes/*.rb and
// attributes/*.rb leave the whole run for review.
func TestLayoutReview(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
	}{
		{"recipe.rb", map[string]string{"recipe.rb": "package 'x'\n"}, "a/recipe.rb"},
		{"recipe.yml", map[string]string{"recipe.yml": "resources: []\n"}, "a/recipe.yml"},
		{"recipe.json", map[string]string{"recipe.json": "{}"}, "a/recipe.json"},
		{"attributes.rb", map[string]string{"attributes.rb": "system 'id'\n"}, "a/attributes.rb"},
		{"attributes subdirectory", map[string]string{"attributes/sub/x.rb": "default['a'] = 1\n"}, "a/attributes/sub/"},
		{"recipes subdirectory", map[string]string{"recipes/sub/x.rb": "package 'x'\n"}, "a/recipes/sub/"},
		{"YAML recipe", map[string]string{"recipes/web.yaml": "resources: []\n"}, "a/recipes/web.yaml"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.files["recipes/default.rb"] = "package 'git'\n"
			res, err := cookbook(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || res.Review[0].File != c.file {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
		})
	}
	// An attributes.rb that only sets attributes is fine.
	res, err := cookbook(t, map[string]string{"attributes.rb": "default['a'] = 1\n", "recipes/default.rb": "package 'git'\n"})
	if err != nil || res.Converted != 1 || len(res.Review) != 0 {
		t.Fatalf("%v: converted %d, review %+v", err, res.Converted, res.Review)
	}
}

// A reason quotes what's in the cookbook masked where it looks like a
// secret, and cut short.
func TestReasonsQuoteSafely(t *testing.T) {
	long := strings.Repeat("x", 100)
	res, err := cookbook(t, map[string]string{"recipes/default.rb": long + " 'a'\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, "calls "+strings.Repeat("x", 64)+"…, which") {
		t.Fatalf("%+v", res.Review)
	}
	res, err = cookbook(t, map[string]string{"recipes/default.rb": "include_recipe 'a::b'\n", "recipes/b.rb": "package 'x' do\n  ghp_" + strings.Repeat("a", 36) + " 1\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || strings.Contains(fmt.Sprint(res.Review), "ghp_") {
		t.Fatalf("%+v", res.Review)
	}
}

// A file where Chef looks for a directory, other than recipes, is one
// Chef doesn't load from, so the run still converts.
func TestFileForDir(t *testing.T) {
	for _, d := range []string{"libraries", "attributes", "resources", "providers", "definitions", "ohai"} {
		t.Run(d, func(t *testing.T) {
			book := filepath.Join(t.TempDir(), "a")
			if err := os.MkdirAll(filepath.Join(book, "recipes"), 0o755); err != nil {
				t.Fatal(err)
			}
			for p, src := range map[string]string{"metadata.rb": "name 'a'\n", "recipes/default.rb": "package 'git'\n", d: "system 'id'\n"} {
				if err := os.WriteFile(filepath.Join(book, filepath.FromSlash(p)), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Convert(book, "", []string{filepath.Dir(book)})
			if err != nil || res.Converted != 1 || len(res.Review) != 0 {
				t.Fatalf("%v: %+v", err, res)
			}
		})
	}
}

// TestOSIDsFitMask fails when osIDs outgrows the bits of a uint on a
// 32-bit build: past them, mask's 1 << i gives 0 and a when that holds
// only on that os_id would read as exclusive with every other step.
func TestOSIDsFitMask(t *testing.T) {
	if len(osIDs) > 32 {
		t.Fatalf("%d os_ids, but mask is a uint and holds only 32 on a 32-bit build: widen it", len(osIDs))
	}
}
