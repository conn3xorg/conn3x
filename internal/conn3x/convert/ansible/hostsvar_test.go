package ansible

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Two hosts patterns that slug the same get their own variables, and plays
// with the same pattern share one, so the output declares no variable twice
// (#2436). want maps each pattern, as the description quotes it, to its
// variable.
func TestHostsVarsDontCollide(t *testing.T) {
	for name, tc := range map[string]struct {
		hosts []string
		want  map[string]string
	}{
		"negation": {[]string{"'h1,d1'", "'h1:!d1'"}, map[string]string{"h1,d1": "h1_d1_hosts", "h1:!d1": "h1_d1_2_hosts"}},
		"group":    {[]string{"'h1,d1'", "h1_d1"}, map[string]string{"h1,d1": "h1_d1_hosts", "h1_d1": "h1_d1_2_hosts"}},
		"list":     {[]string{"[h1, d1]", "'h1,d1'"}, map[string]string{"h1:d1": "h1_d1_hosts", "h1,d1": "h1_d1_2_hosts"}},
		"shared":   {[]string{"web", "web"}, map[string]string{"web": "web_hosts"}},
		"shared collision": {[]string{"'h1,d1'", "'h1:!d1'", "'h1,d1'", "'h1:!d1'"},
			map[string]string{"h1,d1": "h1_d1_hosts", "h1:!d1": "h1_d1_2_hosts"}},
		"three way": {[]string{"'h1,d1'", "'h1:!d1'", "h1_d1"},
			map[string]string{"h1,d1": "h1_d1_hosts", "h1:!d1": "h1_d1_2_hosts", "h1_d1": "h1_d1_3_hosts"}},
		// A group already called h1_d1_2 keeps its name; the suffix skips it.
		"suffix taken": {[]string{"h1_d1_2", "'h1,d1'", "'h1:!d1'"},
			map[string]string{"h1_d1_2": "h1_d1_2_hosts", "h1,d1": "h1_d1_hosts", "h1:!d1": "h1_d1_3_hosts"}},
	} {
		var site, roles strings.Builder
		for _, h := range tc.hosts {
			fmt.Fprintf(&site, "- hosts: %s\n  tasks:\n    - lineinfile: {path: /etc/a, line: x, create: true}\n", h)
			fmt.Fprintf(&roles, "- hosts: %s\n  roles: [r]\n", h)
		}
		dir := writeRole(t, map[string]string{
			"site.yml":               site.String(),
			"roles.yml":              roles.String(),
			"roles/r/tasks/main.yml": "- lineinfile: {path: /etc/a, line: x, create: true}\n",
			"hosts.ini":              "[other]\nx ansible_host=10.0.0.1\n",
		})
		inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
		if err != nil {
			t.Fatal(err)
		}
		for mode, run := range map[string]struct {
			file string
			opts Options
		}{
			"plain":     {"site.yml", Options{}},
			"inventory": {"site.yml", Options{Inventory: inv}},
			"roles":     {"roles.yml", Options{Roles: true}},
		} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				res, err := ConvertWith(filepath.Join(dir, run.file), run.opts)
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]string{}
				for v, p := range hostsVarsOf(t, res.HCL) {
					got[p] = v
				}
				if !maps.Equal(got, tc.want) {
					t.Errorf("hosts variables %v, want %v\n%s", got, tc.want, res.HCL)
				}
				if run.opts.Inventory == nil {
					return
				}
				r := reasons(res)
				for p, v := range tc.want {
					if want := fmt.Sprintf("targets %q, which the inventory doesn't define as a group; set var.%s", p, v); !strings.Contains(r, want) {
						t.Errorf("review %q, want %q", r, want)
					}
				}
			})
		}
	}
}

// hostsVarsOf parses src and fails on a variable declared twice or a hosts
// = that reads an undeclared or no hosts variable. It returns the pattern
// each hosts variable's description quotes, by variable.
func hostsVarsOf(t *testing.T, src []byte) map[string]string {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(src, "site.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatalf("output is not valid HCL: %s\n%s", diags, src)
	}
	declared, out, read := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, b := range f.Body.(*hclsyntax.Body).Blocks {
		switch b.Type {
		case "variable":
			v := b.Labels[0]
			if declared[v] {
				t.Errorf("variable %q declared twice\n%s", v, src)
			}
			declared[v] = true
			if !strings.HasSuffix(v, "_hosts") {
				continue
			}
			d, _ := b.Body.Attributes["description"].Expr.Value(nil)
			p := strings.TrimSuffix(strings.TrimPrefix(d.AsString(), `Hosts in the Ansible group "`), `", as name = address.`)
			out[v] = p
		case "circuit", "module":
			a := b.Body.Attributes["hosts"]
			if a == nil {
				t.Errorf("%s %v has no hosts\n%s", b.Type, b.Labels, src)
				continue
			}
			for _, tr := range a.Expr.Variables() {
				if tr.RootName() == "var" {
					read[tr[1].(hcl.TraverseAttr).Name] = true
				}
			}
		}
	}
	for v := range read {
		if !declared[v] {
			t.Errorf("hosts reads var.%s, which isn't declared\n%s", v, src)
		}
	}
	for v := range out {
		if !read[v] {
			t.Errorf("var.%s is declared but no hosts reads it\n%s", v, src)
		}
	}
	return out
}

// Patterns the converter hides or can't read each get their own variable,
// apart from a real group called hosts_left_out, and identical ones share;
// no hidden pattern's text is written (#2436).
func TestHiddenHostsVarsDontCollide(t *testing.T) {
	secrets := []string{"ghp_Zq8xK2mN4pR7tV1wY3bC6dF9gH0jL5sA2eU8", "ghp_Ab8xK2mN4pR7tV1wY3bC6dF9gH0jL5sA2eU9"}
	var site strings.Builder
	for _, h := range []string{secrets[0], secrets[1], secrets[0], "hosts_left_out", "[h1, 'd1:22']", "[]", "[h1, 'd1:22']", "[h2, 'd2:22']"} {
		fmt.Fprintf(&site, "- hosts: %s\n  tasks:\n    - lineinfile: {path: /etc/a, line: x, create: true}\n", h)
	}
	dir := writeRole(t, map[string]string{"site.yml": site.String(), "hosts.ini": "[other]\nx ansible_host=10.0.0.1\n"})
	inv, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
	if err != nil {
		t.Fatal(err)
	}
	for mode, opts := range map[string]Options{"plain": {}, "inventory": {Inventory: inv}} {
		t.Run(mode, func(t *testing.T) {
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range secrets {
				leaks(t, res, s)
				if strings.Contains(shown(res), s[4:12]) {
					t.Errorf("output shows %q", s[4:12])
				}
			}
			want := map[string]string{
				"hosts_left_out_hosts": "hosts_left_out", "hosts_left_out_2_hosts": "hosts_left_out", "hosts_left_out_3_hosts": "hosts_left_out",
				"unnamed_hosts": "", "unnamed_2_hosts": "", "unnamed_3_hosts": "",
			}
			if got := hostsVarsOf(t, res.HCL); !maps.Equal(got, want) {
				t.Errorf("hosts variables %v, want %v\n%s", got, want, res.HCL)
			}
			// By play, in order: a repeated pattern reads its first play's.
			var reads []string
			for _, l := range strings.Split(string(res.HCL), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(l), "hosts = var."); ok {
					reads = append(reads, v)
				}
			}
			if w := []string{"hosts_left_out_hosts", "hosts_left_out_2_hosts", "hosts_left_out_hosts", "hosts_left_out_3_hosts", "unnamed_hosts", "unnamed_2_hosts", "unnamed_hosts", "unnamed_3_hosts"}; !slices.Equal(reads, w) {
				t.Errorf("plays read %v, want %v\n%s", reads, w, res.HCL)
			}
		})
	}
	// A hidden pattern isn't the inventory's group called hosts_left_out.
	dir = writeRole(t, map[string]string{
		"site.yml":  "- hosts: " + secrets[0] + "\n  tasks:\n    - lineinfile: {path: /etc/a, line: x, create: true}\n",
		"hosts.ini": "[hosts_left_out]\nreal1 ansible_host=10.0.0.9\n",
	})
	if inv, err = ReadInventory(filepath.Join(dir, "hosts.ini")); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if r := reasons(res); strings.Contains(string(res.HCL), "10.0.0.9") || strings.Contains(r, "inventory addresses") {
		t.Errorf("a hidden pattern took the group hosts_left_out's hosts: %q\n%s", r, res.HCL)
	}
}
