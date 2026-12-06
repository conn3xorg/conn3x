// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/importid"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

func importCircuit(step string) string {
	return `circuit "web" {
  hosts = { web1 = "203.0.113.10", web2 = { address = "203.0.113.11", port = 2222 } }
  ssh {
    user = "root"
  }
  ` + step + `
}`
}

var importFuncs = map[string]function.Function{"jsonencode": stdlib.JSONEncodeFunc, "try": tryfunc.TryFunc}

// importID evaluates an import's ID for one instance, as OpenTofu would.
func importIDFor(t *testing.T, imp *Import, key string, value cty.Value) string {
	t.Helper()
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal(key), "value": value})},
		Functions: importFuncs,
	}
	v, diags := imp.ID.Value(ctx)
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	return v.AsString()
}

func TestStepImportLowersToAnImportBlock(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "motd" {
    import = true
    file {
      path    = "/etc/motd"
      content = "hi"
      owner   = "root"
    }
  }`)})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if len(mod.Import) != 1 {
		t.Fatalf("got %d imports", len(mod.Import))
	}
	imp := mod.Import[0]
	if got := imp.StaticTo.String(); got != "conn3x_file.web__motd" {
		t.Fatalf("StaticTo = %s", got)
	}
	if got := imp.Provider.String(); got != "terraform.io/builtin/conn3x" {
		t.Fatalf("provider = %s", got)
	}
	if imp.ForEach != mod.ManagedResources["conn3x_file.web__motd"].ForEach {
		t.Fatal("import = true should repeat over the step's own for_each")
	}
	got := importIDFor(t, imp, "web2", cty.ObjectVal(map[string]cty.Value{"address": cty.StringVal("203.0.113.11"), "port": cty.NumberIntVal(2222)}))
	want := `{"args":{"owner":"root","path":"/etc/motd"},"key":"web2","ssh":{"host":"203.0.113.11","port":2222,"user":"root"},"v":1}`
	if got != want {
		t.Fatalf("ID =\n%s\nwant\n%s", got, want)
	}
}

// The modules added after the first eight lower the same way, with all of
// the step's arguments in the ID.
func TestStepImportSyncedModules(t *testing.T) {
	for typ, step := range map[string]string{
		"conn3x_authorized_key": `authorized_key {
      user = "deploy"
      key  = "ssh-ed25519 AAAA deploy"
    }`,
		"conn3x_cron": `cron {
      name     = "backup"
      schedule = "@daily"
      command  = "true"
    }`,
		"conn3x_timer": `timer {
      name        = "cleanup"
      on_calendar = "daily"
      command     = "true"
    }`,
		"conn3x_sysctl": `sysctl {
      name  = "vm.swappiness"
      value = "10"
    }`,
		"conn3x_mount": `mount {
      path   = "/mnt/scratch"
      src    = "tmpfs"
      fstype = "tmpfs"
    }`,
		"conn3x_hostname": `hostname {
      name = "web1"
    }`,
		"conn3x_timezone": `timezone {
      name = "UTC"
    }`,
		"conn3x_locale": `locale {
      name = "C.UTF-8"
    }`,
		"conn3x_firewalld": `firewalld {
      service = "http"
    }`,
		"conn3x_ufw_rule": `ufw {
      action = "allow"
      port   = "22/tcp"
    }`,
		"conn3x_selinux_boolean": `selinux_boolean {
      name  = "httpd_can_network_connect"
      value = true
    }`,
		"conn3x_selinux_fcontext": `selinux_fcontext {
      target = "/srv/www(/.*)?"
      setype = "httpd_sys_content_t"
    }`,
		"conn3x_repository": `repository {
      name = "example"
      url  = "https://repo.example.com/"
      key  = "k"
    }`,
		"conn3x_windows_file": `windows_file {
      path    = "C:/app/app.ini"
      content = "x"
    }`,
		"conn3x_windows_directory": `windows_directory {
      path = "C:/app"
    }`,
		"conn3x_windows_service": `windows_service {
      name       = "Spooler"
      start_mode = "manual"
    }`,
		"conn3x_windows_registry_value": `windows_registry_value {
      key  = "HKLM\\SOFTWARE\\App"
      name = "Mode"
      type = "string"
      data = "on"
    }`,
		"conn3x_windows_feature": `windows_feature {
      name = "Web-Server"
    }`,
		"conn3x_windows_user": `windows_user {
      name        = "svc"
      password_wo = "s3cret"
    }`,
		"conn3x_windows_group": `windows_group {
      name = "AppOps"
    }`,
		"conn3x_postgresql_database": `postgresql_database {
      name  = "app"
      owner = "app"
    }`,
		"conn3x_postgresql_role": `postgresql_role {
      name        = "app"
      password_wo = "s3cret"
    }`,
		"conn3x_mysql_database": `mysql_database {
      name = "app"
    }`,
		"conn3x_mysql_user": `mysql_user {
      name        = "app"
      host        = "%"
      password_wo = "s3cret"
    }`,
		"conn3x_windows_package": `windows_package {
      product_code = "{23170F69-40C1-2702-2501-000001000000}"
      source       = "C:/install/7z.msi"
      sha256       = "0000000000000000000000000000000000000000000000000000000000000000"
    }`,
		"conn3x_windows_firewall_rule": `windows_firewall_rule {
      name        = "web"
      protocol    = "tcp"
      local_ports = ["443"]
    }`,
		"conn3x_windows_scheduled_task": `windows_scheduled_task {
      name    = "cleanup"
      execute = "C:/tools/cleanup.exe"
      user    = "SYSTEM"
      trigger {
        type = "daily"
        at   = "2026-01-01T03:00:00"
      }
    }`,
		"conn3x_windows_iis_app_pool": `windows_iis_app_pool {
      name = "app"
    }`,
		"conn3x_windows_acl": `windows_acl {
      path = "C:/srv/app"
      entry {
        principal = "S-1-5-32-544"
        rights    = ["FullControl"]
      }
    }`,
		"conn3x_windows_dns_client": `windows_dns_client {
      servers = ["10.0.0.4"]
    }`,
		"conn3x_windows_ad_ou": `windows_ad_ou {
      name = "Servers"
    }`,
		"conn3x_windows_ad_group": `windows_ad_group {
      name    = "AppOps"
      members = ["alice"]
    }`,
		"conn3x_windows_ad_user": `windows_ad_user {
      name        = "alice"
      password_wo = "s3cret"
    }`,
		"conn3x_windows_iis_site": `windows_iis_site {
      name          = "app"
      physical_path = "C:/sites/app"
      app_pool      = "app"
      binding {
        port = 8080
      }
    }`,
		"conn3x_windows_ad_forest": `windows_ad_forest {
      domain_name           = "lab.example.com"
      safe_mode_password_wo = "s3cret"
    }`,
		"conn3x_windows_ad_domain": `windows_ad_domain {
      domain_name = "emea.lab.example.com"
      username    = "admin@lab.example.com"
    }`,
		"conn3x_windows_ad_domain_controller": `windows_ad_domain_controller {
      domain_name = "lab.example.com"
      username    = "LAB\\admin"
    }`,
		"conn3x_windows_domain_membership": `windows_domain_membership {
      domain   = "lab.example.com"
      username = "LAB\\joiner"
    }`,
		"conn3x_windows_environment": `windows_environment {
      name  = "JAVA_HOME"
      value = "C:\\jdk"
    }`,
		"conn3x_windows_path": `windows_path {
      element = "C:\\jdk\\bin"
    }`,
		"conn3x_windows_share": `windows_share {
      name = "Finance"
      path = "D:\\Shares\\Finance"
    }`,
		"conn3x_windows_certificate": `windows_certificate {
      path       = "C:\\certs\\ca.cer"
      store_name = "Root"
    }`,
		"conn3x_windows_dns_record": `windows_dns_record {
      zone   = "corp.example.com"
      name   = "www"
      type   = "A"
      values = ["192.0.2.10"]
    }`,
		"conn3x_windows_choco_package": `windows_choco_package {
      name = "git"
    }`,
		"conn3x_windows_optional_feature": `windows_optional_feature {
      name = "TelnetClient"
    }`,
		"conn3x_windows_hostname": `windows_hostname {
      name = "WEB01"
    }`,
		"conn3x_windows_timezone": `windows_timezone {
      name = "UTC"
    }`,
		"conn3x_windows_firewall_profile": `windows_firewall_profile {
      name    = "public"
      enabled = true
    }`,
		"conn3x_windows_user_right": `windows_user_right {
      name       = "SeServiceLogonRight"
      principals = [".\\svc_app"]
    }`,
		"conn3x_windows_audit_policy": `windows_audit_policy {
      subcategory = "Logon"
      failure     = true
    }`,
		"conn3x_windows_pagefile": `windows_pagefile {
      drive        = "D"
      initial_size = 4096
      maximum_size = 8192
    }`,
		"conn3x_windows_volume": `windows_volume {
      disk_unique_id = "60022480A1B2"
      drive_letter   = "D"
    }`,
		"conn3x_windows_security_policy": `windows_security_policy {
      section = "System Access"
      key     = "MinimumPasswordLength"
      value   = "14"
    }`,
	} {
		mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit("step \"s\" {\n    import = true\n    " + step + "\n  }")})
		if diags.HasErrors() {
			t.Fatalf("%s: %s", typ, diags.Error())
		}
		if len(mod.Import) != 1 || mod.Import[0].StaticTo.String() != typ+".web__s" {
			t.Fatalf("%s: imports %v", typ, mod.Import)
		}
	}
	mod, _ := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "s" {
    import = true
    authorized_key {
      user = "deploy"
      key  = "ssh-ed25519 AAAA deploy"
    }
  }`)})
	got := importIDFor(t, mod.Import[0], "web1", cty.StringVal("203.0.113.10"))
	if !strings.Contains(got, `"args":{"key":"ssh-ed25519 AAAA deploy","user":"deploy"}`) {
		t.Fatalf("ID = %s", got)
	}
	// A module's blocks go in as a list of objects, without unset attributes.
	mod, _ = loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "s" {
    import = true
    windows_iis_site {
      name          = "app"
      physical_path = "C:/sites/app"
      binding {
        port = 8080
      }
      binding {
        port        = 80
        host_header = "app.example.com"
      }
    }
  }`)})
	if got := importIDFor(t, mod.Import[0], "web1", cty.StringVal("203.0.113.10")); !strings.Contains(got, `"binding":[{"port":8080},{"host_header":"app.example.com","port":80}]`) {
		t.Fatalf("ID = %s", got)
	}
	// A write-only password must not reach the ID, which plans print.
	mod, _ = loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "s" {
    import = true
    windows_user {
      name        = "svc"
      password_wo = "s3cret"
    }
  }`)})
	if got := importIDFor(t, mod.Import[0], "web1", cty.StringVal("203.0.113.10")); strings.Contains(got, "s3cret") || !strings.Contains(got, `"args":{"name":"svc"}`) {
		t.Fatalf("ID = %s", got)
	}
}

// provider::conn3x::import_id builds the ID with importid.Build, for a root
// import block aimed at a step inside a module. It must match the lowering.
func TestImportIDFunctionMatchesTheLowering(t *testing.T) {
	for _, step := range []string{`step "motd" {
    import = true
    file {
      path    = "/etc/motd"
      content = "hi"
      owner   = "root"
    }
  }`, `step "motd" {
    import = true
    file {
      path       = "/etc/token"
      content_wo = "s3cret"
    }
  }`} {
		mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(step)})
		if diags.HasErrors() {
			t.Fatal(diags.Error())
		}
		lowered := importIDFor(t, mod.Import[0], "web2", cty.ObjectVal(map[string]cty.Value{"address": cty.StringVal("203.0.113.11"), "port": cty.NumberIntVal(2222)}))
		ssh := cty.ObjectVal(map[string]cty.Value{"host": cty.StringVal("203.0.113.11"), "port": cty.NumberIntVal(2222), "user": cty.StringVal("root")})
		args := map[string]cty.Value{"path": cty.StringVal("/etc/motd"), "content": cty.StringVal("hi"), "owner": cty.StringVal("root")}
		if strings.Contains(step, "content_wo") {
			args = map[string]cty.Value{"path": cty.StringVal("/etc/token"), "content_wo": cty.StringVal("s3cret")}
		}
		built, err := importid.Build("web2", ssh, cty.ObjectVal(args))
		if err != nil {
			t.Fatal(err)
		}
		if built != lowered {
			t.Errorf("import_id gives\n%s\nthe lowering\n%s", built, lowered)
		}
	}
}

func TestStepImportFalseImportsNothing(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "nginx" {
    import = false
    package {
      name = "nginx"
    }
  }`)})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if len(mod.Import) != 0 {
		t.Fatalf("got %d imports", len(mod.Import))
	}
}

func TestStepImportListPicksHosts(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "nginx" {
    import = ["web2"]
    package {
      name = "nginx"
    }
  }`)})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	v, diags := mod.Import[0].ForEach.Value(nil)
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if v.LengthInt() != 1 || !v.Type().HasAttribute("web2") {
		t.Fatalf("for_each = %#v, want web2 only", v)
	}
}

func TestStepImportListRejectsAnUnknownHost(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "nginx" {
    import = ["web3"]
    package {
      name = "nginx"
    }
  }`)})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	_, diags = mod.Import[0].ForEach.Value(nil)
	if !diags.HasErrors() || !strings.Contains(diags.Error(), `import names "web3", which isn't one of this step's hosts`) {
		t.Fatalf("diags = %v", diags)
	}
}

// In a looping step a host name stands for all its instances.
func TestStepImportListInLoopingStep(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "tools" {
    for_each = ["tree", "jq"]
    import   = ["web1"]
    package {
      name = item.value
    }
  }`)})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	v, diags := mod.Import[0].ForEach.Value(nil)
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if v.LengthInt() != 2 || !v.Type().HasAttribute("web1/tree") || !v.Type().HasAttribute("web1/jq") {
		t.Fatalf("for_each = %#v", v)
	}
	got := importIDFor(t, mod.Import[0], "web1/jq", v.GetAttr("web1/jq"))
	if !strings.Contains(got, `"args":{"name":"jq"}`) || !strings.Contains(got, `"host":"203.0.113.10"`) {
		t.Fatalf("ID = %s", got)
	}
}

// A write-only file's import says so and never carries the content.
func TestStepImportWriteOnly(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{
		"main.circuit.hcl": importCircuit(`step "token" {
    import = true
    template {
      source      = "token.tftpl"
      destination = "/etc/token"
      write_only  = true
    }
  }`),
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	got := importIDFor(t, mod.Import[0], "web1", cty.StringVal("203.0.113.10"))
	if !strings.Contains(got, `"write_only":true`) || strings.Contains(got, "content") || strings.Contains(got, "token.tftpl") {
		t.Fatalf("ID = %s", got)
	}
}

func TestStepImportUnsupportedModule(t *testing.T) {
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "run" {
    import = true
    command {
      command = "true"
    }
  }`)})
	if !diags.HasErrors() || !strings.Contains(diags.Error(), "import works on steps using") {
		t.Fatalf("diags = %v", diags)
	}
}

// A line step owns a line, not the file, so import says why it can't.
func TestStepImportLineRefused(t *testing.T) {
	for _, mod := range []string{"line", "windows_line"} {
		_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": importCircuit(`step "l" {
    import = true
    ` + mod + ` {
      path = "C:/app/app.ini"
      line = "level=info"
    }
  }`)})
		if !diags.HasErrors() || !strings.Contains(diags.Error(), "A "+mod+" step owns one line in a file") || !strings.Contains(diags.Error(), "Remove import") {
			t.Errorf("%s: diags = %v", mod, diags)
		}
	}
}
