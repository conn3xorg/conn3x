// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/conn3x/lint"
	"github.com/opentofu/opentofu/internal/conn3x/version"
)

func TestLintExitCodesAndJSON(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Only a warning: exit 0.
	write("main.circuit.hcl", "circuit \"c\" {\n  step \"s\" {\n    command {\n      command = \"app bootstrap\"\n    }\n  }\n}\n")
	var out, errOut bytes.Buffer
	if code := runLint([]string{dir}, false, false, &out, &errOut); code != 0 || !strings.Contains(out.String(), "C3X101 command-guard") {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errOut.String())
	}
	// An error too: exit 1, and -json lists both.
	write("variables.tf", "variable \"a\" {\n  default = \"0.0.0.0\"\n}\n")
	out.Reset()
	if code := runLint([]string{dir}, true, false, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, out %q", code, out.String())
	}
	var findings []struct {
		Rule struct{ ID string }
		Line int
	}
	if err := json.Unmarshal(out.Bytes(), &findings); err != nil || len(findings) != 2 {
		t.Fatalf("json %q: %v", out.String(), err)
	}
	// Nothing found: an empty JSON array, and exit 0.
	clean := t.TempDir()
	out.Reset()
	if code := runLint([]string{clean}, true, false, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("exit %d, out %q", code, out.String())
	}
	// No directory is the current one.
	t.Chdir(clean)
	out.Reset()
	if code := runLint(nil, true, false, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("no dir: exit %d, out %q", code, out.String())
	}
	// A directory that isn't there is an error.
	if code := runLint([]string{filepath.Join(clean, "missing")}, false, false, &out, &errOut); code != 1 || !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Fatalf("missing dir: exit %d, err %q", code, errOut.String())
	}
}

func TestLintSARIFOutput(t *testing.T) {
	workingDir := t.TempDir()
	dir := filepath.Join(workingDir, "linted")
	subdir := filepath.Join(dir, "sub dir")
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workingDir)
	src := `circuit "c" {
  step "s" {
    download {
      url = "https://example.test/archive.tar.gz"
    }
    command {
      command = "app bootstrap"
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(subdir, "main.circuit.hcl"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := runLint([]string{"linted"}, false, true, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, err %q", code, errOut.String())
	}
	var textOut bytes.Buffer
	if code := runLint([]string{"linted"}, false, false, &textOut, &errOut); code != 1 {
		t.Fatalf("text exit %d, err %q", code, errOut.String())
	}
	textPath := filepath.Join("linted", "sub dir", "main.circuit.hcl")
	for _, want := range []string{
		textPath + ":3:5: C3X001 download-checksum:",
		textPath + ":6:5: C3X101 command-guard:",
	} {
		if !strings.Contains(textOut.String(), want) {
			t.Errorf("text output %q does not contain %q", textOut.String(), want)
		}
	}

	var got struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name           string `json:"name"`
					Version        string `json:"version"`
					InformationURI string `json:"informationUri"`
					Rules          []struct {
						ID               string `json:"id"`
						Name             string `json:"name"`
						HelpURI          string `json:"helpUri"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						DefaultConfiguration struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid SARIF JSON %q: %v", out.String(), err)
	}
	if got.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || got.Version != "2.1.0" || len(got.Runs) != 1 {
		t.Fatalf("SARIF envelope: schema %q, version %q, runs %d", got.Schema, got.Version, len(got.Runs))
	}

	driver := got.Runs[0].Tool.Driver
	if driver.Name != "conn3x lint" || driver.Version != version.Version || driver.InformationURI != "https://docs.conn3x.org/reference/cli/lint" {
		t.Fatalf("driver: %+v", driver)
	}
	wantRules := map[string]struct {
		name, level, description string
	}{
		"C3X001": {"download-checksum", "error", "a download step, or a windows_package with a url, without sha256"},
		"C3X002": {"image-digest", "error", "a container image with a tag and no digest"},
		"C3X003": {"listen-all", "error", "a default or literal that listens on every address"},
		"C3X004": {"privileged-shell", "error", "shell that's wrong wherever it runs as root, such as curl | sh"},
		"C3X101": {"command-guard", "warning", "a command step with no creates, removes, unless or triggers (a warning)"},
		"C3X102": {"module-connection", "warning", "a module you call that names its own hosts, or sets a host, key or password file in an ssh block (a warning)"},
		"C3X103": {"command-systemctl", "warning", "a command step that runs systemctl restart, reload, start, stop, daemon-reload or enable --now, which fails if systemd re-executes mid-apply; use service or service_action (a warning)"},
		"C3X900": {"ignore", "error", "an ignore with no reason, or one that matches nothing"},
	}
	if len(driver.Rules) != len(wantRules) {
		t.Fatalf("got %d rules, want %d", len(driver.Rules), len(wantRules))
	}
	for _, rule := range driver.Rules {
		want, ok := wantRules[rule.ID]
		if !ok || rule.Name != want.name || rule.DefaultConfiguration.Level != want.level ||
			rule.ShortDescription.Text != want.description || rule.HelpURI != "https://docs.conn3x.org/reference/cli/lint" {
			t.Errorf("unexpected rule metadata: %+v", rule)
		}
	}

	if len(got.Runs[0].Results) != 2 {
		t.Fatalf("got %d results, want 2", len(got.Runs[0].Results))
	}
	wantResults := map[string]struct {
		level, message string
		line, column   int
	}{
		"C3X001": {"error", "download step has no sha256, so a changed or tampered file installs anyway", 3, 5},
		"C3X101": {"warning", `command in step "s" has no creates, removes, unless or triggers, so it ran once and no plan can tell if its work is undone; add a guard that checks it`, 6, 5},
	}
	for _, result := range got.Runs[0].Results {
		want, ok := wantResults[result.RuleID]
		if !ok || result.Level != want.level || result.Message.Text != want.message {
			t.Errorf("unexpected result: %+v", result)
			continue
		}
		if len(result.Locations) != 1 {
			t.Errorf("got %d locations for %s, want 1", len(result.Locations), result.RuleID)
			continue
		}
		location := result.Locations[0].PhysicalLocation
		if location.ArtifactLocation.URI != "linted/sub%20dir/main.circuit.hcl" ||
			location.Region.StartLine != want.line ||
			location.Region.StartColumn != want.column {
			t.Errorf("wrong location for %s: %+v", result.RuleID, location)
		}
	}
}

func TestLintSARIFRuleDescriptions(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runLint([]string{t.TempDir()}, false, true, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, output %q, err %q", code, out.String(), errOut.String())
	}
	var got struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					InformationURI string `json:"informationUri"`
					Rules          []struct {
						ID               string `json:"id"`
						HelpURI          string `json:"helpUri"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid SARIF JSON %q: %v", out.String(), err)
	}
	if len(got.Runs) != 1 {
		t.Fatalf("got %d SARIF runs, want 1", len(got.Runs))
	}
	driver := got.Runs[0].Tool.Driver
	const docsURL = "https://docs.conn3x.org/reference/cli/lint"
	if driver.InformationURI != docsURL {
		t.Fatalf("driver information URI %q", driver.InformationURI)
	}

	ruleIDs := make(map[string]bool, len(driver.Rules))
	for _, rule := range driver.Rules {
		ruleIDs[rule.ID] = true
		if strings.TrimSpace(rule.ShortDescription.Text) == "" {
			t.Errorf("SARIF rule %s has an empty description", rule.ID)
		}
		if rule.HelpURI != docsURL {
			t.Errorf("SARIF rule %s has help URI %q", rule.ID, rule.HelpURI)
		}
	}
	for id := range lint.Rules {
		if !ruleIDs[id] {
			t.Errorf("SARIF output is missing rule %s", id)
		}
	}
}

func TestLintSARIFEmptyResultsAndFlag(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	oldStdout := stdout
	stdout = &out
	t.Cleanup(func() { stdout = oldStdout })

	cmd := lintCommand()
	cmd.CommandLine.ParseLegacy([]string{"-sarif", dir})
	if code := cmd.Run(command.Meta{}); code != 0 {
		t.Fatalf("exit %d, output %q", code, out.String())
	}

	var got struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid SARIF JSON %q: %v", out.String(), err)
	}
	if got.Version != "2.1.0" || len(got.Runs) != 1 || got.Runs[0].Results == nil || len(got.Runs[0].Results) != 0 {
		t.Fatalf("unexpected empty SARIF output: %+v", got)
	}
}

func TestLintOutputFlagsAreMutuallyExclusive(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runLint(nil, true, true, &out, &errOut); code != 1 ||
		out.Len() != 0 || !strings.Contains(errOut.String(), "-json and -sarif") {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errOut.String())
	}
}
