// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"

	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/conn3x/lint"
	"github.com/opentofu/opentofu/internal/conn3x/termsafe"
	conn3xversion "github.com/opentofu/opentofu/internal/conn3x/version"
)

func lintCommand() command.Command {
	var dirs []string
	var asJSON bool
	var asSARIF bool
	cmd := command.Command{
		Name:  "lint",
		Short: "Check circuits for what the circuit grader marks down",
		Long: `Reads the .hcl, .tf and .sh files in each directory (the current one by default), leaving out examples/ and test/ unless the circuit's own code calls a module there, and reports one line per finding:

  main.circuit.hcl:12:7: C3X001 download-checksum: download step has no sha256, ...

Rules:
  C3X001 download-checksum  a download step, or a windows_package with a url, without sha256
  C3X002 image-digest       a container image with a tag and no digest
  C3X003 listen-all         a default or literal that listens on every address
  C3X004 privileged-shell   shell that's wrong wherever it runs as root, such as curl | sh
  C3X101 command-guard      a command step with no creates, removes, unless or triggers (a warning)
  C3X102 module-connection  a module you call that names its own hosts, or sets a host, key or password file in an ssh block (a warning)
  C3X103 command-systemctl  a command step that runs systemctl restart, reload, start, stop, daemon-reload or enable --now, which fails if systemd re-executes mid-apply; use service or service_action (a warning)
  C3X900 ignore             an ignore with no reason, or one that matches nothing

C3X001 to C3X004 are the circuit grader's checks of a circuit's own code, with the same patterns, so a circuit that lints clean passes them.

A circuit you add with a module block is code you run: its ssh block and its data sources connect when you plan. C3X102 reads the modules your configuration calls, the ones conn3x init fetched included, and reports connection settings they give themselves instead of taking from you. Read a shared circuit before you use it, and pin its ref to a commit, since a tag can be moved.

To keep a finding you've looked at, say why on its line or the line above:

  # conn3x-lint:ignore C3X003 the caller sets listen_address; this is the documented default

Exits 1 when any finding is an error, and 0 otherwise.`,
		GroupID: command.OtherCommandGroup.ID,
	}
	cmd.CommandLine.VariadicArg(&dirs, "DIR")
	cmd.CommandLine.BoolVar(&asJSON, "json", false, "Print the findings as a JSON array.")
	cmd.CommandLine.BoolVar(&asSARIF, "sarif", false, "Print findings as a SARIF 2.1.0 log.")
	cmd.UsageOverride.Usage = "conn3x [global options] lint [-json | -sarif] [DIR ...]"
	cmd.Run = func(command.Meta) int {
		return runLint(dirs, asJSON, asSARIF, stdout, os.Stderr)
	}
	return cmd
}

func runLint(dirs []string, asJSON, asSARIF bool, stdout, stderr io.Writer) int {
	if asJSON && asSARIF {
		fmt.Fprintln(stderr, "Error: -json and -sarif cannot be used together")
		return 1
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	var workingDir string
	if asSARIF {
		var err error
		workingDir, err = os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", termsafe.Escape(err.Error()))
			return 1
		}
	}
	var all []lint.Finding
	for _, d := range dirs {
		found, err := lint.Dir(d)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", termsafe.Escape(err.Error()))
			return 1
		}
		if asSARIF {
			for i := range found {
				path := found[i].File
				if !filepath.IsAbs(path) {
					path = filepath.Join(workingDir, path)
				}
				rel, err := filepath.Rel(workingDir, path)
				if err != nil {
					fmt.Fprintf(stderr, "Error: %s\n", termsafe.Escape(err.Error()))
					return 1
				}
				found[i].File = (&url.URL{Path: filepath.ToSlash(rel)}).EscapedPath()
			}
		}
		all = append(all, found...)
	}
	switch {
	case asJSON:
		if all == nil {
			all = []lint.Finding{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(all); err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
	case asSARIF:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sarifOutput(all)); err != nil {
			fmt.Fprintf(stderr, "Error: %s\n", err)
			return 1
		}
	default:
		for _, f := range all {
			// A finding quotes the circuit's own text.
			fmt.Fprintln(stdout, termsafe.Escape(f.String()))
		}
	}
	if lint.Failed(all) {
		return 1
	}
	return 0
}

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool    `json:"tool"`
	Results []sarifIssue `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	HelpURI              string                 `json:"helpUri"`
	DefaultConfiguration sarifRuleConfiguration `json:"defaultConfiguration"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifIssue struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

var sarifRuleDescriptions = map[string]string{
	"C3X001": "a download step, or a windows_package with a url, without sha256",
	"C3X002": "a container image with a tag and no digest",
	"C3X003": "a default or literal that listens on every address",
	"C3X004": "shell that's wrong wherever it runs as root, such as curl | sh",
	"C3X101": "a command step with no creates, removes, unless or triggers (a warning)",
	"C3X102": "a module you call that names its own hosts, or sets a host, key or password file in an ssh block (a warning)",
	"C3X103": "a command step that runs systemctl restart, reload, start, stop, daemon-reload or enable --now, which fails if systemd re-executes mid-apply; use service or service_action (a warning)",
	"C3X900": "an ignore with no reason, or one that matches nothing",
}

func sarifOutput(findings []lint.Finding) sarifLog {
	ruleIDs := make([]string, 0, len(lint.Rules))
	for id := range lint.Rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rule := lint.Rules[id]
		rules = append(rules, sarifRule{
			ID:               rule.ID,
			Name:             rule.Name,
			ShortDescription: sarifMessage{Text: sarifRuleDescriptions[id]},
			HelpURI:          "https://docs.conn3x.org/reference/cli/lint",
			DefaultConfiguration: sarifRuleConfiguration{
				Level: string(rule.Severity),
			},
		})
	}

	results := make([]sarifIssue, 0, len(findings))
	for _, finding := range findings {
		results = append(results, sarifIssue{
			RuleID:  finding.Rule.ID,
			Level:   string(finding.Rule.Severity),
			Message: sarifMessage{Text: finding.Message},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: finding.File},
					Region: sarifRegion{
						StartLine:   finding.Line,
						StartColumn: finding.Column,
					},
				},
			}},
		})
	}

	return sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "conn3x lint",
				Version:        conn3xversion.Version,
				InformationURI: "https://docs.conn3x.org/reference/cli/lint",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
}
