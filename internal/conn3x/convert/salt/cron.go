// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/schedule"
)

// What cron.present is read from in Salt 3008.6's salt/states/cron.py.
// Any other argument stays for review.
var cronArgs = set("user", "minute", "hour", "daymonth", "month", "dayweek", "comment", "commented", "identifier", "special")

var cronNumber = regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)

// cronField reads one time field as set_job in salt/modules/cron.py
// writes it: str() of the value, lowercased, * when unset.
func cronField(d *decl, k string) (string, string) {
	n := d.get(k)
	if null(n) {
		return "*", ""
	}
	v, ok := text1(n)
	if !ok && n.Kind == yaml.ScalarNode && n.Tag == "!!int" && cronNumber.MatchString(n.Value) {
		v, ok = n.Value, true
	}
	v = strings.ToLower(v)
	switch {
	case !ok:
		return "", fmt.Sprintf("sets %s to %s, which isn't text or a whole number Salt's YAML reads as one; quote it", k, n.Value)
	case v == "random" || strings.Contains(v, ":"):
		// _get_cron_date_time picks the time when it first writes the line.
		return "", fmt.Sprintf("sets %s to %s, for which Salt picks a random time once, and a cron step needs the time itself", k, v)
	}
	return v, ""
}

// cronState makes cron.present a cron step, whose job lives in a file of
// its own in /etc/cron.d, and returns that file's name. Salt keeps the
// line in the user's crontab, under a comment holding its identifier.
func (t *tree) cronState(d *decl, s *step, name string) (string, string) {
	cmd := strings.TrimSpace(name) // present strips the name
	if convert.SecretValue.MatchString(cmd) {
		return "", "has a command that looks like it holds a secret, such as a password in a URL or an API token, and a cron step's command is in plans and state; have the command read the secret from a file on the host"
	}
	if strings.Contains(cmd, "%") {
		return "", "has a % in its command, which cron reads as a newline in the line Salt writes, and a cron step escapes it"
	}
	off, why := flag(d, "commented", false)
	switch {
	case why != "":
		return "", why
	case off:
		return "", "sets commented: True, which keeps the line there but disabled (#DISABLED#), and a cron step has no disabled job"
	}
	when := ""
	if n := d.get("special"); !null(n) {
		// present passes only special on, so the time fields don't count.
		v, ok := text1(n)
		if !ok {
			return "", "sets special to something Salt's YAML doesn't read as text; quote it"
		}
		when = v
	} else {
		var fields []string
		for _, k := range []string{"minute", "hour", "daymonth", "month", "dayweek"} {
			v, why := cronField(d, k)
			if why != "" {
				return "", why
			}
			fields = append(fields, v)
		}
		when = strings.Join(fields, " ")
	}
	user := "root"
	if n := d.get("user"); !null(n) {
		v, ok := text1(n)
		if !ok {
			return "", "sets user to something Salt's YAML doesn't read as text; quote it"
		}
		user = v
	}
	// identifier: False, the default, is the command.
	id, label := "", d.id
	if n := d.get("identifier"); !null(n) {
		if b, ok := boolOf(n); !ok || b {
			v, ok := text1(n)
			if !ok {
				return "", "sets identifier to something Salt's YAML doesn't read as text; quote it"
			}
			id, label = v, v
		}
	}
	job := schedule.Cron{Name: convert.Slug(label), Schedule: when, User: user, Command: cmd}
	if err := job.Validate(); err != nil {
		return "", "can't be a cron step: " + err.Error()
	}
	if t.cronFiles[job.Name] {
		return "", fmt.Sprintf("would keep its job in /etc/cron.d/%s, which another cron state's step already writes; give one an identifier", job.Name)
	}
	t.cronFiles[job.Name] = true
	// 0600: the job came from the user's crontab, which only that user and
	// root can read, so the command stays as private in /etc/cron.d.
	s.attrs = append(s.attrs, [2]any{"schedule", when}, [2]any{"command", cmd}, [2]any{"mode", "0600"})
	if user != "root" {
		s.attrs = append(s.attrs, [2]any{"user", user})
	}
	marker := "the line Salt marked with SALT_CRON_IDENTIFIER and this command"
	if id != "" {
		marker = fmt.Sprintf("the line under the comment ending SALT_CRON_IDENTIFIER:%s", id)
	}
	s.notes = append(s.notes, fmt.Sprintf("Conn3x keeps the job in %s, 0600, with PATH set to the usual system directories, rather than %s's crontab. Delete %s from %s's crontab, or it runs twice.", job.Path(), user, marker, user))
	if n := d.get("comment"); !null(n) {
		if _, ok := text1(n); !ok {
			return "", "sets comment to something Salt's YAML doesn't read as text; quote it"
		}
		s.notes = append(s.notes, "comment dropped: Salt writes it above the line, and a cron step's file has no comment.")
	}
	return job.Name, ""
}
