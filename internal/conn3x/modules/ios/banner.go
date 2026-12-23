// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"errors"
	"fmt"
	"strings"
)

// Banner is one banner, such as the login warning: its type and its text,
// which may run over several lines.
type Banner struct {
	Type, Text string
}

// BannerTypes are the banners Banner sets.
var BannerTypes = []string{"login", "motd", "exec"}

// bannerDelims are tried in order for one the text doesn't hold. "@" first,
// as Ansible's ios_banner sends it.
const bannerDelims = "@#%~|^"

// Validate checks a Banner before anything reaches the device.
func (b Banner) Validate() error {
	ok := false
	for _, t := range BannerTypes {
		ok = ok || b.Type == t
	}
	if !ok {
		return fmt.Errorf("type must be one of %s, not %q", strings.Join(BannerTypes, ", "), b.Type)
	}
	text := strings.Trim(b.Text, "\n")
	if text == "" {
		return errors.New("text must not be empty; remove the step with on_remove = \"delete\" to take the banner off")
	}
	for _, l := range strings.Split(text, "\n") {
		for _, r := range l {
			if r < ' ' && r != '\t' || r == 0x7f {
				return fmt.Errorf("text holds a control character (%q); a banner takes printable text and line breaks", r)
			}
		}
		// IOS echoes each line as it's typed, and a line starting with %
		// would read as IOS refusing something.
		if strings.HasPrefix(strings.TrimSpace(l), "%") {
			return fmt.Errorf("a banner line can't start with %%, since IOS's own refusals do: %q", l)
		}
		if strings.HasPrefix(l, "ERROR:") {
			return fmt.Errorf("a banner line can't start with ERROR:, since some of IOS's refusals do: %q", l)
		}
	}
	if b.delim() == 0 {
		return fmt.Errorf("text holds every delimiter IOS could end it with (%s); drop one of them", bannerDelims)
	}
	return nil
}

// delim is the first delimiter the text doesn't hold, or 0.
func (b Banner) delim() byte {
	for i := range len(bannerDelims) {
		if !strings.ContainsRune(b.Text, rune(bannerDelims[i])) {
			return bannerDelims[i]
		}
	}
	return 0
}

// want is the text as it's compared: a leading or trailing line break isn't
// part of it, as Ansible's ios_banner ignores a trailing one.
func (b Banner) want() string { return strings.Trim(b.Text, "\n") }

// readBanner finds banner t in show running-config's text. IOS prints the
// delimiter as ^C: "banner motd ^CText^C" on one line, or "banner motd ^C",
// the lines, then "^C" on a line of its own.
func readBanner(config, t string) (string, bool) {
	start := "banner " + t + " ^C"
	i := strings.Index("\n"+config, "\n"+start)
	if i < 0 {
		return "", false
	}
	text, _, closed := strings.Cut(config[i+len(start):], "^C")
	if !closed {
		return "", false
	}
	return strings.Trim(strings.ReplaceAll(text, "\r", ""), "\n"), true
}

// InSync reports whether the device has this banner with this text.
func (b Banner) InSync(config string) bool {
	got, ok := readBanner(config, b.Type)
	return ok && got == b.want()
}

// Commands set the banner, or nil when it's in sync. The banner goes in as
// one command: the type and a delimiter, the text, then the delimiter on a
// line of its own, so no line of the text is taken as a command.
func (b Banner) Commands(config string) []string {
	if b.InSync(config) {
		return nil
	}
	d := string(b.delim())
	return []string{"banner " + b.Type + " " + d + "\n" + b.want() + "\n" + d}
}

// RemoveCommands take the banner off, for on_remove = "delete".
func (b Banner) RemoveCommands(config string) []string {
	if _, ok := readBanner(config, b.Type); !ok {
		return nil
	}
	return []string{"no banner " + b.Type}
}
