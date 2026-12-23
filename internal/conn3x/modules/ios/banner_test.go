// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ios

import (
	"slices"
	"strings"
	"testing"
)

// The two shapes IOS prints, with ^C as the delimiter whatever was typed.
// Still to check against a lab device (#1179).
const banners = `hostname r1
banner exec ^CWelcome^C
banner login ^C
Authorised access only.
Disconnect now if you are not authorised.
^C
banner motd ^C
Maintenance Sunday 02:00
^C
!
line vty 0 4
`

func TestReadBanner(t *testing.T) {
	for typ, want := range map[string]string{
		"exec":  "Welcome",
		"login": "Authorised access only.\nDisconnect now if you are not authorised.",
		"motd":  "Maintenance Sunday 02:00",
	} {
		if got, ok := readBanner(banners, typ); !ok || got != want {
			t.Errorf("%s: %q, %v; want %q", typ, got, ok, want)
		}
	}
	if _, ok := readBanner("hostname r1\n", "login"); ok {
		t.Error("found a banner that isn't there")
	}
	if _, ok := readBanner("banner login ^C\nnever closed\n", "login"); ok {
		t.Error("an unclosed banner read as there")
	}
}

func TestBannerCommands(t *testing.T) {
	b := Banner{Type: "login", Text: "Authorised access only.\nDisconnect now if you are not authorised.\n"}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	if !b.InSync(banners) || b.Commands(banners) != nil {
		t.Error("the same text, with a trailing line break, isn't in sync")
	}
	b.Text = "Line one\nLine two"
	want := []string{"banner login @\nLine one\nLine two\n@"}
	if got := b.Commands(banners); !slices.Equal(got, want) {
		t.Errorf("Commands = %q, want %q", got, want)
	}
	// A delimiter the text doesn't hold.
	b.Text = "mail admin@example.com"
	if got := b.Commands(""); len(got) != 1 || !strings.HasPrefix(got[0], "banner login #\n") || !strings.HasSuffix(got[0], "\n#") {
		t.Errorf("Commands = %q, want # as the delimiter", got)
	}
	if got := b.RemoveCommands(banners); !slices.Equal(got, []string{"no banner login"}) {
		t.Errorf("RemoveCommands = %q", got)
	}
	if got := (Banner{Type: "login"}).RemoveCommands("hostname r1\n"); got != nil {
		t.Errorf("RemoveCommands with no banner = %q", got)
	}
}

func TestBannerValidate(t *testing.T) {
	for _, bad := range []Banner{
		{Type: "incoming", Text: "x"},
		{Type: "motd", Text: "\n\n"},
		{Type: "motd", Text: "a\x07bell"},
		{Type: "motd", Text: "ok\n% not a banner line"},
		{Type: "motd", Text: "ok\nERROR: not a banner line"},
		{Type: "motd", Text: "@#%~|^"},
	} {
		if bad.Validate() == nil {
			t.Errorf("%q validated", bad)
		}
	}
}
