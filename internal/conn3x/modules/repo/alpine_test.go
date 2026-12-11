// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package repo

import (
	"context"
	"errors"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
)

// Alpine's repositories are lines in a file, and Arch Linux's sections of
// pacman.conf, so every entry point refuses them before anything runs,
// rather than writing Debian's files there.
func TestAlpineRefused(t *testing.T) {
	ctx := context.Background()
	r := Repo{Name: "extra", URL: "https://example.com/alpine", Key: "key"}
	for family, want := range map[pkg.Family]error{pkg.APK: errAlpine, pkg.Pacman: errArch} {
		if r.Files(family) != nil {
			t.Errorf("Files on %s", family)
		}
		if _, err := InSync(ctx, nil, family, r); !errors.Is(err, want) {
			t.Errorf("InSync on %s: %v", family, err)
		}
		if err := Apply(ctx, nil, family, r); !errors.Is(err, want) {
			t.Errorf("Apply on %s: %v", family, err)
		}
		if err := Delete(ctx, nil, family, r); !errors.Is(err, want) {
			t.Errorf("Delete on %s: %v", family, err)
		}
		if _, _, err := ReadSources(ctx, nil, family); !errors.Is(err, want) {
			t.Errorf("ReadSources on %s: %v", family, err)
		}
		if err := Disable(ctx, nil, family, []string{"x"}); !errors.Is(err, want) {
			t.Errorf("Disable on %s: %v", family, err)
		}
	}
}
