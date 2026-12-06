// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// diskpart runs a diskpart script. The runners have no Hyper-V cmdlets, so
// New-VHD isn't there; diskpart makes and attaches a VHD on every image.
const diskpart = `param($A)
$s = Join-Path $env:TEMP ('conn3x-diskpart-' + [guid]::NewGuid() + '.txt')
Set-Content -LiteralPath $s -Value $A.lines -Encoding ASCII
try {
  $o = diskpart.exe /s $s
  if ($LASTEXITCODE) { throw "diskpart exited with ${LASTEXITCODE}: $($o -join ' ')" }
} finally { Remove-Item -LiteralPath $s -Force }`

// A 1 GB VHD stands in for a new data disk: the step formats it as R: by its
// unique ID, the label is changed by hand, seen as drift and set back. A
// second step pointed at the system disk is refused. The VHD is detached and
// deleted however the test ends.
func TestVolumeFlow(t *testing.T) {
	const letter = "R"
	f := newFlow(t)
	c := connect(t)
	if strings.TrimSpace(run(t, c, `param($A) [bool](Get-Volume -DriveLetter $A.l -ErrorAction SilentlyContinue)`, map[string]any{"l": letter}).Text) == "True" {
		t.Skipf("%s: is already in use on this runner", letter)
	}
	vhd := tempDir(t, c) + `\data.vhdx`
	// Registered after tempDir's, so it runs first: detach, then delete.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		lines := []string{fmt.Sprintf(`select vdisk file="%s"`, vhd), "detach vdisk"}
		script := "param($A)\nif (-not (Test-Path -LiteralPath $A.vhd)) { return }\n" + strings.TrimPrefix(diskpart, "param($A)\n") + "\nRemove-Item -LiteralPath $A.vhd -Force"
		if _, err := ps.User(ctx, c, script, map[string]any{"lines": lines, "vhd": vhd}, 2*time.Minute); err != nil {
			t.Errorf("detaching %s: %v", vhd, err)
		}
	})
	run(t, c, diskpart, map[string]any{"lines": []string{
		fmt.Sprintf(`create vdisk file="%s" maximum=1024 type=expandable`, vhd),
		fmt.Sprintf(`select vdisk file="%s"`, vhd),
		"attach vdisk",
	}})
	id := strings.TrimSpace(run(t, c, `param($A) (Get-DiskImage -ImagePath $A.vhd | Get-Disk).UniqueId`, map[string]any{"vhd": vhd}).Text)
	if id == "" {
		t.Fatal("the attached VHD reports no unique ID")
	}
	step := fmt.Sprintf(`step "data" {
    windows_volume {
      disk_unique_id = %q
      drive_letter   = %q
      label          = "Conn3xData"
    }
  }`, id, letter)
	f.cycle(step, func() {
		run(t, c, `param($A) Set-Volume -DriveLetter $A.l -NewFileSystemLabel 'Changed'`, map[string]any{"l": letter})
	})
	got := strings.TrimSpace(run(t, c, `param($A) $v = Get-Volume -DriveLetter $A.l; "$($v.FileSystem)|$($v.FileSystemLabel)|$(($v | Get-Partition | Get-Disk).UniqueId)"`, map[string]any{"l": letter}).Text)
	if got != "NTFS|Conn3xData|"+id {
		t.Errorf("%s: after the last apply: %s", letter, got)
	}

	// The system disk is refused, and nothing on it changes.
	sys := strings.TrimSpace(run(t, c, `(Get-Disk | Where-Object IsSystem | Select-Object -First 1).Number`, nil).Text)
	before := run(t, c, `Get-Partition -DiskNumber (Get-Disk | Where-Object IsSystem | Select-Object -First 1).Number | ForEach-Object { "$($_.PartitionNumber) $($_.DriveLetter) $($_.Size)" }`, nil).Text
	f.write(step + fmt.Sprintf(`

  step "os" {
    windows_volume {
      disk_number  = %s
      drive_letter = "S"
    }
  }`, sys))
	if out := f.expect(1, "apply", "-auto-approve"); !strings.Contains(out, "is the system disk. Conn3x won't partition or format it") {
		t.Errorf("the system disk wasn't refused:\n%s", out)
	}
	after := run(t, c, `Get-Partition -DiskNumber (Get-Disk | Where-Object IsSystem | Select-Object -First 1).Number | ForEach-Object { "$($_.PartitionNumber) $($_.DriveLetter) $($_.Size)" }`, nil).Text
	if before != after {
		t.Errorf("the system disk changed:\n%s\n%s", before, after)
	}
}
