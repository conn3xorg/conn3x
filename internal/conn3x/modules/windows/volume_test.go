// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const (
	dataDiskID = "60022480A1B2C3D4E5F6A7B8C9D0E1F2"
	ourPart    = "{11111111-2222-3333-4444-555555555555}"
)

// volumeJSON is what read_volume.ps1 answers, as Get-Disk, Get-Partition and
// Get-Volume show a disk, decoded the way ps.Read hands it over.
func volumeJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

const (
	// A new data disk, as Azure and AWS attach one: offline and RAW.
	rawOffline = `{"found":1,"disk":{"number":1,"unique_id":"` + dataDiskID + `","friendly_name":"Msft Virtual Disk","partition_style":"RAW","is_offline":true,"is_read_only":true,"partitions":0},
	  "partitions":[],"letter":{"used":false,"disk":-1,"partition":-1},"page_files":["C:\\pagefile.sys"]}`
	// The same disk after apply: GPT, the reserved partition, and D:.
	formatted = `{"found":1,"disk":{"number":1,"unique_id":"` + dataDiskID + `","friendly_name":"Msft Virtual Disk","partition_style":"GPT","partitions":2},
	  "partitions":[{"number":1,"gpt_type":"{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}","guid":"{aaaaaaaa-0000-0000-0000-000000000000}","access_paths":[]},
	    {"number":2,"drive_letter":"D","gpt_type":"{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}","guid":"` + ourPart + `","access_paths":["D:\\","\\\\?\\Volume{abc}\\"],"file_system":"NTFS","label":"Data"}],
	  "letter":{"used":true,"disk":1,"partition":2},"page_files":["C:\\pagefile.sys"]}`
	// The system disk.
	systemDisk = `{"found":1,"disk":{"number":0,"unique_id":"60022480FFFF","friendly_name":"Msft Virtual Disk","partition_style":"GPT","is_system":true,"is_boot":true,"partitions":4},
	  "partitions":[{"number":4,"drive_letter":"C","gpt_type":"{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}","guid":"{c}","access_paths":["C:\\"],"file_system":"NTFS","label":"Windows"}],
	  "letter":{"used":false,"disk":-1,"partition":-1},"page_files":["C:\\pagefile.sys"]}`
)

func readVolume(t *testing.T, answer string) ActualVolume {
	t.Helper()
	a, err := ReadVolume(context.Background(), &fake{answers: []map[string]any{ok(volumeJSON(t, answer))}}, dataVolume())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func dataVolume() Volume {
	label := "Data"
	return Volume{DiskUniqueID: dataDiskID, DriveLetter: "D", FileSystem: "NTFS", Label: &label}
}

func TestVolumeValidate(t *testing.T) {
	one := int64(1)
	label := strings.Repeat("x", 33)
	for _, v := range []Volume{
		dataVolume(),
		{DiskNumber: &one, DriveLetter: "r", FileSystem: "refs", AllocationUnitSize: 65536},
		{DiskNumber: &one, DriveLetter: "D", FileSystem: "NTFS", AllocationUnitSize: 2097152},
	} {
		if err := v.Validate(); err != nil {
			t.Errorf("%+v: %v", v, err)
		}
	}
	for want, v := range map[string]Volume{
		"set one of disk_number and disk_unique_id": {DriveLetter: "D", FileSystem: "NTFS"},
		"set one of":                          {DiskNumber: &one, DiskUniqueID: "x", DriveLetter: "D", FileSystem: "NTFS"},
		"one letter from D to Z":              {DiskNumber: &one, DriveLetter: "C", FileSystem: "NTFS"},
		`not "D:"`:                            {DiskNumber: &one, DriveLetter: "D:", FileSystem: "NTFS"},
		"NTFS or ReFS":                        {DiskNumber: &one, DriveLetter: "D", FileSystem: "exFAT"},
		"32 characters":                       {DiskNumber: &one, DriveLetter: "D", FileSystem: "NTFS", Label: &label},
		"for ReFS must be 4096 or 65536":      {DiskNumber: &one, DriveLetter: "D", FileSystem: "ReFS", AllocationUnitSize: 8192},
		"for NTFS must be a power of two":     {DiskNumber: &one, DriveLetter: "D", FileSystem: "NTFS", AllocationUnitSize: 3000},
		"disk_unique_id must be the UniqueId": {DiskUniqueID: "a\nb", DriveLetter: "D", FileSystem: "NTFS"},
	} {
		if err := v.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", v, err, want)
		}
	}
}

func TestReadVolumeParses(t *testing.T) {
	a := readVolume(t, formatted)
	if a.Found != 1 || a.Disk.UniqueID != dataDiskID || a.Disk.PartitionStyle != "GPT" || len(a.Partitions) != 2 {
		t.Fatalf("got %+v", a)
	}
	p := a.Partitions[1]
	if p.DriveLetter != "D" || p.FileSystem != "NTFS" || p.Label != "Data" || p.GUID != ourPart || len(p.mountFolders()) != 0 {
		t.Errorf("partition %+v", p)
	}
	if !a.LetterUsed || a.LetterDisk != 1 || a.LetterPartition != 2 || a.PageFiles[0] != `C:\pagefile.sys` {
		t.Errorf("letter and page files %+v", a)
	}
	raw := readVolume(t, rawOffline)
	if !raw.Disk.IsOffline || !raw.Disk.IsReadOnly || raw.Disk.PartitionStyle != "RAW" || raw.LetterUsed {
		t.Errorf("raw disk %+v", raw)
	}
	// What Windows can't read shows as RAW, which is no file system.
	other := readVolume(t, strings.Replace(formatted, `"file_system":"NTFS"`, `"file_system":"RAW"`, 1))
	if other.Partitions[1].FileSystem != "" {
		t.Errorf("RAW file system read as %q", other.Partitions[1].FileSystem)
	}
	// The read sends the letter in capitals and no number for a unique ID.
	f := &fake{answers: []map[string]any{ok(volumeJSON(t, formatted))}}
	v := dataVolume()
	v.DriveLetter = "d"
	if _, err := ReadVolume(context.Background(), f, v); err != nil {
		t.Fatal(err)
	}
	if args := f.sent[0]["args"].(map[string]any); args["letter"] != "D" || args["unique_id"] != dataDiskID || args["number"] != float64(-1) {
		t.Errorf("read sent %v", args)
	}
}

func TestVolumePlan(t *testing.T) {
	v := dataVolume()
	// A new disk: online, writable, initialized, partitioned, formatted.
	c, err := v.Plan(readVolume(t, rawOffline), "", "")
	if err != nil || !c.Online || !c.Writable || !c.Initialize || !c.Create || c.Letter || c.Label {
		t.Errorf("raw offline: %+v, %v", c, err)
	}
	// The disk as apply leaves it is in sync, owned or adopted.
	for _, owned := range []string{"", ourPart} {
		c, err := v.Plan(readVolume(t, formatted), dataDiskID, owned)
		if err != nil || !c.None() || c.Partition == nil || c.Partition.GUID != ourPart {
			t.Errorf("formatted, owned %q: %+v, %v", owned, c, err)
		}
	}
	// A label changed by hand is fixed in place.
	c, err = v.Plan(readVolume(t, strings.Replace(formatted, `"label":"Data"`, `"label":"Old"`, 1)), dataDiskID, ourPart)
	if err != nil || !c.Label || c.Letter || c.Create {
		t.Errorf("label drift: %+v, %v", c, err)
	}
	// No label in the step leaves it as it is.
	nolabel := v
	nolabel.Label = nil
	if c, err := nolabel.Plan(readVolume(t, strings.Replace(formatted, `"label":"Data"`, `"label":"Old"`, 1)), dataDiskID, ourPart); err != nil || !c.None() {
		t.Errorf("no label: %+v, %v", c, err)
	}
	// The step's own partition with another letter gets D: back.
	moved := strings.NewReplacer(`"drive_letter":"D"`, `"drive_letter":"E"`, `"D:\\"`, `"E:\\"`, `"letter":{"used":true,"disk":1,"partition":2}`, `"letter":{"used":false,"disk":-1,"partition":-1}`).Replace(formatted)
	c, err = v.Plan(readVolume(t, moved), dataDiskID, ourPart)
	if err != nil || !c.Letter || c.Label || c.Partition.Number != 2 {
		t.Errorf("letter drift: %+v, %v", c, err)
	}
	// An empty GPT disk, as a run that stopped after Initialize-Disk leaves it.
	empty := strings.Replace(rawOffline, `"partition_style":"RAW","is_offline":true,"is_read_only":true,"partitions":0`, `"partition_style":"GPT","partitions":1`, 1)
	empty = strings.Replace(empty, `"partitions":[]`, `"partitions":[{"number":1,"gpt_type":"{e3c9e316-0b5c-4db8-817d-f92df00215ae}","guid":"{m}"}]`, 1)
	c, err = v.Plan(readVolume(t, empty), "", "")
	if err != nil || c.Initialize || !c.Create || c.Online {
		t.Errorf("empty GPT: %+v, %v", c, err)
	}
	// An offline disk holding the step's partition comes online first, and
	// nothing else is decided until Windows shows its volume.
	offline := strings.Replace(formatted, `"partition_style":"GPT"`, `"partition_style":"GPT","is_offline":true`, 1)
	c, err = v.Plan(readVolume(t, offline), dataDiskID, ourPart)
	if err != nil || !c.Online || c.Create || c.Letter || c.Label {
		t.Errorf("offline owned: %+v, %v", c, err)
	}
}

// Every refusal names the disk and says why, and none changes anything.
func TestVolumeRefusals(t *testing.T) {
	v := dataVolume()
	letterMoved := strings.NewReplacer(`"drive_letter":"D"`, `"drive_letter":"E"`, `"D:\\"`, `"E:\\"`, `"letter":{"used":true,"disk":1,"partition":2}`, `"letter":{"used":false,"disk":-1,"partition":-1}`).Replace(formatted)
	for name, c := range map[string]struct {
		answer          string
		owned, ownedDsk string
		want            string
	}{
		"no such disk":         {`{"found":0,"partitions":[],"letter":{"used":false,"disk":-1,"partition":-1},"page_files":[]}`, "", "", "no disk has unique ID " + dataDiskID},
		"two disks":            {strings.Replace(rawOffline, `"found":1`, `"found":2`, 1), "", "", "2 disks have unique ID"},
		"no unique id":         {strings.Replace(rawOffline, dataDiskID, "", 1), "", "", "disk 1 (Msft Virtual Disk) reports no unique ID"},
		"another disk":         {formatted, ourPart, "60022480OTHER", "disk 1 (Msft Virtual Disk) has unique ID " + dataDiskID + ", not 60022480OTHER, the disk this step formatted"},
		"system disk":          {systemDisk, "", "", "disk 0 (Msft Virtual Disk) is the system disk"},
		"boot disk":            {strings.Replace(systemDisk, `"is_system":true,`, "", 1), "", "", "disk 0 (Msft Virtual Disk) is the boot disk"},
		"cluster disk":         {strings.Replace(rawOffline, `"partitions":0`, `"partitions":0,"is_clustered":true`, 1), "", "", "is a cluster disk"},
		"page file":            {strings.Replace(formatted, `"page_files":["C:\\pagefile.sys"]`, `"page_files":["C:\\pagefile.sys","D:\\pagefile.sys"]`, 1), "", "", `disk 1 (Msft Virtual Disk) holds the page file D:\pagefile.sys`},
		"mbr":                  {strings.Replace(formatted, `"partition_style":"GPT"`, `"partition_style":"MBR"`, 1), "", "", "disk 1 (Msft Virtual Disk) has a MBR partition table"},
		"raw with parts":       {strings.Replace(rawOffline, `"partitions":0`, `"partitions":1`, 1), "", "", "shows as RAW but holds 1 partitions"},
		"two partitions":       {strings.Replace(formatted, `"access_paths":[]}`, `"access_paths":[]},{"number":3,"gpt_type":"{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}","guid":"{x}","access_paths":[]}`, 1), "", "", "disk 1 (Msft Virtual Disk) already holds 2 partitions"},
		"hidden partitions":    {strings.Replace(strings.Replace(formatted, `"access_paths":[]},`, `"access_paths":[]}],"x":[`, 1), `"partitions":2`, `"partitions":3`, 1), "", "", "holds 3 partitions, and Windows listed only 1"},
		"other letter":         {letterMoved, "", "", "partition 2 on disk 1 (Msft Virtual Disk) is drive E:, not D:, and this step didn't make it"},
		"other partition":      {letterMoved, "{someone-else}", dataDiskID, "is drive E:, not D:, and this step didn't make it"},
		"mount folder":         {strings.Replace(formatted, `"D:\\",`, `"D:\\","C:\\mnt\\data\\",`, 1), "", "", `partition 2 on disk 1 (Msft Virtual Disk) is mounted at C:\mnt\data\`},
		"no letter":            {strings.NewReplacer(`"drive_letter":"D",`, "", `"D:\\",`, "").Replace(formatted), "", "", "has no drive letter, and this step didn't make it"},
		"unreadable fs":        {strings.Replace(formatted, `"file_system":"NTFS"`, `"file_system":"RAW"`, 1), "", "", "holds no file system Windows can read, and this step didn't make it. It may hold data Windows doesn't know, so Conn3x won't format it"},
		"owned no fs":          {strings.Replace(formatted, `"file_system":"NTFS"`, `"file_system":""`, 1), ourPart, dataDiskID, "Conn3x formats only a partition it has just made"},
		"other fs":             {strings.Replace(formatted, `"file_system":"NTFS"`, `"file_system":"ReFS"`, 1), "", "", "partition 2 on disk 1 (Msft Virtual Disk) already holds ReFS, not NTFS. Changing the file system means formatting it"},
		"offline other":        {strings.Replace(formatted, `"partition_style":"GPT"`, `"partition_style":"GPT","is_offline":true`, 1), "", "", "disk 1 (Msft Virtual Disk) is offline and holds partition 2, which this step didn't make"},
		"letter taken":         {strings.Replace(rawOffline, `"letter":{"used":false,"disk":-1,"partition":-1}`, `"letter":{"used":true,"disk":2,"partition":1}`, 1), "", "", "drive D: is already partition 1 on disk 2, so Conn3x won't give it to disk 1 (Msft Virtual Disk)"},
		"letter dvd":           {strings.Replace(rawOffline, `"letter":{"used":false,"disk":-1,"partition":-1}`, `"letter":{"used":true,"disk":-1,"partition":-1}`, 1), "", "", "drive D: is already in use by another volume, such as a DVD drive"},
		"letter taken on move": {strings.Replace(letterMoved, `"letter":{"used":false,"disk":-1,"partition":-1}`, `"letter":{"used":true,"disk":3,"partition":1}`, 1), ourPart, dataDiskID, "drive D: is already partition 1 on disk 3"},
	} {
		_, err := v.Plan(readVolume(t, c.answer), c.ownedDsk, c.owned)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		// Apply refuses the same way, after the read alone.
		f := &fake{answers: []map[string]any{ok(volumeJSON(t, c.answer))}}
		if _, _, err := ApplyVolume(context.Background(), f, v, c.ownedDsk, c.owned); err == nil || !strings.Contains(err.Error(), c.want) || len(f.sent) != 1 {
			t.Errorf("%s: apply %v after %d runs", name, err, len(f.sent))
		}
	}
}

func TestApplyVolume(t *testing.T) {
	v := dataVolume()
	v.AllocationUnitSize = 65536
	f := &fake{answers: []map[string]any{ok(volumeJSON(t, rawOffline)), ok(nil), ok(volumeJSON(t, formatted))}}
	a, p, err := ApplyVolume(context.Background(), f, v, "", "")
	if err != nil || p == nil || p.GUID != ourPart || a.Disk.UniqueID != dataDiskID {
		t.Fatalf("apply: %+v %+v %v", a, p, err)
	}
	args := f.sent[1]["args"].(map[string]any)
	for k, want := range map[string]any{"unique_id": dataDiskID, "online": true, "writable": true, "initialize": true, "create": true, "set_letter": false, "set_label": false,
		"letter": "D", "file_system": "NTFS", "label": "Data", "allocation_unit_size": float64(65536)} {
		if args[k] != want {
			t.Errorf("apply sent %s = %v, want %v", k, args[k], want)
		}
	}
	// An offline disk with the step's partition: online, look again, fix the label.
	offline := strings.Replace(formatted, `"partition_style":"GPT"`, `"partition_style":"GPT","is_offline":true`, 1)
	relabel := strings.Replace(formatted, `"label":"Data"`, `"label":"Old"`, 1)
	f = &fake{answers: []map[string]any{ok(volumeJSON(t, offline)), ok(nil), ok(volumeJSON(t, relabel)), ok(nil), ok(volumeJSON(t, formatted))}}
	if _, _, err := ApplyVolume(context.Background(), f, v, dataDiskID, ourPart); err != nil {
		t.Fatal(err)
	}
	if a := f.sent[1]["args"].(map[string]any); a["online"] != true || a["create"] != false || a["set_label"] != false {
		t.Errorf("first apply %v", a)
	}
	if a := f.sent[3]["args"].(map[string]any); a["online"] != false || a["set_label"] != true || a["partition"] != float64(2) {
		t.Errorf("second apply %v", a)
	}
	// In sync: one read, nothing run.
	f = &fake{answers: []map[string]any{ok(volumeJSON(t, formatted))}}
	if _, _, err := ApplyVolume(context.Background(), f, v, dataDiskID, ourPart); err != nil || len(f.sent) != 1 {
		t.Errorf("in sync: %v, %d runs", err, len(f.sent))
	}
	// A change that doesn't stick is an error.
	f = &fake{answers: []map[string]any{ok(volumeJSON(t, relabel)), ok(nil), ok(volumeJSON(t, relabel))}}
	if _, _, err := ApplyVolume(context.Background(), f, v, dataDiskID, ourPart); err == nil || !strings.Contains(err.Error(), "still isn't drive D: with one NTFS partition after the change") {
		t.Errorf("not stuck: %v", err)
	}
}
