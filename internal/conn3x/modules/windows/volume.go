// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
)

// Volume is a data disk brought online, given one GPT partition that fills
// it, and formatted. The disk is picked by DiskNumber or DiskUniqueID.
type Volume struct {
	DiskNumber         *int64
	DiskUniqueID       string
	DriveLetter        string // one letter, D to Z
	FileSystem         string // NTFS or ReFS
	Label              *string
	AllocationUnitSize int64 // bytes; 0 for the file system's default
}

// The GPT type of the Microsoft reserved partition Initialize-Disk makes.
const msrGptType = "{e3c9e316-0b5c-4db8-817d-f92df00215ae}"

var driveLetter = regexp.MustCompile(`^[D-Zd-z]$`)

// Validate checks a volume step before anything reaches a host.
func (v Volume) Validate() error {
	if (v.DiskNumber == nil) == (v.DiskUniqueID == "") {
		return errors.New("set one of disk_number and disk_unique_id")
	}
	if v.DiskNumber != nil && *v.DiskNumber < 0 {
		return fmt.Errorf("disk_number must be 0 or more, not %d", *v.DiskNumber)
	}
	if strings.ContainsFunc(v.DiskUniqueID, unicode.IsControl) || len(v.DiskUniqueID) > 256 {
		return errors.New("disk_unique_id must be the UniqueId Get-Disk shows, on one line")
	}
	if !driveLetter.MatchString(v.DriveLetter) {
		return fmt.Errorf("drive_letter must be one letter from D to Z, such as \"D\", not %q", v.DriveLetter)
	}
	fs := strings.ToUpper(v.FileSystem)
	if fs != "NTFS" && fs != "REFS" {
		return fmt.Errorf("file_system must be NTFS or ReFS, not %q", v.FileSystem)
	}
	if v.Label != nil && (len([]rune(*v.Label)) > 32 || strings.ContainsFunc(*v.Label, unicode.IsControl)) {
		return fmt.Errorf("label %q must be 32 characters at most, on one line", *v.Label)
	}
	if n := v.AllocationUnitSize; n != 0 {
		switch {
		case fs == "REFS" && n != 4096 && n != 65536:
			return fmt.Errorf("allocation_unit_size for ReFS must be 4096 or 65536, not %d", n)
		case fs == "NTFS" && (n < 512 || n > 2097152 || n&(n-1) != 0):
			return fmt.Errorf("allocation_unit_size for NTFS must be a power of two from 512 to 2097152, not %d", n)
		}
	}
	return nil
}

// ActualDisk is the disk as Get-Disk shows it.
type ActualDisk struct {
	Number         int64  `json:"number"`
	UniqueID       string `json:"unique_id"`
	FriendlyName   string `json:"friendly_name"`
	PartitionStyle string `json:"partition_style"` // RAW, MBR or GPT
	IsOffline      bool   `json:"is_offline"`
	IsReadOnly     bool   `json:"is_read_only"`
	IsSystem       bool   `json:"is_system"`
	IsBoot         bool   `json:"is_boot"`
	IsClustered    bool   `json:"is_clustered"`
	Partitions     int    `json:"partitions"` // Get-Disk's NumberOfPartitions
}

// ActualPartition is one partition on the disk, with its volume's file
// system and label when Windows has mounted it.
type ActualPartition struct {
	Number      int64    `json:"number"`
	DriveLetter string   `json:"drive_letter"`
	AccessPaths []string `json:"access_paths"`
	GptType     string   `json:"gpt_type"`
	GUID        string   `json:"guid"`
	FileSystem  string   `json:"file_system"`
	Label       string   `json:"label"`
}

// mountFolders are the folders the partition is mounted at, apart from its
// drive letter and its \\?\Volume{...}\ path.
func (p ActualPartition) mountFolders() []string {
	var out []string
	for _, a := range p.AccessPaths {
		if !strings.HasPrefix(a, `\\?\`) && (len(a) != 3 || a[1:] != `:\`) {
			out = append(out, a)
		}
	}
	return out
}

// ActualVolume is what read_volume.ps1 sees: the disks the step names (one,
// unless the ID matches none or several), its partitions, who holds the
// drive letter, and where the page files are.
type ActualVolume struct {
	Found      int // disks that match
	Disk       ActualDisk
	Partitions []ActualPartition
	// The drive letter is in use, by the partition below or by a volume with
	// no partition, such as a DVD drive (LetterDisk -1).
	LetterUsed      bool
	LetterDisk      int64
	LetterPartition int64
	PageFiles       []string // such as C:\pagefile.sys
}

// VolumeChange is what apply must do, from Plan.
type VolumeChange struct {
	Online, Writable bool // Set-Disk
	Initialize       bool // Initialize-Disk -PartitionStyle GPT
	Create           bool // New-Partition and Format-Volume
	Letter, Label    bool // fix the existing partition's letter or label
	Partition        *ActualPartition
}

// None reports whether the disk is as the step describes it.
func (c VolumeChange) None() bool {
	return !c.Online && !c.Writable && !c.Initialize && !c.Create && !c.Letter && !c.Label
}

// disk names the disk in an error, as Get-Disk does.
func (a ActualVolume) disk() string {
	if a.Disk.FriendlyName != "" {
		return fmt.Sprintf("disk %d (%s)", a.Disk.Number, a.Disk.FriendlyName)
	}
	return fmt.Sprintf("disk %d", a.Disk.Number)
}

func (v Volume) what() string {
	if v.DiskUniqueID != "" {
		return "unique ID " + v.DiskUniqueID
	}
	return fmt.Sprintf("number %d", *v.DiskNumber)
}

// Plan says what apply must do to the disk, or why Conn3x won't touch it.
// ownedDisk and ownedPartition are the disk's unique ID and the partition's
// GUID from the step's state, set once the step has made or adopted the
// partition, "" before. Only that partition may get a new drive letter.
func (v Volume) Plan(a ActualVolume, ownedDisk, ownedPartition string) (VolumeChange, error) {
	var c VolumeChange
	letter := strings.ToUpper(v.DriveLetter)
	switch {
	case a.Found == 0:
		return c, fmt.Errorf("no disk has %s, as Get-Disk shows it", v.what())
	case a.Found > 1:
		return c, fmt.Errorf("%d disks have %s, so Conn3x can't tell which one to format", a.Found, v.what())
	}
	d := a.disk()
	switch {
	case a.Disk.UniqueID == "":
		return c, fmt.Errorf("%s reports no unique ID, so Conn3x can't be sure it's the same disk from one run to the next, and won't partition it", d)
	case ownedDisk != "" && !strings.EqualFold(ownedDisk, a.Disk.UniqueID):
		return c, fmt.Errorf("%s has unique ID %s, not %s, the disk this step formatted. Disk numbers can change when disks are added or the host reboots, so Conn3x won't touch it; set disk_unique_id", d, a.Disk.UniqueID, ownedDisk)
	case a.Disk.IsSystem:
		return c, fmt.Errorf("%s is the system disk. Conn3x won't partition or format it", d)
	case a.Disk.IsBoot:
		return c, fmt.Errorf("%s is the boot disk. Conn3x won't partition or format it", d)
	case a.Disk.IsClustered:
		return c, fmt.Errorf("%s is a cluster disk, which the cluster brings online on one node at a time. Conn3x won't partition or format it", d)
	}
	for _, f := range a.PageFiles {
		for _, p := range a.Partitions {
			if p.DriveLetter != "" && len(f) > 1 && f[1] == ':' && strings.EqualFold(f[:1], p.DriveLetter) {
				return c, fmt.Errorf("%s holds the page file %s. Conn3x won't partition or format it", d, f)
			}
		}
	}
	var data []ActualPartition
	for _, p := range a.Partitions {
		if !strings.EqualFold(p.GptType, msrGptType) {
			data = append(data, p)
		}
	}
	switch style := strings.ToUpper(a.Disk.PartitionStyle); {
	case style == "RAW" && a.Disk.Partitions == 0 && len(a.Partitions) == 0:
		c.Initialize, c.Create = true, true
	case style == "RAW":
		return c, fmt.Errorf("%s shows as RAW but holds %d partitions. Conn3x initializes only a disk with none", d, max(a.Disk.Partitions, len(a.Partitions)))
	case style != "GPT":
		return c, fmt.Errorf("%s has a %s partition table. Conn3x partitions only a RAW disk, which it initializes as GPT, or a GPT disk holding the one partition this step made", d, a.Disk.PartitionStyle)
	case len(data) == 0 && a.Disk.Partitions > len(a.Partitions):
		return c, fmt.Errorf("%s holds %d partitions, and Windows listed only %d of them. Conn3x won't partition it", d, a.Disk.Partitions, len(a.Partitions))
	case len(data) == 0:
		c.Create = true
	case len(data) > 1:
		return c, fmt.Errorf("%s already holds %d partitions. Conn3x manages a disk with one, the one this step made, and won't touch it", d, len(data))
	}
	if len(data) == 1 {
		p := data[0]
		c.Partition = &p
		at := fmt.Sprintf("partition %d on %s", p.Number, d)
		owned := ownedPartition != "" && strings.EqualFold(p.GUID, ownedPartition)
		if !owned {
			// Adopt only a partition that already is what the step describes.
			switch {
			case a.Disk.IsOffline:
				return c, fmt.Errorf("%s is offline and holds partition %d, which this step didn't make. Conn3x won't bring it online", d, p.Number)
			case len(p.mountFolders()) > 0:
				return c, fmt.Errorf("%s is mounted at %s, and this step didn't make it. Conn3x won't take it over", at, strings.Join(p.mountFolders(), ", "))
			case p.DriveLetter != "" && !strings.EqualFold(p.DriveLetter, letter):
				return c, fmt.Errorf("%s is drive %s:, not %s:, and this step didn't make it. Conn3x won't take it over", at, strings.ToUpper(p.DriveLetter), letter)
			case p.DriveLetter == "":
				return c, fmt.Errorf("%s has no drive letter, and this step didn't make it. Conn3x won't take it over", at)
			case p.FileSystem == "":
				return c, fmt.Errorf("%s holds no file system Windows can read, and this step didn't make it. It may hold data Windows doesn't know, so Conn3x won't format it", at)
			}
		}
		switch {
		case a.Disk.IsOffline:
			// Windows shows the letter and file system only once it's online.
			c.Online, c.Writable = true, a.Disk.IsReadOnly
			return c, nil
		case p.FileSystem == "":
			return c, fmt.Errorf("%s holds no file system Windows can read. Conn3x formats only a partition it has just made, so it won't format this one", at)
		case !strings.EqualFold(p.FileSystem, v.FileSystem):
			return c, fmt.Errorf("%s already holds %s, not %s. Changing the file system means formatting it, which erases everything on it, so Conn3x won't", at, p.FileSystem, v.FileSystem)
		}
		c.Letter = !strings.EqualFold(p.DriveLetter, letter)
		c.Label = v.Label != nil && *v.Label != p.Label
	}
	ownLetter := c.Partition != nil && a.LetterDisk == a.Disk.Number && a.LetterPartition == c.Partition.Number
	if a.LetterUsed && (c.Create || c.Letter) && !ownLetter {
		if a.LetterDisk < 0 {
			return c, fmt.Errorf("drive %s: is already in use by another volume, such as a DVD drive, so Conn3x won't give it to %s", letter, d)
		}
		return c, fmt.Errorf("drive %s: is already partition %d on disk %d, so Conn3x won't give it to %s", letter, a.LetterPartition, a.LetterDisk, d)
	}
	c.Online, c.Writable = a.Disk.IsOffline, a.Disk.IsReadOnly
	return c, nil
}

// ReadVolume reads the disk the step names, by Get-Disk, Get-Partition and
// Get-Volume only.
func ReadVolume(ctx context.Context, r ps.Runner, v Volume) (ActualVolume, error) {
	num := int64(-1)
	if v.DiskNumber != nil {
		num = *v.DiskNumber
	}
	res, err := ps.Read(ctx, r, script("read_volume.ps1"), map[string]any{"number": num, "unique_id": v.DiskUniqueID, "letter": strings.ToUpper(v.DriveLetter)})
	if err != nil {
		return ActualVolume{}, err
	}
	var a struct {
		Found      *int              `json:"found"`
		Disk       ActualDisk        `json:"disk"`
		Partitions []ActualPartition `json:"partitions"`
		Letter     struct {
			Used      bool  `json:"used"`
			Disk      int64 `json:"disk"`
			Partition int64 `json:"partition"`
		} `json:"letter"`
		PageFiles []string `json:"page_files"`
	}
	if err := json.Unmarshal(res.Value, &a); err != nil || a.Found == nil {
		return ActualVolume{}, fmt.Errorf("reading the disk with %s: the host's answer wasn't valid", v.what())
	}
	// A file system Windows can't read, such as ext4, shows as RAW.
	for i, p := range a.Partitions {
		if strings.EqualFold(p.FileSystem, "RAW") || strings.EqualFold(p.FileSystem, "Unknown") {
			a.Partitions[i].FileSystem = ""
		}
	}
	return ActualVolume{Found: *a.Found, Disk: a.Disk, Partitions: a.Partitions, LetterUsed: a.Letter.Used, LetterDisk: a.Letter.Disk, LetterPartition: a.Letter.Partition, PageFiles: a.PageFiles}, nil
}

// ApplyVolume makes the disk what v describes, refusing as Plan does, and
// returns the disk and its partition as they are afterwards.
func ApplyVolume(ctx context.Context, r ps.Runner, v Volume, ownedDisk, ownedPartition string) (ActualVolume, *ActualPartition, error) {
	if err := v.Validate(); err != nil {
		return ActualVolume{}, nil, err
	}
	a, err := ReadVolume(ctx, r, v)
	if err != nil {
		return a, nil, err
	}
	c, err := v.Plan(a, ownedDisk, ownedPartition)
	if err != nil {
		return a, nil, err
	}
	run := func(c VolumeChange) error {
		args := map[string]any{
			"unique_id": a.Disk.UniqueID, "online": c.Online, "writable": c.Writable, "initialize": c.Initialize, "create": c.Create,
			"set_letter": c.Letter, "set_label": c.Label, "letter": strings.ToUpper(v.DriveLetter), "file_system": v.FileSystem,
			"label": nil, "allocation_unit_size": v.AllocationUnitSize, "partition": 0,
		}
		if v.Label != nil {
			args["label"] = *v.Label
		}
		if c.Partition != nil {
			args["partition"] = c.Partition.Number
		}
		_, err := ps.Apply(ctx, r, script("apply_volume.ps1"), args, 10*time.Minute)
		if err != nil {
			return fmt.Errorf("%s: %w", a.disk(), err)
		}
		return nil
	}
	// An offline disk shows its partitions' letters and file systems only
	// once it's online, so bring it online first and look again.
	if c.Online && c.Partition != nil {
		if err := run(VolumeChange{Online: true, Writable: c.Writable}); err != nil {
			return a, nil, err
		}
		if a, err = ReadVolume(ctx, r, v); err != nil {
			return a, nil, err
		}
		if c, err = v.Plan(a, ownedDisk, ownedPartition); err != nil {
			return a, nil, err
		}
	}
	if !c.None() {
		if err := run(c); err != nil {
			return a, nil, err
		}
		if a, err = ReadVolume(ctx, r, v); err != nil {
			return a, nil, err
		}
		if ownedDisk == "" {
			ownedDisk = a.Disk.UniqueID
		}
		if c, err = v.Plan(a, ownedDisk, ownedPartition); err != nil {
			return a, nil, err
		}
		if !c.None() || c.Partition == nil {
			return a, nil, fmt.Errorf("%s still isn't drive %s: with one %s partition after the change", a.disk(), strings.ToUpper(v.DriveLetter), v.FileSystem)
		}
	}
	return a, c.Partition, nil
}
