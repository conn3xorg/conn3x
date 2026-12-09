**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners, not yet on a real server. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_volume` to turn a new data disk into a drive: Conn3x brings the disk online, initializes it as GPT, makes one partition that fills it, and formats it. It's the first thing a SQL Server or file server build needs, and it does what Ansible's `win_initialize_disk`, `win_partition` and `win_format` do together. It never formats a volume that already has a file system.

## Example usage

Pick the disk by its unique ID, which stays the same across reboots:

```hcl
step "data_disk" {
  windows_volume {
    disk_unique_id = "60022480A1B2C3D4E5F6A7B8C9D0E1F2"
    drive_letter   = "D"
    label          = "Data"
  }
}
```

A ReFS volume with 64 KB clusters, for SQL Server data files:

```hcl
step "sql_data" {
  windows_volume {
    disk_unique_id       = "60022480F1E2D3C4B5A6978869504132"
    drive_letter         = "F"
    file_system          = "ReFS"
    label                = "SQLData"
    allocation_unit_size = 65536
  }
}
```

By disk number, on a host whose disks never change:

```hcl
step "logs" {
  windows_volume {
    disk_number  = 2
    drive_letter = "L"
  }
}
```
<!-- reference -->
## How it works

**Picking the disk.** Run `Get-Disk | Format-Table Number, UniqueId, FriendlyName, Size, PartitionStyle` on the host. Use `disk_unique_id` where you can. Disk numbers follow the order Windows finds disks in, so adding a disk or rebooting can give your data disk a different number. Once the step has formatted a disk it keeps that disk's unique ID in `disk_id`, and if `disk_number` later points at another disk, apply refuses rather than format the wrong one.

**Reading.** Each plan reads the disk with `Get-Disk`, `Get-Partition` and `Get-Volume`, and nothing else; it never changes the disk. `in_sync` is true when the disk is online and writable and holds one partition, apart from the Microsoft reserved one, with `drive_letter`, `file_system` and, if you set it, `label`.

**Applying.** On a disk that needs it, Conn3x runs `Set-Disk -IsOffline $false` and `Set-Disk -IsReadOnly $false`, then `Initialize-Disk -PartitionStyle GPT` only when the disk is RAW, then `New-Partition -UseMaximumSize -DriveLetter` and `Format-Volume`. Before each of these the apply script checks the disk again, so a disk that changed since the plan is refused, not formatted. If `Format-Volume` fails, the empty partition it was formatting is removed, so the next run starts from a clean disk.

**What it refuses.** The step stops, names the disk and says why, before changing anything, when:

| The disk | Why |
|----------|-----|
| is the system disk or the boot disk | `Get-Disk` shows `IsSystem` or `IsBoot`. |
| holds a page file | One of its partitions has a drive letter `Win32_PageFileUsage` lists. |
| is a cluster disk | The cluster brings it online on one node at a time. |
| has an MBR partition table, or shows as RAW while holding partitions | The step initializes only a disk with no partitions, as GPT. |
| holds more than one partition, apart from the Microsoft reserved one | The step manages a disk with one. |
| holds a partition the step didn't make, with another drive letter, no drive letter, a mount folder, or a file system Windows can't read | It may hold data. |
| holds the step's partition with another file system | Changing it means formatting, which erases everything. |
| matches no disk, or several, or reports no unique ID | Conn3x can't be sure which disk it is. |

It also refuses when `drive_letter` already belongs to another partition, or to a volume with none, such as a DVD drive.

**Adopting a disk.** A disk that already holds one partition with `drive_letter` and `file_system` counts as the step's: a different label is fixed, nothing else changes. That's how the step picks up a disk formatted by hand or by another tool, and how `import = true` adopts one. From then on the step keeps the partition's GUID in `partition_id`.

**Drift.** A label changed by hand is set back with `Set-Volume`. A drive letter changed by hand, or a new `drive_letter` in the step, moves the step's own partition with `Set-Partition -NewDriveLetter`; only the partition in `partition_id` is moved, never one the step didn't make. Anything that had the volume open by its old letter loses it, so change `drive_letter` when nothing is using the drive.

**Rules.** Set one of `disk_number` and `disk_unique_id`. `drive_letter` is one letter from D to Z. `file_system` is NTFS, the default, or ReFS, which every Windows Server edition can format. `allocation_unit_size` is used only when the volume is formatted, so changing it later doesn't reformat; for NTFS it's a power of two from 512 to 2097152 bytes, for ReFS 4096 or 65536. A `label` is 32 characters at most, and with no `label` the step leaves the label as it is.

**Changes.** Changing `disk_number` or `disk_unique_id` replaces the step: the old disk is left as it is and the new one is formatted. Changing `file_system` is refused, since the volume already holds one.

## Removal

When you delete a `windows_volume` step, the disk keeps its partition, file system, letter and data. There's no `on_remove`: erasing a disk is never something a removed step should do.

## From Ansible

`conn3x convert ansible` turns a `win_partition` task with `disk_number`, `drive_letter` and `partition_size: -1`, followed right away by the `win_format` task for the same drive letter, into one `windows_volume` step. `file_system` (`ntfs` or `refs`), `new_label` and `allocation_unit_size` come from the `win_format` task, and a TODO suggests `disk_unique_id` in place of the number. The pair stays for review when either task has a condition, loop or variable, makes a partition of a set size, or sets anything else, such as `force` or `full`. A `win_initialize_disk` task stays a TODO, since the step initializes the disk itself; delete it once the pair converts.
