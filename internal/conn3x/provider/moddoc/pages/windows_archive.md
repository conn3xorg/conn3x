**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners, not yet on a real server, so its arguments may change between releases. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_archive` to unpack a zip that's already on a Windows host into a folder. It reads like Linux's [`archive`](/modules/archive): while the `creates` path exists, nothing is unpacked again. To fetch the zip first, use [`windows_download`](/modules/windows_download).

## Example usage

```hcl
step "ripgrep_zip" {
  windows_download {
    url    = "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-pc-windows-msvc.zip"
    dest   = "C:\\Installers\\ripgrep-14.1.1.zip"
    sha256 = "d0f534024c42afd6cb4d38907c25cd2b249b79bbe6cc1dbee8e3e37c2b6e25a1"
  }
}

step "ripgrep" {
  windows_archive {
    src     = "C:\\Installers\\ripgrep-14.1.1.zip"
    dest    = "C:\\Tools"
    creates = "C:\\Tools\\ripgrep-14.1.1-x86_64-pc-windows-msvc\\rg.exe"
  }
}
```
<!-- reference -->
## How it works

**Reading.** Every plan checks whether `creates` exists on the host. The step is in sync while it does. Conn3x doesn't compare the unpacked files with the zip. Changing `src` or `creates` unpacks the zip again on the next apply.

**Checking the zip.** Conn3x reads the zip with .NET's `System.IO.Compression` on the host and unpacks it entry by entry, never with `Expand-Archive`, so each entry is checked. Before anything is written, every entry's name is, and the step fails, writing nothing, on any name that:
- is absolute, has a drive letter, or is a UNC path;
- has a `:`, which would name an alternate data stream;
- has a `..` or `.` part, an empty part, or a part ending in a dot or a space, which Windows would drop;
- names a device, such as `CON`, `NUL`, `COM1` or `LPT1`, with any extension;
- has a control character, or `<`, `>`, `"`, `|`, `?` or `*`;
- would land outside `dest` once Windows has read the path.

**Zip bombs.** A zip with more than `max_entries` entries, 100,000 unless you set it, is refused before anything is written, and so is one whose entries say they unpack to more than `max_size_mb`, 4096 unless you set it. Conn3x also counts what it writes, so an entry that unpacks to more than it claims stops the step.

**Links.** Conn3x makes `dest` if it's missing, and refuses it if it, or a folder on the way to it, is a link or junction. Inside `dest`, every folder already there that the zip writes into is opened and checked before anything is written, and one that's a link or junction is refused. Folders are opened one from the next, without following a link, and held so nobody can rename them during the unpack, so a junction made inside `dest` can't send a file anywhere else.

**Writing.** Each file goes into a new temp file in its folder and is renamed over its name in one step, as [`windows_download`](/modules/windows_download) writes. Like `archive`, files already there are overwritten. A replaced file, like a new one, gets the access rules its folder passes down; nothing else is set. A file in the zip where `dest` has a folder is refused before anything is written. A step that fails partway, at a size check for example, leaves what it wrote so far.

**Requirements.** `src` must already be on the host, for example from a `windows_download` step earlier in the circuit. Only zip files are unpacked.

## Removal

When you delete a `windows_archive` step, Conn3x stops managing it and leaves the unpacked files where they are.

## From Ansible

`conn3x convert ansible` turns `win_unzip` tasks with `src`, `dest` and `creates` into `windows_archive` steps. A task without `creates`, or with `delete_archive: true`, stays a TODO.
