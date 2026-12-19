Use `windows_package` to install an MSI or an EXE installer, or remove one, by the name Windows lists it under. Nothing runs unless the file matches the SHA-256 you give, and Conn3x never reboots on its own: when an installer asks for a reboot, a `windows_reboot` step with `only_if_pending` does it.

## Example usage

```hcl
step "seven_zip" {
  windows_package {
    product_code = "{23170F69-40C1-2702-2409-000001000000}"
    url          = "https://github.com/ip7z/7zip/releases/download/24.09/7z2409-x64.msi"
    sha256       = "ec6af1ea0367d16dde6639a89a080a524cebc4d4bedfe00ed0cac4b865a918d8"
  }
}
```

```hcl
step "agent" {
  windows_package {
    product_code = "{11111111-2222-3333-4444-555555555555}"
    source       = "C:\\installers\\agent.msi"
    sha256       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    properties   = { INSTALLDIR = "C:\\Program Files\\Agent" }
  }
}
```

An EXE installer is found by the name of the Uninstall key it makes, which is often a plain name rather than a GUID. Give it the switches that keep it silent:

```hcl
step "seven_zip_exe" {
  windows_package {
    product_code = "7-Zip"
    url          = "https://www.7-zip.org/a/7z2606-x64.exe"
    sha256       = "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec"
    arguments    = ["/S"]
  }
}
```

```hcl
step "no_notepad_plus_plus" {
  windows_package {
    product_code        = "Notepad++"
    type                = "exe"
    state               = "absent"
    uninstall_arguments = ["/S"]
  }
}
```

```hcl
step "reboot_if_needed" {
  windows_reboot {
    only_if_pending = true
  }
}
```
<!-- reference -->
## How it works

**Checking the file.** The host downloads `url`, or copies `source`, into a folder only SYSTEM and Administrators can write to, under `C:\ProgramData\Conn3x`. If that folder is already there, Conn3x replaces its access rules with those two, so one made by hand with the rules it inherits from `ProgramData` doesn't stay open to other users. Conn3x refuses that folder, or one on the way, if anyone else could rename or replace it, or if it's a link. It then opens the file so nothing can change or delete it, hashes it through that handle, and runs msiexec while still holding it. A file that doesn't match is deleted and nothing installs. The copy is deleted after msiexec finishes either way, and anything an interrupted run left there is cleared at the start of the next. Two runs applying packages to one host at the same moment can trip over that clean-up, and one may fail; run it again. The file that installs is still the one that was checked.

**Downloads.** `url` must be https; `allow_http = true` lets it be, or redirect to, plain http, since `sha256` still guards the file. Conn3x follows redirects itself, up to five, and refuses one from https to http unless that's allowed. A download bigger than `max_size_mb`, 2048 by default, stops.

**Installed or not.** Conn3x reads Windows' Uninstall entries under `HKLM` for `product_code`, in both the 64-bit and 32-bit views. It never asks `Win32_Product`, which can start a repair of every MSI on the host. A new version of a package usually has a new product code, so it's a new step, and the old one is left for msiexec's upgrade to replace. Changing `url`, `sha256` or `properties` alone doesn't reinstall: a package that's installed is in sync.

**Properties.** `properties` go on msiexec's command line, quoted the way msiexec reads them, and into state. Never pass a secret here: process auditing records command lines. `ALLUSERS` is `1` unless you set it, since a per-user install lands in the login's profile, where Conn3x doesn't look. `TRANSFORMS`, `PATCH`, `MSIPATCHREMOVE`, `REBOOT`, `REMOVE`, `ACTION`, `REINSTALL`, `REINSTALLMODE`, `SOURCEDIR` and `SOURCELIST` are refused: a transform or patch isn't covered by `sha256` and can add actions that run as SYSTEM, and `REBOOT=Force` would override `/norestart`. `SOURCEDIR` and `SOURCELIST` would point later repairs, which run as SYSTEM, at files `sha256` never covered.

**EXE installers.** A `source` or `url` ending in `.exe` is run as an EXE; set `type` when the name doesn't say. `product_code` is then the name of the key the installer makes under `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, such as `7-Zip` or `Notepad++`: up to 255 characters, with no backslash or control characters. The installer goes through the same checked, held copy as an MSI, so the file that runs is the file that was hashed, and it runs from a new folder of its own, made with only SYSTEM and Administrators' rules, where nobody else can plant a DLL beside it. That folder goes when the installer is done. It starts directly, with no `cmd.exe` or PowerShell between, so `$`, `;`, `&`, `|` and `%` in `arguments` are only characters. Each argument arrives whole: Conn3x quotes one that has a space, a tab or a quote in it, the way Windows programs split their command line, and leaves the rest as they are. An installer that reads its own command line differently, as NSIS does with `/D=`, needs that argument written without spaces. A newline or other control character is refused. Like `properties`, `arguments` are in state and in process audit logs: never pass a secret. An installer that hands over to another process and exits early is given up to five minutes for its Uninstall key to appear.

**Hangs.** The installer, or uninstaller, gets the step's `timeout` less a margin: a fifth of it, at least 15 seconds and at most a minute, counted from the start of the run. With no time left, nothing starts. It runs in a Windows job object of its own, so whatever it starts is in the job too. Past the deadline, Conn3x stops every process in that job, and only those, and the step fails saying so. A stopped installer may leave a partial install, which can read as installed, since its Uninstall key may already be written: check the host before you run the step again. Stopping msiexec doesn't stop the Windows Installer service, which may still finish or roll back the installation. An installer starts with no console, no standard input or output, and none of the connection's handles, so one that waits for a key press reads end of input, and one that leaves a process running can't hold the connection open. Conn3x doesn't keep what an installer prints, so its output never reaches an error message or a log.

**Exit codes.** `success_exit_codes` lists the codes that mean the installer worked, `[0]` unless you set it. Whatever you set, 3010 and 1641 count too, and set `reboot_required`.

**Reboots.** msiexec runs with `/norestart`; an EXE gets only the switches you give it, so pass its own no-restart switch if it has one. Exit code 3010 or 1641 sets `reboot_required`, and records the need on the host in a registry key that the next boot clears. `windows_reboot` with `only_if_pending` checks that key, so a run that stops after the install and before the reboot step still plans the reboot next time. Exit code 1618 means another installation is running. `reboot_required` describes the last change: it stays true in state after the reboot, until the package changes again. Use `windows_reboot` with `only_if_pending` to act on it, not the attribute.

**No copy kept.** The .msi is deleted after installing. Windows keeps its own cached copy, but a repair or removal that needs the original source, as some packages do, has to be given it again.

## Removal

Deleting a `windows_package` step leaves the package installed. To remove it, set `state = "absent"`. For an MSI, that runs `msiexec /x` for the product code.

For an EXE, set `type = "exe"` too. Conn3x runs the command in the program's Uninstall key: its `QuietUninstallString` when it has one, otherwise its `UninstallString` with `uninstall_arguments` added. With neither, the plan stops with an error before anything runs. Its program must be an `.exe`, by an absolute path on a local drive, quoted or not; unquoted, it ends at the first `.exe`, so `C:\Program Files\App\uninstall.exe` is never read as `C:\Program.exe`. Only an `.exe` starts without a shell, so a `.bat`, `.cmd` or any other kind of program is refused, as is a path ending in a space or a dot. Conn3x reads the command as stored, without filling in `%VAR%`, so a command written with one is refused too. When the command is msiexec's `/X` or `/I` with a product code, Conn3x runs its own `msiexec /x` for that code, quietly, in place of the line in the key. After the uninstaller exits, Conn3x waits up to five minutes for the key to go, since many uninstallers copy themselves elsewhere, start that copy and exit.
