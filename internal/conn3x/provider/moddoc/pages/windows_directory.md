Use `windows_directory` to make a folder, and any missing above it, on a Windows host. With `acl` the folder has its rules from the moment it exists, so there's no moment when anyone else can get in.

## Example usage

```hcl
step "app" {
  windows_directory {
    path = "C:\\app"
  }
}
```

A folder for secrets, which only SYSTEM and Administrators can open:

```hcl
step "private" {
  windows_directory {
    path = "C:\\app\\private"

    acl {
      principal = "S-1-5-32-544"
      rights    = ["FullControl"]
    }
    acl {
      principal = "S-1-5-18"
      rights    = ["FullControl"]
    }
  }
}
```

An app's top folder with its own rules, where users can read and run what's inside, and the folders under it, which inherit those rules:

```hcl
step "app_root" {
  windows_directory {
    path = "C:\\app"

    acl {
      principal = "S-1-5-18"
      rights    = ["FullControl"]
    }
    acl {
      principal = "S-1-5-32-544"
      rights    = ["FullControl"]
    }
    acl {
      principal = "S-1-5-32-545"
      rights    = ["ReadAndExecute"]
    }
  }
}

step "app_folders" {
  for_each = toset(["C:\\app\\bin", "C:\\app\\logs", "C:\\app\\cache"])

  windows_directory {
    path = item.value
  }
}
```

The `acl` on `C:\app` matters on a fresh image: on the Azure Windows Server image the examples use, every signed-in user can otherwise change a new folder at the top of the drive.

Adopt a folder the host already has, rather than make it:

```hcl
step "existing_data" {
  import = true

  windows_directory {
    path = "D:\\data"
  }
}
```
<!-- reference -->
## How it works

**Paths.** `path` is a full path on a local drive, such as `C:\app\logs`, up to 259 characters. Forward slashes become backslashes, and a trailing backslash is dropped. `conn3x validate` refuses a path with `.` or `..` in it, an empty folder name, an alternate data stream (`C:\x:stream`), a name that ends in a dot or a space, a device name such as `CON` or `NUL`, a short name such as `PROGRA~1`, and any of `< > " | ? *`. A network path such as `\\srv\share` isn't a local drive, so it's refused too.

**Reading.** On every plan, Conn3x looks at the path without following links. A folder there, reached without a link on the way, is in sync, and with `acl` it also needs exactly the listed rules, nothing inherited, and an owner Conn3x trusts: SYSTEM, Administrators, TrustedInstaller or the login itself. A file at the path, or a link on the way, puts the step out of sync. When nothing is there, the plan shows the folder to be made again.

**Applying.** Conn3x opens each folder from the drive down, makes those that are missing, and holds each one open, so none can be renamed or removed while it works. It won't pass through a symbolic link, junction or mount point. The last folder is made with its `acl` already on it. A folder that was already there gets its rules set: rules set on it directly are replaced by the list, and inheritance from above is turned off. Then Conn3x reads the folder again and fails the step if it doesn't match.

Without `acl`, a new folder inherits its rules from the one above, and an existing folder's rules are left as they are. To add a rule or two to a folder whose whole list nothing else manages, use [`windows_acl`](windows_acl.md) instead, on a path a `windows_directory` step without `acl` made. Don't give one path both a `windows_directory` with `acl` and a `windows_acl`: each would undo the other.

**Who else can change it.** With `acl`, Conn3x also refuses a folder on the way that another account could change, and the folder itself if another account owns it. See [`windows_file`](windows_file.md) for exactly what counts.

**Changing `path`.** `path` names the folder, so a new `path` is a new folder: the plan replaces the step, makes the new folder, and leaves the old one where it is.

## Errors

- `C:\data belongs to S-1-5-32-545, who could replace what's inside it. Change its owner, or use another path.`: with `acl`, the folder, or one on the way, is owned by an account Conn3x doesn't trust. The account shows as its SID.
- `S-1-5-32-545 can rename or replace what's inside C:\shared. Remove that right, or use another path.`: with `acl`, a folder above the one you manage lets another account swap what's in it.
- `C:\app does not match what was set; something else changed it`: the read straight after the change didn't match, so something changed the folder in between.

## Removal

Deleting a `windows_directory` step leaves the folder and everything in it.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_file` tasks with `state: directory` into `windows_directory` steps. Rules set with `win_acl` become a separate [`windows_acl`](windows_acl.md) step. A `win_file` task with `state: absent` stays a TODO, as Conn3x has no step to convert it to yet.
