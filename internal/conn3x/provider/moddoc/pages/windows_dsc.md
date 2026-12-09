**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners with the `Environment` and `Registry` resources, not yet on a real server, and it can't `import` yet. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_dsc` to run a PowerShell DSC resource that has no Conn3x step of its own, from a module you've installed from the PowerShell Gallery or a built-in one such as `Registry`. It calls the resource's own Get, Test and Set through `Invoke-DscResource`, as Ansible's `ansible.windows.win_dsc` does, so whatever the resource knows how to check, the step checks.

## Example usage

```hcl
step "app_mode" {
  windows_dsc {
    resource_name = "Environment"
    module_name   = "PSDesiredStateConfiguration"
    properties = {
      Name   = "APP_MODE"
      Value  = "blue"
      Ensure = "Present"
    }
    on_remove = "absent"
  }
}
```

```hcl
step "app_level" {
  windows_dsc {
    resource_name = "Registry"
    module_name   = "PSDesiredStateConfiguration"
    properties = {
      Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso\\App"
      ValueName = "Level"
      ValueType = "Dword"
      ValueData = ["3"]
      Force     = true
    }
  }
}
```

```hcl
step "web_server" {
  windows_dsc {
    resource_name  = "WindowsFeature"
    module_name    = "PSDesiredStateConfiguration"
    properties = {
      Name                 = "Web-Server"
      IncludeAllSubFeature = true
    }
  }
}
```
<!-- reference -->
## How it works

**Plan.** Each refresh runs the resource's Test with your properties. Test returning true means in sync; false means apply will run Set. A `windows_dsc` step is exactly as precise as its resource: if a resource's Test says true while something you'd call drift is there, the step says in sync too. The plan also runs Get and keeps what it returns for your properties in `current`, so a drifted step shows the host's values. Get is only for showing: a resource whose Get fails leaves `current` null and the step still plans.

**Apply.** Apply runs Test, then Set if Test said false, then Test again. If the second Test still says false, apply fails, unless Set said Windows must restart first: then apply warns, and a [`windows_reboot`](/modules/windows_reboot) step after this one finishes the job.

**Properties.** Give each property by the name the resource declares: run `Get-DscResource -Name Registry -Syntax` on the host to see them. A name it doesn't declare is refused, with the list it does. A value is a string, a number, a bool, or a list of them, and becomes the type the resource declares:

| Declared type | Write | Notes |
|---------------|-------|-------|
| `[string]` | `"blue"` | A number is written as its digits. |
| `[bool]` | `true` | `"true"`, `"yes"`, `"on"`, `"1"` and their opposites work too, as in Ansible. |
| `[UInt32]`, `[Int64]` and the other integers | `3` or `"3"` | Whole numbers in range only: `1.5`, `-1` for an unsigned type and `0x10` are refused. |
| `[double]`, `[single]` | `0.5` | |
| `[DateTime]` | `"2026-01-02T15:04:05Z"` | RFC 3339. |
| `[string[]]` and other arrays | `["a", "b"]` | A single value is a list of one. |

Properties of an embedded CIM type, such as `MSFT_KeyValuePair` or a resource's own nested class, are refused.

**Values are data.** Conn3x never writes your values into PowerShell. The properties go to the host as JSON, and the script there builds the hashtable `Invoke-DscResource` takes from the parsed JSON, so a value such as `$(Remove-Item C:\)` reaches the resource as those characters. What the resource does with a value is up to the resource: the built-in `Script` resource, for one, runs its properties as code, and [`windows_powershell`](/modules/windows_powershell) is the better step for that.

**Credentials.** Put PSCredential properties, such as `PsDscRunAsCredential` or a resource's `Credential`, in `credentials_wo`, each as `{ user, password }`. They're write-only: the plan and state keep only `credentials_hmac`, so a changed password plans an update. Because the credentials aren't in state, a refresh can't run Test with them, so a step with `credentials_wo` doesn't show drift: it's checked when something in the step changes. The password becomes a `SecureString` through .NET, never through a cmdlet, so a module-logging policy doesn't record it.

```hcl
step "hkcu_value" {
  windows_dsc {
    resource_name = "Registry"
    module_name   = "PSDesiredStateConfiguration"
    properties = {
      Key       = "HKEY_CURRENT_USER\\Software\\Contoso"
      ValueName = "Theme"
      ValueData = ["dark"]
    }
    credentials_wo = {
      PsDscRunAsCredential = { user = "LAB\\appsvc", password = "use an ephemeral variable here" }
    }
  }
}
```

**Modules.** `module_name` is required: write `PSDesiredStateConfiguration` for the built-in resources. Without `module_version`, the newest installed version is used. A module or version that isn't on the host is refused, with the versions it does have and the `Install-Module` command for it. Conn3x never fetches a module from the Gallery: install it with your image, or with a step that runs first.

**Keys.** Changing a key property, such as Environment's `Name` or Registry's `Key` and `ValueName`, is another instance of the resource, so the step is replaced. `key_properties` lists them.

**What changes on the host.** Only what the resource's Set changes. Conn3x doesn't change the Local Configuration Manager, as Ansible's `win_dsc` doesn't: `Invoke-DscResource` works whatever its refresh mode is. If the LCM also applies a configuration of its own, the two can fight over the same settings; Ansible's docs suggest disabling the LCM for that reason.

**Requirements.** Windows PowerShell 5.1, which every supported Windows Server has, and WinRM's HTTP listener, which the DSC engine is reached through: `winrm quickconfig` sets it up. Without it, the plan fails and says so. PowerShell 7 isn't used, as Ansible's `win_dsc` doesn't support it. The resource runs as SYSTEM unless `PsDscRunAsCredential` says otherwise. A composite resource is refused.

## Removal

By default, deleting a `windows_dsc` step leaves the host as it is. With `on_remove = "absent"`, removal runs Set with the key and required properties and `Ensure = "Absent"`, for a resource that declares `Ensure`; a step for one that doesn't is refused at apply. A step with `credentials_wo` can't use `"absent"`, since the credentials are gone by the time the step is removed.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_dsc` tasks for a built-in resource (`Archive`, `Environment`, `File`, `Group`, `Log`, `Package`, `Registry`, `Service`, `User`, `WindowsFeature`, `WindowsOptionalFeature`, `WindowsProcess`) into `windows_dsc` steps with `module_name = "PSDesiredStateConfiguration"`, each option as a property and `item_name` as `Name`. These stay a TODO, with the reason:

- a resource from another module, since `win_dsc` finds it by name alone and `windows_dsc` needs `module_name`;
- a credential, which `win_dsc` takes as two options ending in `_username` and `_password`: write `credentials_wo` by hand;
- a value the converter can't fill in, such as a variable from the inventory;
- the `Script` resource, whose properties are code.
