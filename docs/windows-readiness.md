# Windows modules: what each needs before it leaves experimental

Each `windows_*` module starts out experimental. That's honest, but it's also a reason teams won't try them, so this page says what "ready" means and where each module stands. The first 25 modules met every point in v0.19.0, and the five added in v0.20.0 did on 4 December 2026, after a run on an AWS EC2 Windows Server 2022 instance. Fifteen are experimental: the eight added in v0.28.0, `windows_choco_package`, `windows_download`, `windows_firewall_profile`, `windows_hostname`, `windows_line`, `windows_optional_feature`, `windows_timezone` and `windows_user_right`, and the five added in v0.53.0, `windows_audit_policy`, `windows_security_policy`, `windows_volume`, `windows_dsc` and `windows_pagefile`, and `windows_archive` and `windows_hotfix`, which are new. They pass on both runners but haven't been on a real server yet. The other 30 are out of experimental. A new module starts out experimental and joins the table with what it still needs. Pick a gap, and the linked issue says how to close it.

## What "ready" means

A module drops the experimental label when all of these hold:

1. **CI on both supported versions.** Its runner test passes on Windows Server 2022 and 2025. The `windows-host` job in `.github/workflows/windows.yml` runs on both since #568.
2. **A real circuit has used it** on a real Windows Server in a cloud or on someone's own hardware: an Azure example or test, a run on AWS EC2, or someone's report from their own servers.
3. **`import` works**, so a team can adopt what a server already has (#417).
4. **No open bug** labelled `windows` against it.
5. **Its page is complete:** what it does, an example, how removal works.

## Where each module stands

"Runner" is `test/windows/`, against GitHub-hosted Windows Server 2022 and 2025 runners. "Real server" is a circuit applied to a real Windows Server outside CI: an `examples/azure-*` config or `test/azure/` against Windows Server 2025 VMs on Azure, or the 4 December 2026 run on an AWS EC2 Windows Server 2022 instance. "Import" is whether `import` on a step can adopt what a server already has; "n/a" is a module that does something rather than owning something, so there's nothing to adopt.

| Module | Ready | Runner | Real server | Import | What's missing |
| --- | --- | --- | --- | --- | --- |
| `windows_acl` | yes | yes | yes | yes | |
| `windows_ad_domain` | yes | module-level: a child or a tree refused at its folder checks changes nothing and leaks no password | yes, through `azure-ad-child-domain`, a new tree beside it (#763), and `import` of both on their domain controllers | yes | |
| `windows_ad_domain_controller` | yes | module-level: a promotion refused at its folder checks changes nothing and leaks no password | yes, through `azure-ad-lab`, and from a workgroup server (#395) | yes | |
| `windows_ad_forest` | yes | yes | yes, and `import` on `azure-ad-lab`'s first domain controller | yes | |
| `windows_ad_group` | yes | module-level | yes, including scope and category changes (#408), 5,000 members (#407), members across a two-way forest trust (#621) and the lockout guard's global-catalog lookup (#622) | yes | |
| `windows_ad_ou` | yes | module-level | yes, and `import` on `azure-ad-lab`'s domain controller | yes | |
| `windows_ad_user` | yes | module-level | yes, and `import` on `azure-ad-lab`'s domain controller | yes | |
| `windows_directory` | yes | yes | yes | yes | |
| `windows_dns_client` | yes | yes | yes | yes | |
| `windows_domain_membership` | yes | module-level: a failed join changes nothing and leaks no password | yes, including `ou` (#396) and a 2022 host (#394) | yes | |
| `windows_feature` | yes | yes | yes | yes | |
| `windows_file` | yes | yes | yes | yes | |
| `windows_firewall_rule` | yes | yes | yes, through `azure-windows-fleet` | yes | |
| `windows_group` | yes | yes | yes, on an `azure-ad-lab` member server, with a domain user as a member | yes | |
| `windows_iis_app_pool` | yes | yes | yes, through `azure-windows-fleet` | yes | |
| `windows_iis_site` | yes | yes | yes, through `azure-windows-fleet` | yes | |
| `windows_package` | yes | yes | yes, through `azure-windows-fleet` | yes | |
| `windows_powershell` | yes | yes | yes | n/a | |
| `windows_reboot` | yes | yes | yes | n/a | |
| `windows_registry_value` | yes | yes | yes | yes | |
| `windows_environment` | yes | yes | yes, on AWS EC2 Windows Server 2022 (4 December 2026): apply, an empty second plan, a hand edit caught as drift, `import` in a fresh state with an empty plan after, and removal as its page says | yes | |
| `windows_path` | yes | yes | yes, on AWS EC2 Windows Server 2022 (4 December 2026): apply, an empty second plan, a hand edit caught as drift, `import` in a fresh state with an empty plan after, and removal as its page says | yes | |
| `windows_share` | yes | yes | yes, on AWS EC2 Windows Server 2022 (4 December 2026): apply, an empty second plan, a hand edit caught as drift, `import` in a fresh state with an empty plan after, and removal as its page says | yes | |
| `windows_certificate` | yes | yes | yes, on AWS EC2 Windows Server 2022 (4 December 2026): apply, an empty second plan, a hand edit caught as drift, `import` in a fresh state with an empty plan after, and removal as its page says, for a .cer in TrustedPeople | yes, for a .cer, .crt or .der; a .pfx refuses, since its password stays out of state | |
| `windows_dns_record` | yes | yes | yes, on AWS EC2 Windows Server 2022 (4 December 2026): apply, an empty second plan, a hand edit caught as drift, `import` in a fresh state with an empty plan after, and removal as its page says, on a standalone DNS server; not yet on a domain controller | yes | |
| `windows_scheduled_task` | yes | yes | yes, through `azure-windows-fleet` | yes | |
| `windows_service` | yes | yes | yes | yes | |
| `windows_update` | yes | reads only: an install on the runner is slow and pointless | yes, and an 8-month-behind Windows Server 2022 brought current with its cumulative and .NET updates (#583) | n/a | |
| `windows_user` | yes | yes | yes, on an `azure-ad-lab` member server | yes | |
| `windows_wait_for` | yes | yes | yes | n/a | |
| `windows_audit_policy` | no | yes | not yet | yes, in unit tests; not yet on a runner or a real server | a real server, and `import` tried on one |
| `windows_security_policy` | no | yes | not yet | yes, in unit tests; not yet on a runner or a real server | a real server, and `import` tried on one |
| `windows_volume` | no | yes | not yet | yes, in unit tests; not yet on a runner or a real server | a real server, and `import` tried on one |
| `windows_pagefile` | no | yes | not yet | yes, in unit tests; not yet on a runner or a real server | a real server, and `import` tried on one |
| `windows_dsc` | no | yes, with the `Environment` and `Registry` resources | not yet | no | a real server, and `import` |
| `windows_archive` | no | yes | not yet | n/a: it unpacks a zip once, guarded by `creates`, and owns nothing to adopt | a real server |
| `windows_hotfix` | no | reading and refusing only: an install needs a host that's behind and can reboot | not yet: `TestHotfixInstallOnEC2` is ready for one | no | an install on a real server, and `import` |
| `windows_choco_package` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |
| `windows_download` | no | yes | not yet | no | a real server, and `import` |
| `windows_firewall_profile` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |
| `windows_hostname` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |
| `windows_line` | no | yes | not yet | n/a: it owns one line, not the file | a real server |
| `windows_optional_feature` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |
| `windows_timezone` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |
| `windows_user_right` | no | yes | not yet | yes, on the runners | a real server, and `import` tried on one |

"Module-level" means the runner test drives the module's Go API, not a circuit step: for `windows_ad_group` on a real domain controller, and for the domain controller and membership modules on a workgroup runner, where a change can't succeed, since it needs a domain and a reboot. Those two show that a refused or failed change leaves the host as it was and keeps the passwords out of the error; `azure-ad-lab` runs the change itself.

## What's left across the board

- **`import`**: thirty-six modules import now, every one that owns something but `windows_line`, which owns one line rather than the file, so there's nothing to adopt, `windows_dsc` and `windows_download`, which don't import yet, and a `windows_certificate` step for a `.pfx`, whose certificate can only be read with its password (#1782). `windows_ad_domain`'s has been tried only in unit tests, not on a real child domain, and so has that of each v0.53.0 module that imports. The six v0.28.0 modules that import have been tried on the runners, not on a real server.

Windows Server 2022 runs in CI since #568, on the first try for every runner test.

Testers with their own Windows servers help with everything in the "Real server" column and with #351 and #464.
