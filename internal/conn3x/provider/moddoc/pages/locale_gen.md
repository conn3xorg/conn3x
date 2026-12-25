Use `locale_gen` to generate a locale on a host without changing its system `LANG`. To also make a locale the host's `LANG`, use [`locale`](locale.md).

## Example usage

Generate an extra UTF-8 locale on Debian or Ubuntu while leaving the host's `LANG` untouched:

```hcl
step "locales" {
  package {
    name = "locales"
  }
}

step "german_locale" {
  locale_gen {
    name = "de_DE.UTF-8"
  }
}
```

Remove a generated locale:

```hcl
step "german_locale" {
  locale_gen {
    name  = "de_DE.UTF-8"
    state = "absent"
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x runs `locale -a` and compares encodings the way `locale -a` spells them, so `de_DE.UTF-8` matches `de_DE.utf8`.

**Generating and removing.** On Debian and Ubuntu, `state = "present"` uncomments the locale's line in `/etc/locale.gen` (or appends it if missing), so a later `locale-gen` keeps it, and builds just that locale with `localedef`, the way `locale-gen` builds each line. It doesn't run a full `locale-gen`, which would delete compiled locales that `/etc/locale.gen` doesn't list, such as ones made with `localedef` or from `locales-all`. A `/etc/locale.gen` line that names the locale with no charset is refused instead of silently building ASCII. `state = "absent"` comments the line out in `/etc/locale.gen` and removes only that locale from `/usr/lib/locale/locale-archive` with `localedef --delete-from-archive` (or removes its unowned directory under `/usr/lib/locale`). Package-owned locales (such as Ubuntu `language-pack-*` entries in `/var/lib/locales/supported.d` or `locales-all` directories) and built-ins (`C`, `POSIX`, `C.UTF-8`) are never edited or deleted; `state = "absent"` fails and names the package to manage with a [`package`](package.md) step instead. Conn3x reads `locale -a` back after generating or removing and restores `/etc/locale.gen` if the change didn't take.

**Red Hat family.** On Rocky Linux, RHEL and Fedora there is no `locale-gen`: locales come from `glibc-langpack-<language>` packages. If the locale is already installed, `state = "present"` succeeds without changes; otherwise the step fails and names the `glibc-langpack-*` package to manage with a [`package`](package.md) step.

## Removal

`on_remove` defaults to `"forget"`, which leaves the locale as it is when you delete the step from your circuit. Set `on_remove = "delete"` to remove the generated locale on destroy. On hosts without `locale-gen` (such as the Red Hat family), or for built-in locales (`C`, `POSIX`, `C.UTF-8`), destroying with `on_remove = "delete"` warns and forgets the step rather than failing destroy.

## From Ansible

`conn3x convert ansible` maps `community.general.locale_gen` tasks (including lists of locales in `name` and `state: absent`) to `locale_gen` steps.
