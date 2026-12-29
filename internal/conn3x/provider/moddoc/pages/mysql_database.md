Use `mysql_database` to make an application's database in the MySQL or MariaDB server on a host. Conn3x runs the `mysql` client on the host as root, so nothing on your machine needs a database driver or a route to port 3306.

## Example usage

A database with the character set most apps want:

```hcl
step "app_db" {
  mysql_database {
    name      = "app"
    charset   = "utf8mb4"
    collation = "utf8mb4_unicode_ci"
  }
}
```

Drop it when the step is removed:

```hcl
step "scratch_db" {
  mysql_database {
    name      = "scratch"
    on_remove = "delete"
  }
}
```
A whole database server for one app on a Rocky Linux or Debian host: install MariaDB, start it, then make the database and the app's account. The steps run in the order they're written, so the server is up before the first statement reaches it:

```hcl
step "mariadb" {
  package {
    name = "mariadb-server"
  }
}

step "mariadb_running" {
  service {
    name    = "mariadb"
    state   = "started"
    enabled = true
  }
}

step "app_db" {
  mysql_database {
    name      = "app"
    charset   = "utf8mb4"
    collation = "utf8mb4_bin"
  }
}

step "app_user" {
  mysql_user {
    name        = "app"
    host        = "127.0.0.1"
    password_wo = "use an ephemeral variable here"
    grants = {
      app = ["ALL PRIVILEGES"]
    }
  }
}
```
<!-- reference -->
## How it works

**What the host needs.** MySQL or MariaDB has to be installed and running. Conn3x logs in as root over the server's socket, which is how both servers set up root at install, so set `become = true` in the circuit's `ssh` block unless you log in as root. Every statement goes to the client on stdin, never on a command line.

**Reading.** On every plan, Conn3x reads the database's default character set and collation from `information_schema.SCHEMATA`. `in_sync` is true when the database exists and has what you set; anything you leave unset isn't compared. Names are compared without regard to case, so `UTF8MB4` matches `utf8mb4`.

**Applying.** A missing database is made with `CREATE DATABASE`, with `CHARACTER SET` and `COLLATE` when you set them. An existing one that differs gets `ALTER DATABASE`. Conn3x then reads the database again, and if it still doesn't match, the apply fails with `database <name> isn't as set after the change`, naming the character set and collation the server kept.

**Drift.** If someone drops the database, the next plan sees it's missing and the apply makes it again, empty. If someone changes its defaults, the next plan changes them back. Once it matches, a plan shows no changes and the apply sends nothing to the server.

**Character set and collation.** Leave them unset and a new database gets the server's defaults, and an existing one keeps its own. Changing either one runs `ALTER DATABASE`, which changes the default for tables made afterwards. Tables already there keep theirs.

**Changes.** Changing `name` makes a new database, and `on_remove` decides what happens to the old one.

## Common errors

- `the mysql client isn't installed on the host; install MySQL or MariaDB before this step`: there's no `mariadb` or `mysql` command. Conn3x tries `mariadb` first, then `mysql`.
- `the server refused root over its socket; ...`: the login isn't root, or root's socket login was changed to a password. Set `become = true`, and keep root's socket login.
- `the server isn't answering on its socket; start it before this step`: the server is installed but not running. Add a `service` step before this one.
- `charset "utf8-mb4" isn't a charset name, such as utf8mb4`: character set and collation names are letters, digits and `_`, up to 64. `conn3x validate` catches it. So does a `name` over 64 characters.

## Platforms

Tested on every change with the distribution's own server: MySQL on Ubuntu 24.04, and MariaDB on Debian 13, Rocky Linux 10 and Fedora 45. The test makes the database with `utf8mb4` and `utf8mb4_bin`, checks both, and checks that a second plan has no changes.

## Removal

When you delete a `mysql_database` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the database. `"delete"` drops it and every table in it. Conn3x never drops `mysql`, `information_schema`, `performance_schema` or `sys`.
