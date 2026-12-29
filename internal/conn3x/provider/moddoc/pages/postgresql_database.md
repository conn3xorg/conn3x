Use `postgresql_database` to make sure the PostgreSQL server on a host has a database, and who owns it. Conn3x runs `psql` on the host as the `postgres` user, so nothing on your machine needs a database driver or a route to port 5432.

## Example usage

A database for the app, owned by its role. The role has to exist first:

```hcl
step "app_role" {
  postgresql_role {
    name        = "app"
    password_wo = "use an ephemeral variable here"
  }
}
```

```hcl
step "app_db" {
  postgresql_database {
    name     = "app"
    owner    = "app"
    encoding = "UTF8"
  }
}
```
An app's database with the pieces most apps need around it, in one run: the owning role, the database, and the `pgcrypto` extension inside it. The steps run in the order they're written, so the role exists before the database names it, and the database exists before the extension goes in:

```hcl
step "app_role" {
  postgresql_role {
    name        = "app"
    password_wo = "use an ephemeral variable here"
  }
}

step "app_db" {
  postgresql_database {
    name     = "app"
    owner    = "app"
    encoding = "UTF8"
  }
}

step "app_crypto" {
  postgresql_extension {
    name     = "pgcrypto"
    database = "app"
  }
}
```

If `pgcrypto`'s files aren't on the host, the extension step fails and says to install the package that ships it in an earlier `package` step.

A scratch database that goes away with its step. PostgreSQL won't drop it while anyone's connected, so the apply that removes it fails until they've gone:

```hcl
step "scratch_db" {
  postgresql_database {
    name      = "scratch"
    on_remove = "delete"
  }
}
```
<!-- reference -->
## How it works

**What the host needs.** PostgreSQL has to be installed and running, and `psql` has to be on the host. Conn3x runs it with `runuser -u postgres`, which needs root, so set `become = true` in the circuit's `ssh` block unless you log in as root. Every statement goes to `psql` on stdin, never on a command line.

**Reading.** On every plan, Conn3x reads the database's owner and encoding from `pg_database`. `in_sync` is true when the database exists and has what you set. Anything you leave unset isn't compared. Encodings are compared without regard to case, so `utf8` matches the `UTF8` PostgreSQL reports.

**Applying.** A missing database is made with `CREATE DATABASE`, with `OWNER` when you set `owner`. An existing one whose owner differs gets `ALTER DATABASE ... OWNER TO`. Conn3x then reads the database again, and if it still doesn't match, the apply fails with `database <name> isn't as set after the change`, naming the owner and encoding the server kept.

**Drift.** If someone hands the database to another role, the next plan shows it out of sync and the apply gives it back. If someone drops it, the next apply makes it again, empty. Once it matches, a plan shows no changes and the apply sends nothing to the server.

**Encoding.** A new database with `encoding` is made from `template0`, which takes any encoding. PostgreSQL can't change a database's encoding afterwards. A database that already has another one is out of sync, so every plan shows an update, and every apply fails with `database <name> is <encoding>, and PostgreSQL can't change a database's encoding`. Dump it, make it again with the new encoding, and restore.

**Changes.** Changing `owner` hands the database to that role. Changing `name` doesn't rename anything: Conn3x makes a new, empty database, and `on_remove` decides what happens to the old one.

## Common errors

- `psql isn't installed on the host; install PostgreSQL before this step`: there's no `psql` on the host.
- `the host has no postgres user; install the PostgreSQL server before this step`: the client is there but the server isn't.
- `running psql as the postgres user needs root; set become = true in the ssh block`: the login isn't root and `become` isn't set.
- `database app is SQL_ASCII, and PostgreSQL can't change a database's encoding; dump it, make it again with UTF8, and restore`: the database already exists with another encoding. See **Encoding** above.
- `database name "..." is longer than PostgreSQL's 63 bytes, so the server would cut it short`: `conn3x validate` catches it, and an `encoding` that isn't letters, digits and `_`.
- `psql: ...`: anything else PostgreSQL refuses, such as an `owner` role that doesn't exist, comes back with the server's message. Errors are terse, so they never quote the statement.

## Platforms

Tested on every change with the distribution's own PostgreSQL server on Rocky Linux 10, Fedora 45, Ubuntu 24.04 and Debian 13. The test makes the database owned by its role with `UTF8`, checks both in `pg_database`, and checks that a second plan has no changes.

## Removal

When you delete a `postgresql_database` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the database. `"delete"` drops it and everything in it, which can't be undone. PostgreSQL refuses while anyone is connected to it. Conn3x never drops `postgres`, `template0` or `template1`.
