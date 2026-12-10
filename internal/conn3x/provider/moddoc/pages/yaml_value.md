**Experimental.** New in v0.57.0. Fuzzed and reviewed, but not yet run against real-world config files at scale. See [maturity](/reference/maturity).

Use `yaml_value` to own one value in a YAML config file and leave the rest of it alone: a k3s server's TLS name, a Prometheus scrape interval, the image in a Compose file someone else maintains. Every byte the step doesn't own stays as it was, comments, indentation and quoting included, so a diff of the file shows only your change. The key and the value read exactly as they do in [`json_value`](json_value.md), so if you know one, you know both.

## Example usage

Set the first name k3s puts in its API certificate:

```hcl
step "k3s_tls_san" {
  yaml_value {
    path  = "/etc/rancher/k3s/config.yaml"
    key   = "tls-san[0]"
    value = jsonencode("k3s.example.com")
  }
}
```

Change how often Prometheus scrapes:

```hcl
step "scrape_interval" {
  yaml_value {
    path  = "/etc/prometheus/prometheus.yml"
    key   = "global.scrape_interval"
    value = jsonencode("30s")
  }
}
```

Pin a service's image in the second document of a file:

```hcl
step "web_image" {
  yaml_value {
    path     = "/srv/app/compose.yaml"
    document = 1
    key      = "services.web.image"
    value    = jsonencode("nginx:1.27")
  }
}
```

Take a key out:

```hcl
step "no_debug" {
  yaml_value {
    path  = "/etc/myapp/config.yaml"
    key   = "debug"
    state = "absent"
  }
}
```
<!-- reference -->
## How it works

**The key.** Mapping keys joined by dots, with `[n]` after one for a list element, counted from 0. A key with a dot or a bracket in its name can't be named.

**The value.** It's JSON text, so `jsonencode` keeps its type: `jsonencode(30)` is a number, `jsonencode("30")` a string, and `jsonencode(["a", "b"])` a list. Conn3x compares values, not text, so `8080`, `8080.0` and `0x1F90` are equal, and a mapping's keys can be in any order. An equal value is left as it's written. A different one is written where the old one was: a string keeps the old value's quotes where it can, plain or single-quoted, and is double-quoted when it needs to be, so a string holding a newline or `key: value` stays one string. A list or a mapping is written in flow style, such as `[a, b]`. Values are compared as YAML 1.2 reads them, so `enabled: yes` is the string `"yes"`: `jsonencode("yes")` leaves it alone, and `jsonencode(true)` rewrites it as `true`.

**Adding.** A missing key goes on its own line after the mapping's last key, indented as that key is, or, in a flow mapping such as `{a: 1}`, after its last value. Mappings missing on the way are made, in the style of the one they go in. A key with nothing after it, or `~` or `null`, as `server:` often is with its settings commented out, counts as an empty mapping: the new key goes on the line after it, indented two spaces deeper. That's where `yaml_value` differs from `json_value`, which stops at a `null`. Lists aren't: an index past the end of a list is an error, and so is an index into something that isn't there. A file with nothing but comments, or nothing at all, gets the key at the end, and an empty document, such as one that's only `---`, gets it where the document is, and so does a missing one with `create = true`; without it, a missing file is an error.

**Taking out.** `state = "absent"` removes the key with its value and its lines, and does nothing when the key isn't there. Comments after its value stay, however deep they're indented, and so do comments above the next key. A mapping left with no keys is written `{}`. Conn3x reads where the value ends from its text, quotes and brackets included, even when a quoted string runs on to lines that start with `#`; when it can't, it refuses rather than guess from indentation. In a flow mapping such as `{a: 1, b: 2}` written across lines, a comment between the key and its neighbours goes with the key. List elements can't be taken out.

**What it leaves alone.** Conn3x refuses, and changes nothing, rather than guess:

- a file with more than one document, separated by `---`, unless `document` says which;
- a key under an anchor (`&name`), through an alias (`*name`), or in a mapping that merges another in with `<<`, where one edit could change several places;
- replacing a value written across lines: a block scalar (`|` or `>`), a list or mapping in block style, or a plain string folded over two lines. Set what's in a block list or mapping one key or element at a time;
- a value with an explicit tag, such as `!!str 5`;
- a key that isn't a string, such as `1:`, in a mapping on the way;
- a key written as an explicit `? key`;
- a file that breaks lines with anything but `\n` or `\r\n`: a lone `\r`, U+0085, U+2028 or U+2029.

As a last check, Conn3x reads the edited file back before writing it. If anything but this one value would read differently, it stops and writes nothing. Taking a key out, it also checks each line it leaves between the key and what follows: one that isn't a comment, whose removal would change the file's data, stops it too, so no part of the value is left behind.

**The file.** It's read and written as [`line`](line.md) reads and writes, with the file's owner and mode kept, and it must be valid YAML before Conn3x touches it, so a tab in the indentation is an error. A file with Windows line endings keeps them, and a byte order mark stays. Numbers with an exponent are written as `1.0e+5`, and a plain `=` or `<<` string is quoted, so YAML 1.1 readers such as PyYAML read the file as YAML 1.2 readers do. Every plan reads the file again, so a value changed by hand shows the step out of sync, and the next apply puts it back.

## Removal

Deleting a `yaml_value` step leaves the value. With `on_remove = "delete"`, it takes the key out.
