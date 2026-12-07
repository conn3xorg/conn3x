appended:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - append_if_not_found: True

prepended:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - prepend_if_not_found: True

maybe-missing:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - ignore_if_missing: True

yes-missing:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - ignore_if_missing: yes

yes-literal:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - backslash_literal: yes

no-pattern:
  file.replace:
    - name: /etc/a
    - repl: y

no-repl:
  file.replace:
    - name: /etc/a
    - pattern: x

number-repl:
  file.replace:
    - name: /etc/a
    - pattern: port
    - repl: 8080

counted:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - count: 1

null-count:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - count: ~

ignorecase:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - flags: IGNORECASE

dotall:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - flags: [MULTILINE, DOTALL]

no-flags:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - flags: 0

buffered:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - bufsize: 0

encoded:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - encoding: utf-8

same:
  file.replace:
    - name: /etc/a
    - pattern: '^x'
    - repl: '^x'

digit:
  file.replace:
    - name: /etc/a
    - pattern: 'port \d+'
    - repl: port 80

lookahead:
  file.replace:
    - name: /etc/a
    - pattern: 'a(?=b)'
    - repl: c

empty-match:
  file.replace:
    - name: /etc/a
    - pattern: 'x*'
    - repl: y

accented:
  file.replace:
    - name: /etc/a
    - pattern: 'café'
    - repl: cafe

one-dot:
  file.replace:
    - name: /etc/a
    - pattern: 'a.c'
    - repl: abc

lazy:
  file.replace:
    - name: /etc/a
    - pattern: 'x.+?y'
    - repl: z

two-stars:
  file.replace:
    - name: /etc/a
    - pattern: '^(.*)=(.*)$'
    - repl: '\2=\1'

no-group:
  file.replace:
    - name: /etc/a
    - pattern: '(a)'
    - repl: '\3'

odd-escape:
  file.replace:
    - name: /etc/a
    - pattern: a
    - repl: '\q'

lone-backslash:
  file.replace:
    - name: /etc/a
    - pattern: a
    - repl: 'b\'

grows:
  file.replace:
    - name: /etc/a
    - pattern: foo
    - repl: foobar

backup-true:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - backup: True

owned:
  file.replace:
    - name: /etc/a
    - pattern: x
    - repl: y
    - user: root
