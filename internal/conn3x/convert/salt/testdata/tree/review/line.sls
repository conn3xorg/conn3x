line-delete:
  file.line:
    - name: /etc/a
    - mode: delete
    - match: away

line-replace:
  file.line:
    - name: /etc/a
    - mode: replace
    - match: k=
    - content: k=2

line-end:
  file.line:
    - name: /etc/a
    - mode: insert
    - location: end
    - content: foo

line-between:
  file.line:
    - name: /etc/a
    - mode: Insert
    - after: A
    - before: B
    - content: foo

line-after:
  file.line:
    - name: /etc/a
    - mode: ensure
    - after: A
    - content: foo

line-before:
  file.line:
    - name: /etc/a
    - mode: insert
    - before: B
    - content: foo

line-nowhere:
  file.line:
    - name: /etc/a
    - mode: ensure
    - content: foo

line-no-mode:
  file.line:
    - name: /etc/a
    - content: foo

line-bad-mode:
  file.line:
    - name: /etc/a
    - mode: append
    - content: foo
