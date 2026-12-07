no-root-login:
  file.replace:
    - name: /etc/ssh/sshd_config
    - pattern: '^#?PermitRootLogin .*$'
    - repl: PermitRootLogin no

/etc/app/listen.conf:
  file.replace:
    - pattern: '^listen ([a-z.]+):80$'
    - repl: 'listen \1:8080 $HOME'
    - flags:
      - MULTILINE
    - count: 0
    - bufsize: file
    - backup: False
    - show_changes: False
    - not_found_content: unused

mirrors:
  file.replace:
    - names:
      - /etc/app/a.repo
      - /etc/app/b.repo
    - pattern: 'old\.example\.com'
    - repl: new.example.com
    - flags: 8
    - backup: .orig

literal:
  file.replace:
    - name: /etc/app/paths
    - pattern: 'C:old'
    - repl: 'C:\new\1'
    - backslash_literal: True
    - backup: ''
