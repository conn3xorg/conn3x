# salt.gen.py applies this SLS with Salt and puts what Salt wrote in
# written.salt.json, which TestWrittenMatchesSalt holds the converted
# steps to.
/tmp/conn3x-salt-written/etc:
  file.directory:
    - makedirs: True

/tmp/conn3x-salt-written/etc/motd:
  file.managed:
    - source: salt://file/files/motd
    - mode: 644

/tmp/conn3x-salt-written/etc/raw:
  file.managed:
    - source: salt://file/files/raw

/tmp/conn3x-salt-written/etc/crlf:
  file.managed:
    - contents: "one\r\ntwo"
    - mode: '0640'

/tmp/conn3x-salt-written/etc/list:
  file.managed:
    - contents:
      - "a b"
      - c
    - mode: "600"

/tmp/conn3x-salt-written/etc/trimmed:
  file.managed:
    - contents: "x\n\n"
    - contents_newline: False
    - mode: 0o600

/tmp/conn3x-salt-written/etc/empty:
  file.managed:
    - contents: ""

/tmp/conn3x-salt-written/etc/setgid:
  file.managed:
    - contents: setgid
    - mode: 2755
    - follow_symlinks: False

/tmp/conn3x-salt-written/var:
  file.directory:
    - dir_mode: 750
    - mode: 700

/tmp/conn3x-salt-written/var/shared:
  file.directory:
    - mode: 2775

/tmp/conn3x-salt-written/var/owned:
  file.directory:
    - user: root
    - group: root
    - recurse:
      - user
      - group

/tmp/conn3x-salt-written/edit:
  file.directory: []

# file.replace below edits each of these as Salt does by default: bytes,
# MULTILINE, every match.
/tmp/conn3x-salt-written/edit/sshd:
  file.managed:
    - contents: "#PermitRootLogin yes\nPort 22\n"
    - mode: 600

sshd-root:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/sshd
    - pattern: '^#?PermitRootLogin .*$'
    - repl: 'PermitRootLogin\tno'
    - backup: False

/tmp/conn3x-salt-written/edit/listen:
  file.managed:
    - contents: "listen app.example.com:80\nlisten db:80 # keep\n"
    - mode: 644

listen-port:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/listen
    - pattern: '^listen ([a-z.]+):80$'
    - repl: 'listen \1:8080 $HOME'
    - flags: [multiline]
    - bufsize: file
    - count: 0
    - backup: ''

/tmp/conn3x-salt-written/edit/named:
  file.managed:
    - source: salt://file/files/crlf
    - mode: 644

named-groups:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/named
    - pattern: '(?P<k>[a-z]+)=(?P<v>[0-9]+)(\r)$'
    - repl: '\g<v>:\g<k>\3'
    - flags: 8
    - backup: False

/tmp/conn3x-salt-written/edit/accents:
  file.managed:
    - contents: "name=José\ncity=Zürich#ünï\n"
    - mode: 644

accents-name:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/accents
    - pattern: '^name=(.*)$'
    - repl: 'who=\1'
    - backup: False

accents-comment:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/accents
    - pattern: '#[^#\n]+$'
    - repl: '#gone'
    - backup: False

/tmp/conn3x-salt-written/edit/comments:
  file.managed:
    - contents: "#one\nkeep\n#two\nC:old\n"
    - mode: 644

comments-gone:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/comments
    - pattern: '^#.*\n'
    - repl: ''
    - backup: False

comments-literal:
  file.replace:
    - name: /tmp/conn3x-salt-written/edit/comments
    - pattern: 'C:old'
    - repl: 'C:\new\1'
    - backslash_literal: True
    - backup: False
