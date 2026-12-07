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
