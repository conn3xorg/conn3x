tmpl-jinja:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/motd
    - template: jinja

tmpl-mako:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/motd
    - template: mako

from-pillar:
  file.managed:
    - name: /etc/a
    - contents_pillar: app:key

from-grains:
  file.managed:
    - name: /etc/a
    - contents_grains: motd

both:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/motd
    - contents: hello

neither:
  file.managed:
    - name: /etc/a

fallback:
  file.managed:
    - name: /etc/a
    - source:
      - salt://file/files/nope
      - salt://file/files/motd

on-minion:
  file.managed:
    - name: /etc/a
    - source: /srv/local/a

ftp:
  file.managed:
    - name: /etc/a
    - source: ftp://example.com/a
    - source_hash: 6809dd0b3ec45fd6e992c19071d6b5253aed3ead7bf0686885a51d85c6643c66

saltenv:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/motd?saltenv=dev

outside:
  file.managed:
    - name: /etc/a
    - source: salt://file/../../a

missing:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/nope

binary:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/binary

decomposed:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/nfd

no-hash:
  file.managed:
    - name: /etc/a
    - source: https://example.com/a

md5:
  file.managed:
    - name: /etc/a
    - source: https://example.com/a
    - source_hash: md5=79eef25f9b0b2c642c62b7f737d4f53f

hash-file:
  file.managed:
    - name: /etc/a
    - source: https://example.com/a
    - source_hash: https://example.com/SHA256SUMS

login:
  file.managed:
    - name: /etc/a
    - source: https://me:secret@example.com/a
    - source_hash: 6809dd0b3ec45fd6e992c19071d6b5253aed3ead7bf0686885a51d85c6643c66

unverified:
  file.managed:
    - name: /etc/a
    - source: https://example.com/a
    - skip_verify: True

etag:
  file.managed:
    - name: /etc/a
    - source: https://example.com/a
    - use_etag: True

no-replace:
  file.managed:
    - name: /etc/a
    - contents: hello
    - replace: False

no-create:
  file.managed:
    - name: /etc/a
    - contents: hello
    - create: False

backed-up:
  file.managed:
    - name: /etc/a
    - contents: hello
    - backup: minion

keep-mode:
  file.managed:
    - name: /etc/a
    - source: salt://file/files/motd
    - mode: keep

hex-mode:
  file.managed:
    - name: /etc/a
    - contents: hello
    - mode: 0x1a4

parents-owned:
  file.managed:
    - name: /etc/a
    - contents: hello
    - mode: 644
    - user: app
    - makedirs: True

parents-mode:
  file.managed:
    - name: /etc/a
    - contents: hello
    - mode: 640
    - makedirs: True

checked:
  file.managed:
    - name: /etc/sudoers
    - contents: hello
    - check_cmd: visudo -c -f

relative:
  file.managed:
    - name: etc/a
    - contents: hello

home:
  file.managed:
    - name: ~/a
    - contents: hello

no-lines:
  file.managed:
    - name: /etc/a
    - contents: []

number:
  file.managed:
    - name: /etc/a
    - contents: 42

decomposed-contents:
  file.managed:
    - name: /etc/a
    - contents: "café"

yes-follow:
  file.managed:
    - name: /etc/a
    - contents: hello
    - follow_symlinks: yes

not-empty:
  file.managed:
    - name: /etc/a
    - contents: ""
    - allow_empty: False

cleaned:
  file.directory:
    - name: /srv/a
    - clean: True

forced:
  file.directory:
    - name: /srv/a
    - force: True

followed:
  file.directory:
    - name: /srv/a
    - follow_symlinks: True

recurse-mode:
  file.directory:
    - name: /srv/a
    - dir_mode: 755
    - file_mode: 644
    - recurse:
      - mode

recurse-ignore:
  file.directory:
    - name: /srv/a
    - user: app
    - recurse:
      - user
      - ignore_dirs

recurse-unset:
  file.directory:
    - name: /srv/a
    - recurse:
      - user

recurse-part:
  file.directory:
    - name: /srv/a
    - user: app
    - group: app
    - recurse:
      - group

recurse-text:
  file.directory:
    - name: /srv/a
    - user: app
    - recurse: user

dir-parents:
  file.directory:
    - name: /srv/a/b
    - user: app
    - makedirs: True

dir-mode:
  file.directory:
    - name: /srv/a
    - mode: u+rwx

depth:
  file.directory:
    - name: /srv/a
    - max_depth: 1

remove-root:
  file.absent:
    - name: /
