# Salt restarts c3x-a right after it when a.conf changed and c3x-a didn't,
# reloads c3x-b the same way for b.conf, and restarts c3x-c, which listens
# to c.conf, once every state has run. after runs when a.conf or c.conf
# changed, and guarded while made is missing, skip isn't there and halt
# isn't.
a.conf:
  file.managed:
    - name: /tmp/conn3x-salt-watch/a.conf
    - contents: a

c3x-a:
  service.running:
    - watch:
      - file: a.conf

b.conf:
  file.managed:
    - name: /tmp/conn3x-salt-watch/b.conf
    - contents: b

c3x-b:
  service.running:
    - reload: True
    - watch:
      - file: b.conf

c.conf:
  file.managed:
    - name: /tmp/conn3x-salt-watch/c.conf
    - contents: c
    - listen_in:
      - service: c3x-c

c3x-c:
  service.running: []

after:
  cmd.run:
    - name: echo after >> /tmp/conn3x-salt-watch/log
    - onchanges:
      - file: a.conf
      - file: c.conf

guarded:
  cmd.run:
    - name: echo guarded >> log && touch made
    - cwd: /tmp/conn3x-salt-watch
    - creates: /tmp/conn3x-salt-watch/made
    - unless: test -e skip
    - onlyif: test ! -e halt
