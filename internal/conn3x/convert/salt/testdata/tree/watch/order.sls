# file has no mod_watch, so Salt reads b's watch as require before it
# orders states: t then takes a's order 1 and runs first. With watch's
# own weight, b's would hide a's, and other would run before t.
other:
  file.managed:
    - name: /tmp/conn3x-salt-watch/other
    - contents: other

t:
  file.managed:
    - name: /tmp/conn3x-salt-watch/t
    - contents: t

b:
  file.managed:
    - name: /tmp/conn3x-salt-watch/b
    - contents: b
    - watch:
      - file: t

a:
  file.managed:
    - name: /tmp/conn3x-salt-watch/a
    - contents: a
    - order: 1
    - require:
      - file: t
