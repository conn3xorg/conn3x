# watch on a state with no mod_watch, on pkg, on service.dead and on a
# guarded cmd.run only orders. x.conf and y.conf are both written before
# svc-x, so a flush after svc-x would restart svc-y early, and both
# handlers wait for the end. svc-z listens to x.conf and z.conf, and
# notify runs when x.conf, tool or z.conf changed.
x.conf:
  file.managed:
    - name: /etc/x.conf
    - contents: x
    - watch_in:
      - service: svc-x

y.conf:
  file.managed:
    - name: /etc/y.conf
    - contents: y
    - watch:
      - file: x.conf

tool:
  pkg.installed:
    - watch:
      - file: y.conf

svc-x:
  service.running:
    - name: x
    - enable: True

svc-y:
  service.running:
    - name: y
    - reload: True
    - watch:
      - file: y.conf
      - pkg: tool

stopped:
  service.dead:
    - name: old
    - watch:
      - file: x.conf

init:
  cmd.run:
    - name: /usr/local/bin/init
    - creates: /var/lib/init.done
    - watch:
      - file: x.conf

notify:
  cmd.run:
    - name: /usr/local/bin/notify "$LEVEL"
    - cwd: /srv/app
    - env:
      - LEVEL: info
    - onchanges_any:
      - file: x.conf
      - pkg: tool

z.conf:
  file.managed:
    - name: /etc/z.conf
    - contents: z
    - onchanges_in:
      - cmd: notify
    - listen_in:
      - service: svc-z

svc-z:
  service.running:
    - name: z
    - listen:
      - x.conf
