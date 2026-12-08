conf:
  file.managed:
    - name: /etc/app.conf
    - contents: x

full:
  service.running:
    - name: app1
    - full_restart: True
    - watch:
      - file: conf

delayed:
  service.running:
    - name: app2
    - init_delay: 5
    - watch:
      - file: conf

enabled:
  service.enabled:
    - name: app3
    - watch:
      - file: conf

both:
  service.running:
    - name: app4
    - watch:
      - file: conf
    - listen:
      - file: conf

listen-dead:
  service.dead:
    - name: app5
    - listen:
      - file: conf

listen-file:
  file.managed:
    - name: /etc/other.conf
    - contents: y
    - listen:
      - file: conf

onchanges-pkg:
  pkg.installed:
    - name: tool
    - onchanges:
      - file: conf

unguarded:
  cmd.run:
    - name: /usr/local/bin/setup

guarded-onchanges:
  cmd.run:
    - name: /usr/local/bin/migrate
    - unless: test -e /var/lib/app/migrated
    - onchanges:
      - file: conf

runas:
  cmd.run:
    - name: whoami
    - runas: nobody
    - creates: /tmp/runas

shelled:
  cmd.run:
    - name: echo hi
    - shell: /bin/bash
    - creates: /tmp/shelled

relative:
  cmd.run:
    - name: make
    - creates: build/out

func-guard:
  cmd.run:
    - name: /bin/true
    - unless:
      - fun: file.file_exists
        path: /tmp/func

commented-guard:
  cmd.run:
    - name: /bin/true
    - unless: 'test -e /tmp/commented # done'

relative-cwd:
  cmd.run:
    - name: /bin/true
    - cwd: srv
    - creates: /tmp/relative-cwd

numeric-env:
  cmd.run:
    - name: /bin/true
    - env:
        PORT: 8080
    - creates: /tmp/numeric-env

watches-review:
  service.running:
    - name: app6
    - watch:
      - cmd: unguarded

reload-text:
  service.running:
    - name: app7
    - reload: maybe
    - watch:
      - file: conf

names-svc:
  service.running:
    - names:
      - app8
      - app9
    - watch:
      - file: conf

sites:
  file.managed:
    - names:
      - /etc/s1
      - /etc/s2
    - contents: s

each-site:
  cmd.run:
    - name: /bin/true
    - onchanges:
      - file: sites

