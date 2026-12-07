app-conf:
  pkg.installed:
    - name: app-conf

app:
  service.running:
    - watch:
      - pkg: app-conf

notifier:
  pkg.installed:
    - name: notifier
    - listen_in:
      - service: app

trigger:
  pkg.installed:
    - name: trigger
    - onchanges:
      - pkg: app-conf

fallback:
  pkg.installed:
    - name: fallback
    - onfail:
      - pkg: app-conf

copied:
  pkg.installed:
    - name: copied
    - use:
      - pkg: app-conf

anyof:
  pkg.installed:
    - name: anyof
    - require_any:
      - pkg: app-conf
      - pkg: trigger

globbed:
  pkg.installed:
    - name: globbed
    - require:
      - pkg: app-*

watcher:
  pkg.installed:
    - watch_in:
      - service: watched

watched:
  service.running: []

late-prereq:
  pkg.installed:
    - name: late-prereq
    - prereq:
      - pkg: notifier

watch-failed:
  pkg.installed:
    - name: watch-failed
    - onfail:
      - service: app

mixed:
  pkg.installed:
    - name: mixed
    - onfail:
      - pkg: app-conf
    - onfail_any:
      - pkg: copied

guarded:
  pkg.installed:
    - name: guarded
    - onfail:
      - pkg: app-conf

needs-rescue:
  pkg.installed:
    - name: needs-rescue
    - require:
      - pkg: guarded

rescue-requires:
  pkg.installed:
    - name: rescue-requires
    - onfail:
      - pkg: app-conf
    - require:
      - pkg: copied

both-kinds:
  pkg.installed:
    - name: both-kinds
    - prereq:
      - pkg: copied
    - onfail:
      - pkg: app-conf

held-rescue:
  pkg.installed:
    - name: held-rescue
    - hold: True
    - onfail:
      - pkg: app-conf

use-scalar:
  pkg.installed:
    - name: use-scalar
    - use: app-conf
