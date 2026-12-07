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
