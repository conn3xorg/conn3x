first:
  pkg.installed: []

second:
  pkg.installed: []

third:
  pkg.installed:
    - require_in:
      - pkg: first
