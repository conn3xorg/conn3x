plain-a:
  pkg.installed: []

at-last:
  pkg.installed:
    - order: last

almost-last:
  pkg.installed:
    - order: -1

at-one:
  pkg.installed:
    - order: 1

at-first:
  pkg.installed:
    - order: first

plain-b:
  pkg.installed:
    - require:
      - at-last
