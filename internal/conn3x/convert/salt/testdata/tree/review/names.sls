pair:
  pkg.installed:
    - names:
      - pair-a
      - pair-b

early:
  pkg.installed:
    - order: 1
    - require:
      - pkg: pair-b
