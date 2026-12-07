include:
  - inc.gone

base-pkg:
  pkg.installed:
    - name: base

base-svc:
  service.running:
    - name: base
    - require:
      - pkg: base-pkg

dropped:
  pkg.installed: []
