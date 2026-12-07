include:
  - inc.base
  - .extra

exclude:
  - id: dropped
  - sls: inc.gone

extend:
  base-svc:
    service.running:
      - enable: True

own:
  pkg.installed:
    - name: own
