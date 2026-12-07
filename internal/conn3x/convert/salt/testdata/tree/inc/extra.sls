include:
  - ..nginx

extra:
  pkg.installed:
    - require:
      - sls: nginx
