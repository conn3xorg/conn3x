curl:
  pkg.installed: []

newest-jq:
  pkg.installed:
    - name: jq
    - version: latest

tools:
  pkg.installed:
    - pkgs:
      - git
      - tree

editors:
  pkg:
    - installed
    - names:
      - vim
      - nano

postgresql:
  pkg.installed:
    - hold: True

htop:
  pkg.installed:
    - refresh: True
