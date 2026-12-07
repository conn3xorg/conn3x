stop-app:
  pkg.installed:
    - prereq:
      - pkg: new-app

new-app:
  pkg.installed: []

after-stop:
  pkg.installed:
    - require:
      - pkg: stop-app
