# Salt tests conf for changes only once conf-pkg, which it requires, has
# run, so drain isn't the first state Salt runs.
drain:
  pkg.installed:
    - prereq:
      - pkg: conf

conf-pkg:
  pkg.installed: []

conf:
  pkg.installed:
    - require:
      - pkg: conf-pkg
