# prereq_in on a state with names: drain runs when either file would change.
sites:
  file.managed:
    - names:
      - /tmp/conn3x-salt-requisites/a.conf
      - /tmp/conn3x-salt-requisites/b.conf
    - contents: site
    - prereq_in:
      - file: drain

drain:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/drained
    - contents: drained
