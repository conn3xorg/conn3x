# use copies base-conf's arguments but name, names, order and requisites,
# and none a state sets itself; use_in copies the other way.
base-conf:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/base.conf
    - contents: base
    - mode: '0600'
    - require:
      - file: other

other:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/other.conf
    - contents: other
    - order: 5

copy:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/copy.conf
    - use:
      - file: base-conf

own-mode:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/own-mode.conf
    - mode: '0640'
    - use:
      - base-conf
      - file: other

pushed:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/pushed.conf
    - contents: pushed
    - user: root
    - use_in:
      - file: receiver

receiver:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/receiver.conf

# Named by its ID, which use doesn't replace with base-conf's name.
/tmp/conn3x-salt-requisites/by-id.conf:
  file.managed:
    - use:
      - file: base-conf
