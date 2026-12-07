# Salt tests app-config and runs lb-disable before it only when it would
# change: on the first apply, not the second.
lb-disable:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/lb-disabled
    - contents: disabled
    - prereq:
      - file: app-config

app-config:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/app.conf
    - contents: v1

motd:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/motd
    - contents: hello
