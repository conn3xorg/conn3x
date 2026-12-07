percent:
  cron.present:
    - name: date +%F >> /tmp/dates

disabled:
  cron.present:
    - name: /usr/local/bin/off
    - commented: True

randomly:
  cron.present:
    - name: /usr/local/bin/sometime
    - minute: random

ranged:
  cron.present:
    - name: /usr/local/bin/between
    - hour: '2:5'

macro:
  cron.present:
    - name: /usr/local/bin/often
    - special: '@every_minute'

with-env:
  cron.present:
    - name: /usr/local/bin/envy
    - env: [{MAILTO: ops@example.com}]

listed:
  cron.present:
    - names: [/usr/local/bin/a, /usr/local/bin/b]

same-file:
  cron.present:
    - name: /usr/local/bin/one
    - identifier: shared

same_file:
  cron.present:
    - name: /usr/local/bin/two
    - identifier: shared
