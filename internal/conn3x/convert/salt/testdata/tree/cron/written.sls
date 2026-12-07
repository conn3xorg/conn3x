# salt.gen.py applies this SLS with Salt and puts the crontabs it wrote in
# cron.salt.json, which TestCronMatchesSalt holds the converted steps to.
backup:
  cron.present:
    - name: /usr/local/bin/backup.sh --all
    - minute: 15
    - hour: 3
    - identifier: nightly-backup
    - comment: Nightly backup

/usr/local/bin/weekday-report:
  cron.present:
    - minute: '*/10'
    - hour: 8-18
    - dayweek: MON-FRI
    - user: nobody

warm-cache:
  cron.present:
    - name: '  /usr/local/bin/warm-cache  '
    - special: '@reboot'
    - commented: False

monthly:
  cron.present:
    - name: /usr/local/bin/rotate
    - minute: 0
    - hour: 0
    - daymonth: 1
    - month: 1,7
    - identifier: False
