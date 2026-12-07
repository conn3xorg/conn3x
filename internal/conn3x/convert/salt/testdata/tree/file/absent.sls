/etc/app/legacy.conf:
  file.absent

old-cache:
  file.absent:
    - name: /var/cache/app/old
