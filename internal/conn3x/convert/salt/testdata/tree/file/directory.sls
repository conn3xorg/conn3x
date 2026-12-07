/srv/app:
  file.directory:
    - user: app
    - group: app
    - mode: 750

/srv/app/releases/:
  file.directory:
    - dir_mode: 2775
    - mode: 700
    - file_mode: 644

/var/log/app:
  file.directory:
    - user: app
    - group: adm
    - recurse:
      - user
      - group
      - silent

/opt/tools/bin:
  file.directory:
    - makedirs: True
