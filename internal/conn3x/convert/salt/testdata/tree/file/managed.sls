/etc/motd:
  file.managed:
    - source: salt://file/files/motd
    - user: root
    - group: root
    - mode: 644

app-conf:
  file.managed:
    - name: /etc/app/app.conf
    - contents: |
        listen = 8080
    - mode: '0640'
    - group: app
    - follow_symlinks: False

banner:
  file.managed:
    - name: /etc/issue.net
    - contents:
      - Authorised use only.
      - All activity is logged.
    - mode: 0644
    - makedirs: True

node-exporter:
  file.managed:
    - name: /opt/downloads/node_exporter-1.8.2.linux-amd64.tar.gz
    - source: https://github.com/prometheus/node_exporter/releases/download/v1.8.2/node_exporter-1.8.2.linux-amd64.tar.gz
    - source_hash: sha256=6809DD0B3EC45FD6E992C19071D6B5253AED3EAD7BF0686885A51D85C6643C66
    - mode: 0o644
    - user: prometheus

token-name:
  file.managed:
    - name: /etc/app/token-name
    - contents: deploy
    - contents_newline: False
    - dir_mode: 700

limits:
  file.managed:
    - names:
      - /etc/security/limits.d/90-app.conf
      - /etc/security/limits.d/91-app.conf
    - source: salt://file/files/limits.conf
    - source_hash: d41d8cd98f00b204e9800998ecf8427e
    - mode: 644
    - replace: True
    - backup: ''
    - show_changes: False
