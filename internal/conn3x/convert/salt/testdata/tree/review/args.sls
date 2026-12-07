pinned:
  pkg.installed:
    - name: nginx
    - version: "1.26.3"

from-backports:
  pkg.installed:
    - name: tmux
    - fromrepo: bookworm-backports

again:
  pkg.installed:
    - name: less
    - reinstall: True

unheld:
  pkg.installed:
    - name: mariadb-server
    - hold: False

some-removed:
  pkg.removed:
    - name: ftp
    - version: "0.17"

yes-enable:
  service.running:
    - name: crond
    - enable: yes

reloading:
  service.running:
    - name: haproxy
    - reload: True

guarded:
  pkg.installed:
    - name: zsh
    - unless: test -x /usr/bin/zsh

/etc/motd:
  file.symlink:
    - target: /etc/issue

pinned-pkgs:
  pkg.installed:
    - pkgs:
      - bash: "5.2"

names-and-pkgs:
  pkg.installed:
    - names:
      - one
    - pkgs:
      - two
