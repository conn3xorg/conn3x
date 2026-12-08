app_pkg:
  pkg.installed:
    - name: {{ salt['pillar.get']('pkg_name', 'vim') }}

app_group:
  group.present:
    - name: {{ pillar.get('app:name') }}

app_user:
  user.present:
    - name: "{{ pillar['app']['owner'] }}"

app_conf:
  file.managed:
    - name: /etc/app.conf
    - source: salt://app.conf.j2
    - template: jinja
