# Applied on Debian and on Rocky Linux by salt.gen.py jinja: which states
# each runs, and the template's bytes, are in jinja.salt.json and
# jinja-rpm.salt.json.
{% if grains['os_family'] == 'RedHat' %}
redhat:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/redhat
    - contents: on the Red Hat family
    - mode: '0644'
    - makedirs: True
{% elif grains.get('os_family') == "Debian" %}
debian:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/debian
    - contents: on the Debian family
    - mode: '0644'
    - makedirs: True
{% else %}
other:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/other
    - contents: on another family
    - mode: '0644'
    - makedirs: True
{% endif %}

{% if grains['os'] == 'Rocky' %}
# Only on Rocky Linux.
rocky:
  pkg.installed:
    - name: tar
{% endif %}
  {% if grains.os != 'Rocky' %}
not-rocky:
  file.directory:
    - name: /tmp/conn3x-salt-jinja/not-rocky
    - mode: '0755'
  {% endif %}
{% if grains['osmajorrelease'] == 10 %}
release-10:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/release-10
    - contents: release 10
    - mode: '0644'
    - makedirs: True
{% endif %}
{% if grains['os_family'] == 'Debian' %}
{% if grains['osmajorrelease'] != 10 %}
debian-not-10:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/debian-not-10
    - contents: Debian, not release 10
    - mode: '0644'
    - makedirs: True
{% endif %}
{% endif %}

motd:
  file.managed:
    - name: /tmp/conn3x-salt-jinja/motd
    - source: salt://jinja/files/motd.j2
    - template: jinja
    - mode: '0644'
    - makedirs: True
    - defaults:
        site: lab
        who: nobody
    - context:
        who: admins
