{% set web = 'nginx' %}
web:
  pkg.installed:
    - name: {{ web }}
