# base is rendered already, so this include gives only base.sls's own
# keys, not users.sls's: app:owner stays common's.
include:
  - base
  - webusers
role: web
app:
  port: 80
  tags:
    - web
  nested:
    b: web
    c: web
pkg_name: nginx
