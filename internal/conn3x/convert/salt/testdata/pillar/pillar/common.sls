# Its include is merged first, then its own keys over it: app:owner is
# common's, though users.sls, included through base, sets it too.
include:
  - base
app:
  name: demo
  owner: common
  port: 8080
  tags:
    - base
  nested:
    a: common
    b: common
pkgs:
  - curl
# pillar.get looks this key up whole; salt['pillar.get'] would walk it.
"app:name": colonkey
