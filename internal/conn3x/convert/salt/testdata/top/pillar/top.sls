# The pillar top.sls targets salt.gen.py top compiles each minion's pillar
# from, before it matches top.sls's grain and pillar targets.
base:
  '*':
    - common
  'web*':
    - front
  'mon*':
    - mon
  'G@os_family:RedHat':
    - redhat
  'db*':
    - db
