# Targets that overlap and set the same keys: a minion's later match wins
# a key, mappings merge all the way down, and lists are replaced.
base:
  '*':
    - common
  'web*':
    - web
  web1:
    - web1
  'db*':
    - db
  'L@web2,db1':
    - extra
  10.3.0.0/24:
    - match: ipcidr
    - mon
