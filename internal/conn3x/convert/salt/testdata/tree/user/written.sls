# salt.gen.py applies this SLS with Salt and puts the users and groups it
# made in user.salt.json, which TestUserMatchesSalt holds the converted
# steps to. The passwords are made up for the test.
c3xops:
  group.present:
    - gid: 4100

c3xdev:
  group.present: []

c3xsys:
  group.present:
    - system: True

c3xalice:
  user.present:
    - uid: 4101
    - gid: c3xops
    - groups: [c3xdev, c3xsys]
    - home: /home/c3x-alice
    - shell: /bin/sh
    - fullname: Alice Example
    - expire: 20000
    - allow_uid_change: True
    - allow_gid_change: True
    - password: $6$c3xsalt$YYAO53OGy8VMOcluzRThQpEuXxTD.ZctHvOcTocgL6SO6AMNjMXx7YdZ7jFixNeyTOiqiK0eMnznsxyULPK4C.

c3xbob:
  user.present:
    - createhome: False
    - system: True
    - shell: /usr/sbin/nologin

# Salt's default remove_groups: True takes dave out of c3xsys, and
# remove_groups: False leaves carol in it.
c3xcarol-first:
  user.present:
    - name: c3xcarol
    - groups: [c3xsys]

c3xcarol:
  user.present:
    - groups: [c3xdev]
    - remove_groups: False
    - password: c3x-test
    - hash_password: True
    - enforce_password: False

c3xdave-first:
  user.present:
    - name: c3xdave
    - groups: [c3xdev, c3xsys]

c3xdave:
  user.present:
    - groups: [c3xdev]

c3xeve:
  user.present:
    - names: [c3xeve, c3xfay]
    - expire: -1
    - fullname: Eve
