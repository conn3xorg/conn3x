gone:
  user.absent:
    - name: olduser

gone-group:
  group.absent:
    - name: oldgroup

gid-number:
  user.present:
    - gid: 100

uid-text:
  user.present:
    - uid: "1000"

optional:
  user.present:
    - optional_groups: [docker]

own-group:
  user.present:
    - usergroup: True

no-groups:
  user.present:
    - groups: []

primary-listed:
  user.present:
    - gid: wheel
    - groups: [wheel, adm]

comma:
  user.present:
    - fullname: Doe, Jane

not-a-hash:
  user.present:
    - password: c3x-plain-test

empty-password:
  user.present:
    - empty_password: True

dated:
  user.present:
    - expire: '2030-01-01'

mindays:
  user.present:
    - mindays: 7

moved-home:
  user.present:
    - home: /srv/moved
    - persist_home: True

from-name:
  user.present:
    - gid_from_name: True

group-members:
  group.present:
    - members: [alice, bob]

group-add:
  group.present:
    - addusers: [alice]

group-del:
  group.present:
    - delusers: [bob]

group-gid-0:
  group.present:
    - gid: 0

group-text-gid:
  group.present:
    - gid: "990"

group-non-unique:
  group.present:
    - gid: 990
    - non_unique: True
