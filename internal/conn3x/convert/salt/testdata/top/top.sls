# Each matcher the converter resolves against the roster. salt.gen.py
# asks Salt which minions each target matches, into top.salt.json.
base:
  '* and not lonely':
    - common
  'web*':
    - web
  'db1,db2':
    - match: list
    - db
  'L@cache1,web2 or E@mon[0-9]+$':
    - mon
  'edge-[0-9]+\.example':
    - match: pcre
    - edge
  '10.1.0.0/16':
    - match: ipcidr
    - net
  'web* and not ( web2 or S@10.2.0.0/24 )':
    - extra
  'db* or web1 and not db2':
    - prec
  '192.168.5.7':
    - match: ipcidr
    - net
  'cache1':
    - match: glob
    - common
    - mon
  'nomatch*':
    - common
  # Grain and pillar targets, matched with grains.json and the pillar
  # pillar/ compiles for each minion.
  'os_family:Debian':
    - match: grain
    - family
  'G@os:rocky and not G@osmajorrelease:10':
    - rocky
  'G@meta:dc:name:east-*':
    - east
  'G@roles:web or P@os:(alma|fed).*':
    - role
  'G|@meta|dc|name|west-2':
    - west
  'roles:name:edge':
    - match: grain
    - edgerole
  'app:tier:frontend':
    - match: pillar_exact
    - exact
  'app:tier:back*':
    - match: pillar_exact
    - exact
  'os:r.cky':
    - match: grain_pcre
    - pcre
  'I@app:tier:front* and not web2':
    - front
  'J@app:port:80[0-9]0':
    - port
  'site:dc:east':
    - match: pillar
    - site
  'I@db:password:s3cr*':
    - sec
  # @ as the delimiter: Salt's TARGET_REX takes G@@ as G, @ and the rest.
  'G@@os@Debian':
    - atos
  'I@@app@tier@front*':
    - atapp
  'I@@db@password@s3cr*':
    - atsec
