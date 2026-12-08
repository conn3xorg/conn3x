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
