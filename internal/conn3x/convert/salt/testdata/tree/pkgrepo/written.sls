# salt.gen.py applies this SLS with Salt on Debian and puts the source
# files and keys it wrote in pkgrepo.salt.json, which
# TestRepositoryMatchesSalt holds the converted steps to. refresh: False
# keeps apt off the network.
c3x-apt:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/c3x.asc] https://apt.example.com/c3x stable main extra
    - file: /etc/apt/sources.list.d/c3x.list
    - key_url: salt://pkgrepo/files/c3x.asc
    - aptkey: False
    - refresh: False

c3x-flat:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/c3x-flat.asc] https://apt.example.com/flat ./
    - key_url: salt://pkgrepo/files/c3x.asc
    - aptkey: False
    - clean_file: False
    - refresh: False
