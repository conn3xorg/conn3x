# salt.gen.py applies this SLS with Salt on Rocky Linux and puts the .repo
# files it wrote in pkgrepo-rpm.salt.json, which TestRepositoryMatchesSalt
# holds the converted steps to. refresh: False keeps dnf off the network.
c3x-rpm:
  pkgrepo.managed:
    - humanname: Conn3x fixture
    - baseurl: https://rpm.example.com/c3x/$releasever/$basearch/
    - gpgcheck: 1
    - gpgkey: file:///etc/pki/rpm-gpg/c3x.asc
    - refresh: False

c3x-rpm-bool:
  pkgrepo.managed:
    - baseurl: https://rpm.example.com/bool/
    - gpgcheck: True
    - enabled: True
    - gpgkey: https://rpm.example.com/keys/c3x.asc
