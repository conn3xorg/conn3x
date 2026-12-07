keyserver:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/ks.gpg] https://apt.example.com/ks stable main
    - keyid: 0123456789ABCDEF
    - keyserver: keyserver.ubuntu.com

plain-http-key:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/h.asc] https://apt.example.com/h stable main
    - key_url: http://apt.example.com/h.asc

no-signed-by:
  pkgrepo.managed:
    - name: deb https://apt.example.com/n stable main
    - key_url: salt://pkgrepo/files/c3x.asc

arch:
  pkgrepo.managed:
    - name: deb [arch=amd64 signed-by=/etc/apt/keyrings/a.asc] https://apt.example.com/a stable main
    - key_url: salt://pkgrepo/files/c3x.asc

key-not-saved:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/k.asc] https://apt.example.com/k stable main
    - key_url: https://apt.example.com/missing.asc

ppa:
  pkgrepo.managed:
    - ppa: owner/name

switched-off:
  pkgrepo.managed:
    - baseurl: https://rpm.example.com/off/
    - gpgcheck: 1
    - gpgkey: file:///etc/pki/rpm-gpg/c3x.asc
    - enabled: False

no-gpgcheck:
  pkgrepo.managed:
    - baseurl: https://rpm.example.com/nocheck/
    - gpgkey: file:///etc/pki/rpm-gpg/c3x.asc

mirrors:
  pkgrepo.managed:
    - mirrorlist: https://mirrors.example.com/?repo=x
    - gpgcheck: 1

other-family:
  pkgrepo.managed:
    - baseurl: https://rpm.example.com/f/
    - gpgcheck: 1
    - gpgkey: file:///etc/pki/rpm-gpg/c3x.asc
    - file: /etc/yum.repos.d/f.repo
