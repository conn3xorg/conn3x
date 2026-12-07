sshd:
  service.running:
    - enable: True

chronyd:
  service.running: []

cups:
  service.dead:
    - enable: False

fstrim.timer:
  service.enabled: []

avahi:
  service.disabled:
    - name: avahi-daemon

workers:
  service.running:
    - names:
      - worker-a
      - worker-b
