branched:
  git.latest:
    - name: https://git.example.com/app.git
    - target: /srv/app
    - rev: main
    - branch: main

login:
  git.latest:
    - name: https://git.example.com/private.git
    - target: /srv/private
    - https_user: deploy
    - https_pass: c3x-git-secret

bare:
  git.latest:
    - name: https://git.example.com/app.git
    - target: /srv/bare
    - bare: True

clobber:
  git.latest:
    - name: https://git.example.com/app.git
    - target: /srv/clobber
    - force_clone: True

keys:
  git.latest:
    - name: git@git.example.com:app.git
    - target: /srv/keys
    - identity: [/root/.ssh/a, /root/.ssh/b]

key-from-salt:
  git.latest:
    - name: git@git.example.com:app.git
    - target: /srv/saltkey
    - identity: salt://keys/deploy

key-over-https:
  git.latest:
    - name: https://git.example.com/app.git
    - target: /srv/httpskey
    - identity: /root/.ssh/deploy

upstream:
  git.latest:
    - name: https://git.example.com/app.git
    - target: /srv/upstream
    - remote: upstream

no-target:
  git.latest:
    - name: https://git.example.com/app.git
