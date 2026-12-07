deploy:
  git.latest:
    - name: ssh://deploy@git.example.com/app.git
    - target: /srv/app
    - rev: HEAD
    - user: deploy
    - identity: /home/deploy/.ssh/id_ed25519
    - submodules: True
    - fetch_tags: False
    - sync_tags: False
