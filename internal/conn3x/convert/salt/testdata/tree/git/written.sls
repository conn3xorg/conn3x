# salt.gen.py makes a bare repository at /tmp/conn3x-salt-git/remote.git,
# applies this SLS with Salt, moves the dev branch on and applies it again,
# and puts the commits Salt checked out in git.salt.json, which
# TestGitMatchesSalt holds the converted steps to.
file:///tmp/conn3x-salt-git/remote.git:
  git.latest:
    - target: /tmp/conn3x-salt-git/head

dev-checkout:
  git.latest:
    - name: file:///tmp/conn3x-salt-git/remote.git
    - target: /tmp/conn3x-salt-git/dev
    - rev: dev
    - depth: 1
    - force_reset: remote-changes

tagged:
  git.latest:
    - name: file:///tmp/conn3x-salt-git/remote.git
    - target: /tmp/conn3x-salt-git/tag
    - rev: v1
    - force_reset: True
    - fetch_tags: True
