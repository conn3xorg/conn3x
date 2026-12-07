# broken fails, as its directory is missing. after-broken fails because it
# requires broken, and that runs restore. fine succeeds, so not-needed
# doesn't run.
broken:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/missing/broken.conf
    - contents: x
    - onfail_in:
      - file: cleanup

after-broken:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/after.conf
    - contents: x
    - require:
      - file: broken

restore:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/restored
    - contents: restored
    - onfail:
      - file: after-broken

cleanup:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/cleaned
    - contents: cleaned

fine:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/fine.conf
    - contents: x

not-needed:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/not-needed
    - contents: x
    - onfail:
      - file: fine

either:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/either
    - contents: x
    - onfail:
      - file: fine
      - file: broken

any-of:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/any-of
    - contents: x
    - onfail_any:
      - file: fine
      - file: broken

both:
  file.managed:
    - name: /tmp/conn3x-salt-requisites/both
    - contents: x
    - onfail_all:
      - file: fine
      - file: broken
