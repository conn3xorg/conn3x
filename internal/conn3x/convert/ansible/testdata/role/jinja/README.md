# jinja test role

A role whose templates use the Jinja statements `conn3x convert ansible`
translates. `TestTemplateMatchesAnsible` and the e2e test
`TestConvertRoleTemplates` render each converted template for every case in
`../jinja.cases.json` and compare the bytes with what ansible-core's template
action wrote for the same values, kept in `../jinja.ansible/<case>/`.

## Where the templates come from

`templates/constructs.j2`, `ending.j2`, `only.j2`, `alone.j2`, `items.j2`,
`blocks.j2`, `bools.j2`, `lonebool.j2`, `indent.j2`, `family.j2`, `cpu.j2`, `version.j2`,
`nested.j2`, `servers.j2` and `managed-<family>.j2`, and `vars/`, were written for these tests.
`managed-<family>.j2` is picked by the host's family; the Ansible output has
both, rendered with Red Hat's values. `family.j2` reads values that
`vars/<family>.yml` sets; the Ansible output has it rendered with each
family's values, the Debian one as `family.debian`. `cpu.j2` and
`nginx.conf.j2` print defaults built from `processor_vcpus`, which the
Ansible output has as 6. `servers.j2` loops over lists built with Jinja
the way geerlingguy.ntp's `ntp_servers` is. The others are copied unchanged from roles by Jeff Geerling,
under the MIT License (Copyright (c) 2017 Jeff Geerling):

| Template | Role | Commit |
| --- | --- | --- |
| `templates/exports.j2` | [geerlingguy/ansible-role-nfs](https://github.com/geerlingguy/ansible-role-nfs) | `10ad748c3141877b5ed43c7b4ee6322a83cff779` |
| `templates/varnish.params.j2` | [geerlingguy/ansible-role-varnish](https://github.com/geerlingguy/ansible-role-varnish) | `b65e8a00338d3c8cc3d6d1af4ff9bb3783b7671c` |
| `templates/opcache.ini.j2` | [geerlingguy/ansible-role-php](https://github.com/geerlingguy/ansible-role-php) | `a7e6e363d3541726458494335f5a8087e3647f98` |
| `templates/nginx.conf.j2` | [geerlingguy/ansible-role-nginx](https://github.com/geerlingguy/ansible-role-nginx) | `5ff0b235006390a0d5666fd4cce7477410982cdf` |

The defaults for them in `defaults/main.yml` are those roles' defaults, and
the nginx values in `vars/` and the task that sets `nginx_user` are that
role's too.

## Making the Ansible output again

With ansible-core installed (these were made with ansible-core 2.22.0 and
Jinja 3.1.6), from this directory's parent:

```sh
python3 -I jinja.gen.py "$PWD/jinja" "$PWD/jinja.ansible"
```

It runs `ansible-playbook` against localhost with a local connection and
writes only under `jinja.ansible/`. With `--host-facts` after the two
paths, it gathers the host's facts instead of setting `processor_vcpus` to
6; the e2e test runs it that way on its host.

## The MIT License

The copied templates are under this license:

```text
The MIT License (MIT)

Copyright (c) 2017 Jeff Geerling

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```
