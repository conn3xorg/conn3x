# jinja test role

A role whose templates use the Jinja statements `conn3x convert ansible`
translates. `TestTemplateMatchesAnsible` and the e2e test
`TestConvertRoleTemplates` render each converted template for every case in
`../jinja.cases.json` and compare the bytes with what ansible-core's template
action wrote for the same values, kept in `../jinja.ansible/<case>/`.

## Where the templates come from

`templates/constructs.j2`, `ending.j2`, `only.j2`, `alone.j2`, `items.j2`,
`blocks.j2`, `bools.j2`, `lonebool.j2`, `indent.j2` and `family.j2`, and
`vars/`, were written for these tests. `family.j2` reads values that
`vars/<family>.yml` sets; the Ansible output has it rendered with each
family's values, the Debian one as `family.debian`. The others are copied unchanged from roles by Jeff Geerling,
under the MIT License (Copyright (c) 2017 Jeff Geerling):

| Template | Role | Commit |
| --- | --- | --- |
| `templates/exports.j2` | [geerlingguy/ansible-role-nfs](https://github.com/geerlingguy/ansible-role-nfs) | `10ad748c3141877b5ed43c7b4ee6322a83cff779` |
| `templates/varnish.params.j2` | [geerlingguy/ansible-role-varnish](https://github.com/geerlingguy/ansible-role-varnish) | `b65e8a00338d3c8cc3d6d1af4ff9bb3783b7671c` |
| `templates/opcache.ini.j2` | [geerlingguy/ansible-role-php](https://github.com/geerlingguy/ansible-role-php) | `a7e6e363d3541726458494335f5a8087e3647f98` |

The defaults for them in `defaults/main.yml` are those roles' defaults.

## Making the Ansible output again

With ansible-core installed (these were made with ansible-core 2.22.0 and
Jinja 3.1.6), from this directory's parent:

```sh
python3 -I jinja.gen.py "$PWD/jinja" "$PWD/jinja.ansible"
```

It runs `ansible-playbook` against localhost with a local connection and
writes only under `jinja.ansible/`.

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
