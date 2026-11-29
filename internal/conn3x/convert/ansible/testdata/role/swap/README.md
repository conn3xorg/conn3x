# swap test role

A role whose template task takes its `src` from a role default, so a caller
can swap in their own template, as geerlingguy.security does for fail2ban's
`jail.local`. The e2e test `TestConvertRoleTemplateSrcDefault` applies the
converted circuit with the role's own template and with the caller's in
`../swap.caller/`, and compares the bytes with what ansible-core wrote,
kept in `../swap.ansible/<case>/`.

`../swap.caller/templates/my-jail.local.j2` is the caller's template as an
Ansible playbook beside the role keeps it, and
`../swap.caller/my-jail.local.tftpl` the same in templatefile syntax, which
the circuit takes. Both were written for these tests.

## Where the template comes from

`templates/jail.local.j2` is copied unchanged from
[geerlingguy/ansible-role-security](https://github.com/geerlingguy/ansible-role-security)
at `7a1fe0ef8d1c5fc3c15384a1b503734d31518acd`, under the MIT License
(Copyright (c) 2017 Jeff Geerling). `security_ssh_port` and
`security_fail2ban_custom_configuration_template` in `defaults/main.yml` are
that role's defaults.

## Making the Ansible output again

With ansible-core installed (made with ansible-core 2.22.0 and Jinja
3.1.6), from this directory's parent:

```sh
python3 -I swap.gen.py "$PWD/swap.ansible"
```

It applies the role to localhost with a local connection, with a Rocky
Linux 10 host's facts set, and writes only under `swap.ansible/`.

## The MIT License

The copied template is under this license:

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
