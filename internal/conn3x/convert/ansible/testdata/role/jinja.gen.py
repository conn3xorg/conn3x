# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Renders each template of the test role with ansible-core's template
# action, once per case of cases.json, into out/<case>/<template>, with the
# values of vars/RedHat.yml as a Red Hat family host loads them, and
# family.j2 with vars/Debian.yml's too, into out/<case>/family.debian.
# processor_vcpus is 6, unless --host-facts is given, as on the e2e test's
# host: then it gathers the host's facts and reads it from there.
import json, os, subprocess, sys
role, out = sys.argv[1], sys.argv[2]
host_facts = sys.argv[3:] == ['--host-facts']
cases = json.load(open(os.path.join(role, '..', 'jinja.cases.json')))
for name, extra in cases.items():
    d = os.path.join(out, name); os.makedirs(d, exist_ok=True)
    define = [{'set_fact': {'jinja_user': '{{ __jinja_user }}'}, 'when': 'jinja_user is not defined'}, {'set_fact': {'nginx_user': '{{ __nginx_user }}'}, 'when': 'nginx_user is not defined'}]
    if not host_facts:
        define.append({'set_fact': {'ansible_processor_vcpus': 6, 'cacheable': True}})
    # Every template with Red Hat's values, and family.j2 with Debian's too.
    for fam, names, suffix in [('RedHat', sorted(os.listdir(os.path.join(role, 'templates'))), ''), ('Debian', ['family.j2'], '.debian')]:
        tasks = [{'template': {'src': os.path.join(role, 'templates', t), 'dest': os.path.join(d, t[:-3] + suffix)}} for t in names]
        play = [{'hosts': 'localhost', 'gather_facts': host_facts, 'vars_files': [os.path.join(role, 'defaults', 'main.yml'), os.path.join(role, 'vars', fam + '.yml')], 'tasks': define + tasks}]
        pb = os.path.join(out, name + '.yml'); json.dump(play, open(pb, 'w'))
        ev = os.path.join(out, name + '.json'); json.dump(extra, open(ev, 'w'))
        subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb, '-e', '@' + ev], check=True, stdout=subprocess.DEVNULL)
        os.remove(pb); os.remove(ev)
