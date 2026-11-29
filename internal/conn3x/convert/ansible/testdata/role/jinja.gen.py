# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Renders each template of the test role with ansible-core's template
# action, once per case of cases.json, into out/<case>/<template>.
import json, os, subprocess, sys
role, out = sys.argv[1], sys.argv[2]
cases = json.load(open(os.path.join(role, '..', 'jinja.cases.json')))
for name, extra in cases.items():
    d = os.path.join(out, name); os.makedirs(d, exist_ok=True)
    tasks = [{'template': {'src': os.path.join(role, 'templates', t), 'dest': os.path.join(d, t[:-3])}}
             for t in sorted(os.listdir(os.path.join(role, 'templates')))]
    play = [{'hosts': 'localhost', 'gather_facts': False, 'vars_files': [os.path.join(role, 'defaults', 'main.yml')], 'tasks': tasks}]
    pb = os.path.join(out, name + '.yml'); json.dump(play, open(pb, 'w'))
    ev = os.path.join(out, name + '.json'); json.dump(extra, open(ev, 'w'))
    subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb, '-e', '@' + ev], check=True, stdout=subprocess.DEVNULL)
    os.remove(pb); os.remove(ev)
