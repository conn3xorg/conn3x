# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the famhandler test role with ansible-core for each OS family, with
# and without the caller's famhandler_daemon, and writes
# famhandler.ansible.json: the service each run's handler restarted. A
# stand-in systemd module, found first on ANSIBLE_LIBRARY, records the name
# instead of restarting it. Made with ansible-core 2.22.0
# (ansible-requirements.txt), from this directory:
#   python3 -I famhandler.gen.py > famhandler.ansible.json
import json, os, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
module = '''#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
m = AnsibleModule(argument_spec=dict(name=dict(), state=dict()))
with open(%r, 'a') as f:
    f.write(m.params['name'] + '\\n')
m.exit_json(changed=True)
'''
cases = {'unset': {}, 'caller': {'famhandler_daemon': 'fh-caller'}}
out = {}
with tempfile.TemporaryDirectory() as tmp:
    lib, log = os.path.join(tmp, 'library'), os.path.join(tmp, 'restarted')
    os.mkdir(lib)
    open(os.path.join(lib, 'systemd.py'), 'w').write(module % log)
    for family in ['Debian', 'RedHat']:
        for name, extra in cases.items():
            d = os.path.join(tmp, 'units')
            os.makedirs(d, exist_ok=True)
            for f in os.listdir(d):
                os.remove(os.path.join(d, f))
            if os.path.exists(log):
                os.remove(log)
            play = [{'hosts': 'localhost', 'gather_facts': False,
                     'pre_tasks': [{'set_fact': {'ansible_facts': {'os_family': family, 'service_mgr': 'systemd'}}}],
                     'roles': ['famhandler']}]
            pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
            env = dict(os.environ, ANSIBLE_ROLES_PATH=here, ANSIBLE_LIBRARY=lib)
            subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                            '-e', json.dumps(dict(extra, famhandler_dir=d, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
            out[family + '/' + name] = {'family': family, 'vars': extra, 'restarted': open(log).read().split()}
json.dump({'ansible': '2.22.0', 'cases': out}, sys.stdout, indent=1, sort_keys=True)
print()
