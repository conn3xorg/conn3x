# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the setfactdef test role with ansible-core for each OS family and
# case and writes setfactdef.ansible.json: the case's extra vars and the
# files the role left in /tmp/setfactdef. Made with ansible-core 2.22.0
# (ansible-requirements.txt), from this directory:
#   python3 -I setfactdef.gen.py > setfactdef.ansible.json
import json, os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
cases = {
    'unset': {},
    'list': {'setfactdef_files': ['c-one', 'c-two']},
    'empty': {'setfactdef_files': []},
}
out = {}
with tempfile.TemporaryDirectory() as tmp:
    for family in ['Debian', 'RedHat']:
        for name, extra in cases.items():
            shutil.rmtree('/tmp/setfactdef', ignore_errors=True)
            play = [{'hosts': 'localhost', 'gather_facts': False,
                     'pre_tasks': [{'set_fact': {'ansible_facts': {'os_family': family, 'distribution_major_version': '10'}}}],
                     'roles': ['setfactdef']}]
            pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
            env = dict(os.environ, ANSIBLE_ROLES_PATH=here)
            subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                            '-e', json.dumps(dict(extra, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
            out[family + '/' + name] = {'family': family, 'vars': extra, 'files': sorted(os.listdir('/tmp/setfactdef'))}
    shutil.rmtree('/tmp/setfactdef', ignore_errors=True)
json.dump({'ansible': '2.22.0', 'cases': out}, sys.stdout, indent=1, sort_keys=True)
print()
