# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the blockwhen test role with ansible-core for each case and writes
# blockwhen.ansible.json: the case's extra vars and the files the role left
# in its directory. Facts are a Rocky Linux 10 host's, the host the e2e test
# applies the circuit to. Made with ansible-core 2.22.0
# (ansible-requirements.txt), from this directory:
#   python3 -I blockwhen.gen.py > blockwhen.ansible.json
import json, os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
cases = {
    'defaults': {},
    'off': {'blockwhen_on': False},
    'extra': {'blockwhen_extra': True},
    'noinner': {'blockwhen_inner': False},
}
facts = {'os_family': 'RedHat', 'distribution_major_version': '10'}
out = {}
with tempfile.TemporaryDirectory() as tmp:
    for name, extra in cases.items():
        d = os.path.join(tmp, name)
        play = [{'hosts': 'localhost', 'gather_facts': False,
                 'pre_tasks': [{'set_fact': {'ansible_facts': facts}}], 'roles': ['blockwhen']}]
        pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=here)
        subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                        '-e', json.dumps(dict(extra, blockwhen_dir=d, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
        out[name] = {'vars': extra, 'files': sorted(os.listdir(d))}
        shutil.rmtree(d)
json.dump({'ansible': '2.22.0', 'cases': out}, sys.stdout, indent=1, sort_keys=True)
print()
