# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the probefam test role with ansible-core once per OS family and
# writes probefam.ansible.json: the files the role left in its directory.
# The probes test a path from vars/<family>.yml that exists, or doesn't,
# alike here and on the e2e test's Rocky Linux 10 and Debian 13 hosts.
# Made with ansible-core 2.22.0 (ansible-requirements.txt), from this
# directory:
#   python3 -I probefam.gen.py > probefam.ansible.json
import json, os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
out = {}
with tempfile.TemporaryDirectory() as tmp:
    for family in ['Debian', 'RedHat']:
        d = os.path.join(tmp, family)
        play = [{'hosts': 'localhost', 'gather_facts': False,
                 'pre_tasks': [{'set_fact': {'ansible_facts': {'os_family': family}}}], 'roles': ['probefam']}]
        pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=here)
        subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                        '-e', json.dumps(dict(probefam_dir=d, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
        out[family] = sorted(os.listdir(d))
        shutil.rmtree(d)
json.dump({'ansible': '2.22.0', 'families': out}, sys.stdout, indent=1, sort_keys=True)
print()
