# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Applies the swap test role with ansible-core, once with its own template
# and once with the caller's, into out/<case>/jail.local. The play sits in
# swap.caller/, so Ansible finds the caller's template in that playbook's
# templates/, as it does for a playbook beside the role. Facts are a Rocky
# Linux 10 host's, the host the e2e test applies the circuit to.
import json, os, subprocess, sys
here, out = os.path.dirname(os.path.abspath(sys.argv[0])), os.path.abspath(sys.argv[1])
cases = {'default': {}, 'override': {'security_fail2ban_custom_configuration_template': 'my-jail.local.j2'}}
facts = {'os_family': 'RedHat', 'distribution_major_version': '10'}
for name, extra in cases.items():
    d = os.path.join(out, name)
    extra = dict(extra, swap_dir=d)
    play = [{'hosts': 'localhost', 'gather_facts': False,
             'pre_tasks': [{'set_fact': {'ansible_facts': facts}}], 'roles': ['swap']}]
    pb = os.path.join(here, 'swap.caller', 'play.yml'); json.dump(play, open(pb, 'w'))
    env = dict(os.environ, ANSIBLE_ROLES_PATH=here)
    try:
        subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb, '-e', json.dumps(extra)],
                       check=True, stdout=subprocess.DEVNULL, env=env)
    finally:
        os.remove(pb)
