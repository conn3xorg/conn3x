# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the probegap test role with ansible-core once per case and writes
# probegap.ansible.json: the files the role left in its directory, or the
# task it failed at and Ansible's message. Debian 24 loads none of the
# role's vars files, so Ansible stops on the first undefined value the
# caller doesn't set. The probes test a path and run a program that behave
# alike here and on the e2e test's Rocky Linux 10 and Debian 13 hosts.
# Made with ansible-core 2.22.0 (ansible-requirements.txt), from this
# directory:
#   python3 -I probegap.gen.py > probegap.ansible.json
import json, os, re, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
cases = {
    'Debian-13': ('Debian', '13', {}),
    'RedHat-10': ('RedHat', '10', {}),
    'Debian-24': ('Debian', '24', {}),
    'Debian-24-path': ('Debian', '24', {'probegap_path': '/etc/hosts'}),
    'Debian-24-caller': ('Debian', '24', {'probegap_path': '/etc/hosts', 'probegap_bin': '/usr/bin/true'}),
}
out = {}
with tempfile.TemporaryDirectory() as tmp:
    for name, (family, version, extra) in cases.items():
        d = os.path.join(tmp, name)
        play = [{'hosts': 'localhost', 'gather_facts': False,
                 'pre_tasks': [{'set_fact': {'ansible_facts': {'os_family': family, 'distribution_major_version': version}}}],
                 'roles': ['probegap']}]
        pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=here, ANSIBLE_NOCOLOR='1')
        r = subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                            '-e', json.dumps(dict(extra, probegap_dir=d, ansible_python_interpreter=sys.executable))],
                           stdout=subprocess.PIPE, text=True, env=env)
        c = {'family': family, 'version': version, 'vars': extra}
        if r.returncode == 0:
            c['files'] = sorted(os.listdir(d))
            shutil.rmtree(d)
        else:
            task = re.findall(r'^TASK \[probegap : (.*)\]', r.stdout.split('fatal:')[0], re.M)[-1]
            msg = re.search(r'^fatal: .*"msg": "([^"]*)', r.stdout, re.M).group(1)
            c['failed'] = {'task': task, 'msg': msg, 'dir_made': os.path.isdir(d)}
        out[name] = c
json.dump({'ansible': '2.22.0', 'cases': out}, sys.stdout, indent=1, sort_keys=True)
print()
