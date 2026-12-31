# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the setfactdef test role with ansible-core for each OS family and
# case and writes setfactdef.ansible.json: the case's extra vars and the
# files the role left in /tmp/setfactdef. The role has no file for its
# versioned first_found candidate, so each case shows Ansible skip it.
# search is where first_found finds that candidate on Debian 12: a
# Debian-12.yml put in one place at a time, in the role or beside the
# playbook, and the files the role then left. Made with ansible-core 2.22.0
# (ansible-requirements.txt), from this directory:
#   python3 -I setfactdef.gen.py > setfactdef.ansible.json
import json, os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
cases = {
    'unset': {},
    'list': {'setfactdef_files': ['c-one', 'c-two']},
    'empty': {'setfactdef_files': []},
}
places = ['role/vars', 'role', 'role/tasks', 'role/tasks/vars', 'role/files', 'role/templates', 'playbook/vars', 'playbook']


def run(tmp, family, extra, roles, major='10'):
    shutil.rmtree('/tmp/setfactdef', ignore_errors=True)
    play = [{'hosts': 'localhost', 'gather_facts': False,
             'pre_tasks': [{'set_fact': {'ansible_facts': {'os_family': family, 'distribution_major_version': major}}}],
             'roles': ['setfactdef']}]
    pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
    env = dict(os.environ, ANSIBLE_ROLES_PATH=roles)
    subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                    '-e', json.dumps(dict(extra, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
    return sorted(os.listdir('/tmp/setfactdef'))


out, search = {}, {}
with tempfile.TemporaryDirectory() as tmp:
    for family in ['Debian', 'RedHat']:
        for name, extra in cases.items():
            out[family + '/' + name] = {'family': family, 'vars': extra, 'files': run(tmp, family, extra, here)}
    for place in places:
        with tempfile.TemporaryDirectory() as pbdir:
            roles = os.path.join(pbdir, 'roles')
            shutil.copytree(os.path.join(here, 'setfactdef'), os.path.join(roles, 'setfactdef'))
            top, _, sub = place.partition('/')
            d = os.path.join(roles, 'setfactdef' if top == 'role' else '..', sub)
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, 'Debian-12.yml'), 'w').write('__setfactdef_files: [versioned]\n')
            search[place] = run(pbdir, 'Debian', {}, roles, '12')
    shutil.rmtree('/tmp/setfactdef', ignore_errors=True)
json.dump({'ansible': '2.22.0', 'cases': out, 'search': search}, sys.stdout, indent=1, sort_keys=True)
print()
