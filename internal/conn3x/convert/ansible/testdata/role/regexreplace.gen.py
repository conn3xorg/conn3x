# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the regexreplace test role with ansible-core for each case and
# writes regexreplace.ansible.json: the case's extra vars and the text of
# each file the role left in its directory. Made with ansible-core 2.22.0
# (ansible-requirements.txt), from this directory:
#   python3 -I regexreplace.gen.py > regexreplace.ansible.json
import json, os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(sys.argv[0]))
cases = {
    'defaults': {},
    'nodejs': {'regexreplace_version': '18.x'},
    'gone': {'regexreplace_version': 'xx.x', 'regexreplace_text': 'aaa'},
    'templates': {'regexreplace_version': '${y}%{ if }', 'regexreplace_text': 'é-a--a-'},
}
out = {}
with tempfile.TemporaryDirectory() as tmp:
    for name, extra in cases.items():
        d = os.path.join(tmp, name)
        play = [{'hosts': 'localhost', 'gather_facts': False, 'roles': ['regexreplace']}]
        pb = os.path.join(tmp, 'play.yml'); json.dump(play, open(pb, 'w'))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=here)
        subprocess.run([os.path.join(os.path.dirname(sys.executable), 'ansible-playbook'), '-i', 'localhost,', '-c', 'local', pb,
                        '-e', json.dumps(dict(extra, regexreplace_dir=d, ansible_python_interpreter=sys.executable))], check=True, stdout=subprocess.DEVNULL, env=env)
        out[name] = {'vars': extra, 'files': {f: open(os.path.join(d, f), encoding='utf-8').read() for f in sorted(os.listdir(d))}}
        shutil.rmtree(d)
json.dump({'ansible': '2.22.0', 'cases': out}, sys.stdout, indent=1, sort_keys=True, ensure_ascii=False)
print()
