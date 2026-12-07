# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Writes order.salt.json: for every SLS file under tree/, the order Salt
# runs its states in, as [ID, name, module.function] from
# state.show_lowstate with a top file naming only that SLS. Before that,
# state.show_sls must render the SLS, so every fixture is one Salt accepts.
# TestOrderMatchesSalt checks the converter against it. Made with Salt
# 3008.6, installed from salt-build-requirements.txt and
# salt-requirements.txt (see the salt-fixtures job in ci.yml):
#   python -I salt.gen.py SALT_CALL > order.salt.json
# With written, it applies file.written instead, as root, and writes what
# Salt left under WRITTEN, as path: [type, mode, SHA-256 of a file], for
# TestWrittenMatchesSalt:
#   python -I salt.gen.py SALT_CALL written > written.salt.json
# With user, it applies user.written, as root, and writes the c3x users and
# groups Salt left: getent lines, groups, home directory, and the
# /etc/shadow fields but the hash, of which it keeps only the kind, and the
# date of the last change. For TestUserMatchesSalt:
#   python -I salt.gen.py SALT_CALL user > user.salt.json
import grp, hashlib, json, os, pwd, shutil, stat, subprocess, sys, tempfile

WRITTEN = '/tmp/conn3x-salt-written'

salt_call = sys.argv[1]
tree = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tree')
names = sorted(
    os.path.relpath(os.path.join(d, f), tree)[:-4].replace(os.sep, '.').removesuffix('.init')
    for d, _, fs in os.walk(tree) for f in fs if f.endswith('.sls'))

def call(cfg, *args):
    p = subprocess.run([salt_call, '--local', '-c', cfg, '--out=json', '--retcode-passthrough', *args],
                       capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f'salt-call {" ".join(args)} exited {p.returncode}:\n{p.stdout}{p.stderr}')
    return json.loads(p.stdout)['local']

out = {}
with tempfile.TemporaryDirectory() as tmp:
    top, cfg = os.path.join(tmp, 'top'), os.path.join(tmp, 'cfg')
    os.makedirs(top)
    os.makedirs(cfg)
    with open(os.path.join(cfg, 'minion'), 'w') as f:
        json.dump({'file_client': 'local', 'root_dir': os.path.join(tmp, 'root'),
                   'file_roots': {'base': [tree, top]}}, f)
    if sys.argv[2:] == ['user']:
        for state, r in call(cfg, f'--file-root={tree}', 'state.sls', 'user.written').items():
            if r['result'] is not True:
                sys.exit(f'{state}: {r["comment"]}')
        users, groups = {}, {}
        for u in pwd.getpwall():
            if not u.pw_name.startswith('c3x'):
                continue
            ids = subprocess.run(['id', '-Gn', u.pw_name], capture_output=True, text=True, check=True).stdout.split()
            home = None
            if os.path.isdir(u.pw_dir):
                st = os.stat(u.pw_dir)
                home = ['%04o' % stat.S_IMODE(st.st_mode), pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name]
            with open('/etc/shadow') as f:
                sp = next(l.rstrip('\n').split(':') for l in f if l.split(':')[0] == u.pw_name)
            kind = '$' + sp[1].split('$')[1] + '$' if sp[1].startswith('$') else sp[1]
            users[u.pw_name] = {'passwd': ':'.join(map(str, u)), 'groups': sorted(ids), 'home': home,
                                'shadow': [kind] + sp[3:8]}
        for g in grp.getgrall():
            if g.gr_name.startswith('c3x'):
                groups[g.gr_name] = f'{g.gr_name}:{g.gr_passwd}:{g.gr_gid}:{",".join(g.gr_mem)}'
        print(json.dumps({'users': users, 'groups': groups}, indent=1, sort_keys=True))
        sys.exit()
    if sys.argv[2:] == ['written']:
        shutil.rmtree(WRITTEN, ignore_errors=True)
        for state, r in call(cfg, f'--file-root={tree}', 'state.sls', 'file.written').items():
            if r['result'] is not True:
                sys.exit(f'{state}: {r["comment"]}')
        written = {}
        for d, dirs, fs in os.walk(WRITTEN):
            for n in dirs + fs:
                p = os.path.join(d, n)
                st = os.lstat(p)
                if stat.S_ISDIR(st.st_mode):
                    written[p] = ['directory', '%04o' % stat.S_IMODE(st.st_mode)]
                else:
                    with open(p, 'rb') as f:
                        written[p] = ['file', '%04o' % stat.S_IMODE(st.st_mode), hashlib.sha256(f.read()).hexdigest()]
        print(json.dumps(written, indent=1, sort_keys=True))
        sys.exit()
    for name in names:
        shown = call(cfg, f'--file-root={tree}', 'state.show_sls', name)
        if not isinstance(shown, dict):
            sys.exit(f'state.show_sls {name}: {shown}')
        with open(os.path.join(top, 'top.sls'), 'w') as f:
            json.dump({'base': {'*': [name]}}, f)
        low = call(cfg, 'state.show_lowstate')
        if not isinstance(low, list) or not all(isinstance(c, dict) for c in low):
            sys.exit(f'state.show_lowstate {name}: {low}')
        out[name] = [[c['__id__'], c['name'], c['state'] + '.' + c['fun']] for c in low]
# One state to a line, so a change in order reads as a diff of lines.
print('{\n' + ',\n'.join(
    f' {json.dumps(k)}: [\n' + ',\n'.join('  ' + json.dumps(s) for s in v) + '\n ]'
    for k, v in sorted(out.items())) + '\n}')
