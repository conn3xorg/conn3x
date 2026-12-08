# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Writes order.salt.json: for every SLS file under tree/, the order Salt
# runs its states in, as [ID, name, module.function] from
# state.show_lowstate with a top file naming only that SLS. Before that,
# state.show_sls must render the SLS, so every fixture is one Salt accepts.
# A link under tree/, such as pkg/linked.sls, is an SLS Salt reads through,
# as its fileserver_followsymlinks default does.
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
# With cron, it applies cron.written and writes the crontabs of root and
# nobody, for TestCronMatchesSalt. With pkgrepo on Debian, or rpm on Rocky
# Linux, it applies pkgrepo.written or pkgrepo.rpm and writes the source or
# .repo files and the keys Salt wrote, for TestRepositoryMatchesSalt. With
# git, it makes a bare repository with a main and a dev branch and a tag
# v1, applies git.written, adds a commit to dev and applies it again, and
# writes the remote's refs and what each checkout held after each apply,
# for TestGitMatchesSalt:
#   python -I salt.gen.py SALT_CALL cron > cron.salt.json
#   python -I salt.gen.py SALT_CALL pkgrepo > pkgrepo.salt.json
#   python -I salt.gen.py SALT_CALL rpm > pkgrepo-rpm.salt.json
#   python -I salt.gen.py SALT_CALL git > git.salt.json
# With requisites, it applies each requisites SLS twice, as root, and
# writes each apply's states in the order Salt ran them, as [ID, name,
# result, whether it ran, whether it changed anything], and the files the
# first left, as path: [mode, owner, contents], for
# TestRequisitesMatchSalt:
#   python -I salt.gen.py SALT_CALL requisites > requisites.salt.json
# With jinja, it applies jinja.written, as root, and writes the host's
# os-release and OS grains, the IDs of the states Salt ran, in order, and
# the files it wrote, for TestJinjaMatchesSalt. The salt-fixtures job
# writes jinja.salt.json on Debian, salt-fixtures-rpm jinja-rpm.salt.json
# on Rocky Linux:
#   python -I salt.gen.py SALT_CALL jinja > jinja.salt.json
# With watch, on Debian without systemd installed, as root, it puts three
# logging sysvinit services in /etc/init.d, then applies watch.written
# seven times, changing the host before each as TestConvertSaltWatch
# does its own, and writes each apply's service log and its states in the order Salt ran them, as [ID,
# whether it ran, whether it changed anything, whether Salt called
# mod_watch], for TestWatchMatchesSalt:
#   python -I salt.gen.py SALT_CALL watch > watch.salt.json
# With top, it reads top/roster as salt-ssh does, with top/master's
# roster_defaults, and for each minion in it, with its grains from
# top/grains.json and its roster host as its only address (its ipv4 or
# ipv6 grain), compiles its pillar with Salt's own Pillar from top/pillar
# (recording the pillar SLS files that top file gives it), then asks
# Salt's own HighState, with that ID, those grains and that pillar, which
# SLS files top/top.sls gives it (top_matches) and the states it would
# run, in order, as [ID, SLS, module.function] (compile_low_chunks), and
# the user, port, priv and sudo salt-ssh read for it, for
# TestTopMatchesSalt:
#   python -I salt.gen.py SALT_CALL top > top.salt.json
# With subdict, it asks salt.utils.data.subdict_match, which the grain and
# pillar matchers call (salt/matchers/grain_match.py and the others),
# whether each of a table of targets matches one set of grains, as a glob,
# a regular expression and an exact match, with : and with each other
# delimiter in the target, | or @, for TestSubdictMatchesSalt:
#   python -I salt.gen.py SALT_CALL subdict > subdict.salt.json
# With pillar, it reads pillar/roster the same way, and for each minion in
# it compiles the pillar Salt's own Pillar gives it from pillar/pillar
# (compile_pillar, the master config's defaults), then, with that pillar,
# the name of each state pillar/states/top.sls gives it, by ID
# (compile_low_chunks), and the text Salt's Jinja renders app.conf.j2 to,
# for TestPillarMatchesSalt:
#   python -I salt.gen.py SALT_CALL pillar > pillar.salt.json
# With fnmatch, it asks Salt's glob matcher (salt/matchers/glob_match.py,
# Python's fnmatch) whether each of a table of patterns matches each of a
# table of minion IDs, for TestFnmatchMatchesSalt:
#   python -I salt.gen.py SALT_CALL fnmatch > fnmatch.salt.json
import glob, grp, hashlib, json, os, platform, pwd, shutil, stat, subprocess, sys, tempfile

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
    def apply(sls):
        for state, r in call(cfg, f'--file-root={tree}', 'state.sls', sls).items():
            if r['result'] is not True:
                sys.exit(f'{state}: {r["comment"]}')

    def run(*args, **kw):
        return subprocess.run(args, capture_output=True, text=True, check=True, **kw).stdout

    if sys.argv[2:] == ['requisites']:
        base = '/tmp/conn3x-salt-requisites'
        for name in (n for n in names if n.startswith('requisites.')):
            shutil.rmtree(base, ignore_errors=True)
            os.makedirs(base)
            applies = []
            for _ in range(2):
                # A state fails on purpose, so Salt's exit code is no guide.
                p = subprocess.run([salt_call, '--local', '-c', cfg, '--out=json', f'--file-root={tree}', 'state.sls', name],
                                   capture_output=True, text=True)
                ran = json.loads(p.stdout)['local']
                if not isinstance(ran, dict):
                    sys.exit(f'state.sls {name}: {ran}')
                applies.append([[r['__id__'], r['name'], r['result'], r.get('__state_ran__', True) is not False, bool(r['changes'])]
                                for r in sorted(ran.values(), key=lambda r: r['__run_num__'])])
                if not applies[1:]:
                    files = {}
                    for f in sorted(os.listdir(base)):
                        st = os.lstat(os.path.join(base, f))
                        if stat.S_ISREG(st.st_mode):
                            with open(os.path.join(base, f)) as fh:
                                files[f] = ['%04o' % stat.S_IMODE(st.st_mode), pwd.getpwuid(st.st_uid).pw_name, fh.read()]
            out[name] = {'applies': applies, 'files': files}
        # One state, or file, to a line.
        def lines(items, pad):
            return '[]' if not items else '[\n' + ',\n'.join(pad + ' ' + i for i in items) + '\n' + pad + ']'
        print('{\n' + ',\n'.join(
            f' {json.dumps(k)}: {{\n  "applies": ' + lines([lines([json.dumps(s) for s in a], '   ') for a in v['applies']], '  ')
            + ',\n  "files": {' + ','.join(f'\n   {json.dumps(f)}: {json.dumps(x)}' for f, x in v['files'].items()) + '\n  }\n }'
            for k, v in sorted(out.items())) + '\n}')
        sys.exit()
    if sys.argv[2:] == ['watch']:
        base = '/tmp/conn3x-salt-watch'
        shutil.rmtree(base, ignore_errors=True)
        os.makedirs(base)
        log = os.path.join(base, 'log')
        # Three sysvinit services, which Salt's debian_service drives where
        # systemd isn't running, as in this container. Each logs what changes
        # its state, as the e2e test's systemd units do.
        for n in ('c3x-a', 'c3x-b', 'c3x-c'):
            with open('/etc/init.d/' + n, 'w') as f:
                f.write('#!/bin/sh\nn=${0##*/} run=/run/$n.running log=' + log + '\ncase "$1" in\n'
                        'start) [ -e $run ] || { touch $run; echo "$n start" >> $log; } ;;\n'
                        'stop) if [ -e $run ]; then rm $run; echo "$n stop" >> $log; fi ;;\n'
                        'restart) if [ -e $run ]; then echo "$n stop" >> $log; fi; touch $run; echo "$n start" >> $log ;;\n'
                        'reload|force-reload) echo "$n reload" >> $log ;;\n'
                        'status) [ -e $run ] || exit 3 ;;\n*) exit 2 ;;\nesac\n')
            os.chmod('/etc/init.d/' + n, 0o755)
            if os.path.exists(f'/run/{n}.running'):
                os.remove(f'/run/{n}.running')
        # debian_service asks runlevel, which a container lacks; unknown is
        # what it reads as runlevel 2.
        with open('/usr/local/bin/runlevel', 'w') as f:
            f.write('#!/bin/sh\necho unknown\n')
        os.chmod('/usr/local/bin/runlevel', 0o755)
        def touch(*ps):
            for p in ps:
                open(os.path.join(base, p), 'a').close()
        def rm(*ps):
            for p in ps:
                os.remove(os.path.join(base, p))
        def drift(*ps):
            for p in ps:
                with open(os.path.join(base, p), 'w') as f:
                    f.write('drifted\n')
        # What the e2e test does to its host before each apply, by name.
        steps = [('first', lambda: None), ('again', lambda: None),
                 ('drift', lambda: drift('a.conf', 'b.conf', 'c.conf')),
                 ('stopped', lambda: (run('service', 'c3x-a', 'stop'), drift('a.conf'))),
                 ('skip', lambda: (touch('skip'), rm('made'))),
                 ('halt', lambda: (rm('skip'), touch('halt'))),
                 ('go', lambda: rm('halt'))]
        applies = []
        for name, before in steps:
            before()
            open(log, 'w').close()
            ran = call(cfg, f'--file-root={tree}', 'state.sls', 'watch.written')
            if not isinstance(ran, dict) or any(r['result'] is not True for r in ran.values()):
                sys.exit(f'state.sls watch.written: {ran}')
            with open(log) as f:
                applies.append({'name': name, 'log': f.read().splitlines(),
                                # service.mod_watch's comment, never service.running's.
                                'states': [[r['__id__'], r.get('__state_ran__', True) is not False, bool(r['changes']),
                                            r['comment'] in ('Service restarted', 'Service reloaded', 'Service started')]
                                           for r in sorted(ran.values(), key=lambda r: r['__run_num__'])]})
        print('[\n' + ',\n'.join(' {"name": %s,\n  "log": %s,\n  "states": [\n%s\n  ]}' % (
            json.dumps(a['name']), json.dumps(a['log']), ',\n'.join('   ' + json.dumps(s) for s in a['states']))
            for a in applies) + '\n]')
        sys.exit()
    if sys.argv[2:] == ['fnmatch']:
        import itertools, salt.matchers.glob_match
        # Every pattern of up to four of [ ] ! - a b, the brackets' edge
        # cases, and a few more, against every ID of up to two of ] ! - a b [
        # and a few more.
        pats = [''.join(p) for n in range(5) for p in itertools.product('[]!-ab', repeat=n)] + [
            'web[0-9]', '*[]]*', '[!]a]', '[z-a]', '[!z-a]', '[a-c-e]', '[a--b]', '[b-a-z]', '[!b-a-z]',
            '[\\]', '[\\-a]', '[^a]', '[[]', '[[:a:]]', '[a&&b]', '[a~~b]', '[a||b]', '[é-ü]', '[!é]', '?', '*', 'a*b?',
            '[*]', '[?]', '\\*', '[a-a]', '[!-]', '[--]', '[---]', '[]--]', '[!]-a]', '*a*', '**', '?*?']
        ids = [''.join(p) for n in range(3) for p in itertools.product(']!-ab[', repeat=n)] + [
            'c', 'z', '^', '\\', '&', '|', '~', ':', '*', '?', 'é', 'ö', 'ü', '\n', 'web1', 'aab']
        print('{"ids": ' + json.dumps(ids) + ',\n "patterns": [\n' + ',\n'.join(
            '  ' + json.dumps([p, ''.join('1' if salt.matchers.glob_match.match(p, {'id': i}) else '0' for i in ids)])
            for p in pats) + '\n]}')
        sys.exit()
    if sys.argv[2:] == ['top']:
        import ipaddress, salt.config, salt.pillar, salt.roster, salt.state
        tops = os.path.join(os.path.dirname(tree), 'top')
        # salt-ssh's read of the roster: salt/roster/flat.py targets(), with
        # top/master's roster_defaults under each entry's own settings
        # (salt/utils/roster_matcher.py get_data).
        mopts = salt.config.master_config(os.path.join(tops, 'master'))
        mopts['roster_file'] = os.path.join(tops, 'roster')
        roster = salt.roster.Roster(mopts, 'flat').targets('*', 'glob')
        # grains.json is what salt '*' grains.items --out=json prints: one
        # object for each minion, one after the other.
        with open(os.path.join(tops, 'grains.json')) as f:
            text, dec, every = f.read(), json.JSONDecoder(), {}
        i = 0
        while text[i:].strip():
            i += len(text[i:]) - len(text[i:].lstrip())
            doc, i = dec.raw_decode(text, i)
            every.update(doc)
        for mid, data in roster.items():
            mid = str(mid)
            # A target without a host is reached by its ID (salt/client/ssh).
            host = data.get('host', mid)
            grains = dict(every[mid])
            try:
                ip = ipaddress.ip_address(host)
                grains[f'ipv{ip.version}'] = [str(ip)]
            except ValueError:
                pass
            o = salt.config.minion_config(os.path.join(cfg, 'minion'))
            o.update(id=mid, grains=grains, file_roots={'base': [tops]},
                     pillar_roots={'base': [os.path.join(tops, 'pillar')]})
            pl = salt.pillar.Pillar(o, grains, mid, 'base')
            pillar_sls = pl.top_matches(pl.get_top()[0]).get('base', [])
            pillar = pl.compile_pillar()
            if '_errors' in pillar:
                sys.exit(f'{mid}: {pillar["_errors"]}')
            o['pillar'] = pillar
            hs = salt.state.HighState(o, initial_pillar=pillar)
            matches = hs.top_matches(hs.get_top())
            chunks = hs.compile_low_chunks()
            if not all(isinstance(c, dict) for c in chunks):
                sys.exit(f'{mid}: {chunks}')
            # The login settings the converter reads, never a password.
            # sudo unset is ssh_sudo's default, False.
            login = {k: str(data[k]) for k in ('user', 'port', 'priv') if k in data}
            login['sudo'] = data.get('sudo', False)
            out[mid] = {'sls': matches.get('base', []), 'pillar_sls': pillar_sls, 'login': login,
                        'states': [[c['__id__'], c['__sls__'], c['state'] + '.' + c['fun']] for c in chunks]}
        print('{\n' + ',\n'.join(f' {json.dumps(k)}: {{"sls": {json.dumps(v["sls"])}, "pillar_sls": {json.dumps(v["pillar_sls"])}, "login": {json.dumps(v["login"], sort_keys=True)},\n  "states": {json.dumps(v["states"])}}}'
                                 for k, v in sorted(out.items())) + '\n}')
        sys.exit()
    if sys.argv[2:] == ['subdict']:
        import salt.utils.data
        # Grains of every kind a value can be: text in mixed case, whole
        # numbers, a decimal, true, null, empty mappings and lists, lists of
        # text, of mappings and of lists, nested mappings, and a key with the
        # delimiter in it beside a mapping its parts walk.
        data = {'os': 'Debian', 'osmajorrelease': 12, 'virtual': 'kvm', 'enabled': True, 'nothing': None,
                'load': 0.5, 'empty': {}, 'emptylist': [], 'roles': ['web', 'Edge', 7, True],
                'users': [{'name': 'ann', 'uid': 1000}, {'name': 'bob'}],
                'meta': {'dc': {'name': 'East-1', 'rack': 'r1:a'}, 'tags': ['x', 'y']},
                'a:b': 'colon-key', 'a': {'b': 'nested'}, 'path': '/srv/www', 'Mixed': 'CaSe',
                'nested': {'list': [['in', 'ner'], {'k': 'v'}]}, 'uni': 'Ünï'}
        targets = [
            'os:Debian', 'os:debian', 'os:DEB*', 'os:*', 'os:', 'os', ':Debian', '*:Debian', '*:kvm', '*:web',
            '*:East-1', '*:ann', '*:*', 'os:deb?an', 'os:debia[nm]', 'os:[!x]ebian', 'osmajorrelease:12',
            'osmajorrelease:1*', 'osmajorrelease:1[0-9]', 'enabled:true', 'enabled:True', 'enabled:1',
            'nothing:none', 'nothing:None', 'nothing:*', 'load:0.5', 'load:0*', 'load:x', 'empty:*', 'empty:x',
            'emptylist:*', 'roles:web', 'roles:edge', 'roles:7', 'roles:true', 'roles:w*', 'roles:x', 'roles:0',
            'roles:0:web', 'roles:0_0:web', 'roles:1:edge', 'roles:-1:true', 'roles:9:web', 'users:name:ann', 'users:name:bob',
            'users:ann', 'users:name', 'users:0:name:ann', 'users:1:name:bob', 'users:-1:name:bob',
            'users:uid:1000', 'users:*', 'users:x', 'users:2:name:x', 'meta:dc:name:east-1', 'meta:dc:name:east*',
            'meta:dc:*', 'meta:dc', 'meta:dc:name', 'meta:dc:rack:r1:a', 'meta:dc:rack:r1*', 'meta:tags:x',
            'meta:tags:1:y', 'meta:*:name:east-1', 'meta:*:x', 'meta:x', 'a:b:colon-key', 'a:b:nested', 'a:b:*',
            'a:b', 'path:/srv/*', 'mixed:case', 'Mixed:case', 'Mixed:CASE', 'nested:list:in', 'nested:list:k:v',
            'nested:list:0:in', 'nested:list:1:k:v', 'nested:list:*', 'nested:list:x', 'uni:ünï', 'uni:*',
            'os:deb.*', 'os:^deb', 'os:ian', 'os:.*ian$', 'os:D.B', 'roles:w.b', 'osmajorrelease:1[0-9]$',
            'os:(', 'os:\\Debian', 'users:name:a.n', 'meta:dc:name:east-[0-9]', 'os|debian', 'meta|dc|name|east-1',
            'meta|dc:name|east-1', 'a:b|nested', 'x:y', '', 'os@Debian', 'a@b', 'meta@dc@name@east-1', 'a@b@nested']
        out = []
        for t in targets:
            for d in (':', '|', '@'):
                if d != ':' and d not in t:
                    continue
                for mode, kw in (('glob', {}), ('pcre', {'regex_match': True}), ('exact', {'exact_match': True})):
                    out.append([t, d, mode, bool(salt.utils.data.subdict_match(data, t, delimiter=d, **kw))])
        print('{"data": ' + json.dumps(data) + ',\n "cases": [\n' + ',\n'.join('  ' + json.dumps(c) for c in out) + '\n]}')
        sys.exit()
    if sys.argv[2:] == ['pillar']:
        import ipaddress, salt.config, salt.loader, salt.pillar, salt.state, salt.template, salt.utils.templates
        fix = os.path.join(os.path.dirname(tree), 'pillar')
        opts = salt.config.minion_config(os.path.join(cfg, 'minion'))
        roster = salt.template.compile_template(os.path.join(fix, 'roster'), salt.loader.render(opts, {}), opts['renderer'],
                                                opts['renderer_blacklist'], opts['renderer_whitelist'])
        for mid, data in roster.items():
            mid = str(mid)
            host = data if isinstance(data, str) else data.get('host', mid)
            ip = ipaddress.ip_address(host)
            grains = {f'ipv{ip.version}': [str(ip)]}
            o = salt.config.minion_config(os.path.join(cfg, 'minion'))
            o.update(id=mid, grains=grains, file_roots={'base': [os.path.join(fix, 'states')]},
                     pillar_roots={'base': [os.path.join(fix, 'pillar')]})
            pillar = salt.pillar.Pillar(o, grains, mid, 'base').compile_pillar()
            if '_errors' in pillar:
                sys.exit(f'{mid}: {pillar["_errors"]}')
            o['pillar'] = pillar
            hs = salt.state.HighState(o, initial_pillar=pillar)
            chunks = hs.compile_low_chunks()
            if not all(isinstance(c, dict) for c in chunks):
                sys.exit(f'{mid}: {chunks}')
            r = salt.utils.templates.JINJA(os.path.join(fix, 'states', 'app.conf.j2'), to_str=True, salt=hs.state.functions,
                                           pillar=pillar, grains=grains, opts=o, saltenv='base', sls='app')
            if not r['result']:
                sys.exit(f'{mid}: {r["data"]}')
            out[mid] = {'pillar': pillar, 'names': {c['__id__']: c['name'] for c in chunks}, 'app.conf': r['data']}
        print(json.dumps(out, indent=1, sort_keys=True))
        sys.exit()
    if sys.argv[2:] == ['jinja']:
        base = '/tmp/conn3x-salt-jinja'
        shutil.rmtree(base, ignore_errors=True)
        ran = call(cfg, f'--file-root={tree}', 'state.sls', 'jinja.written')
        if not isinstance(ran, dict) or any(r['result'] is not True for r in ran.values()):
            sys.exit(f'state.sls jinja.written: {ran}')
        rel = platform.freedesktop_os_release()
        grains = call(cfg, 'grains.item', 'os', 'os_family', 'osmajorrelease')
        files = {}
        for f in sorted(os.listdir(base)):
            p = os.path.join(base, f)
            if os.path.isfile(p):
                with open(p) as fh:
                    files[f] = fh.read()
        print(json.dumps({'os_release': {k: rel.get(k, '') for k in ('ID', 'ID_LIKE', 'VERSION_ID', 'VERSION_CODENAME')},
                          'grains': grains,
                          'ran': [r['__id__'] for r in sorted(ran.values(), key=lambda r: r['__run_num__'])],
                          'files': files}, indent=1, sort_keys=True))
        sys.exit()
    if sys.argv[2:] == ['cron']:
        apply('cron.written')
        print(json.dumps({u: run('crontab', '-l', '-u', u).splitlines() for u in ('root', 'nobody')}, indent=1))
        sys.exit()
    if sys.argv[2:] in (['pkgrepo'], ['rpm']):
        rpm = sys.argv[2] == 'rpm'
        apply('pkgrepo.rpm' if rpm else 'pkgrepo.written')
        out = {}
        for p in sorted(glob.glob('/etc/yum.repos.d/c3x*.repo' if rpm else '/etc/apt/sources.list.d/c3x*') + glob.glob('/etc/apt/sources.list') + glob.glob('/etc/apt/keyrings/c3x*')):
            with open(p, 'rb') as f:
                b = f.read()
            out[p] = hashlib.sha256(b).hexdigest() if 'keyrings' in p else b.decode().splitlines()
        print(json.dumps(out, indent=1, sort_keys=True))
        sys.exit()
    if sys.argv[2:] == ['git']:
        base = '/tmp/conn3x-salt-git'
        shutil.rmtree(base, ignore_errors=True)
        work = os.path.join(base, 'work')
        # Fixed names and dates, so the commits are the same on every run.
        env = dict(os.environ, GIT_AUTHOR_NAME='c3x', GIT_AUTHOR_EMAIL='c3x@example.invalid', GIT_COMMITTER_NAME='c3x',
                   GIT_COMMITTER_EMAIL='c3x@example.invalid', GIT_AUTHOR_DATE='2026-01-01T00:00:00Z', GIT_COMMITTER_DATE='2026-01-01T00:00:00Z')
        def git(*args):
            return run('git', '-C', work, *args, env=env).strip()
        os.makedirs(work)
        git('init', '-q', '-b', 'main')
        for n in ('one', 'two'):
            with open(os.path.join(work, 'file'), 'a') as f:
                f.write(n + '\n')
            git('add', 'file')
            git('commit', '-q', '-m', n)
        git('tag', '-a', '-m', 'v1', 'v1', 'HEAD~1')
        git('checkout', '-q', '-b', 'dev')
        git('commit', '-q', '--allow-empty', '-m', 'dev')
        git('checkout', '-q', 'main')
        run('git', 'clone', '-q', '--bare', work, os.path.join(base, 'remote.git'))
        git('remote', 'add', 'origin', os.path.join(base, 'remote.git'))
        def refs():
            return dict(reversed(l.split('\t')) for l in run('git', 'ls-remote', os.path.join(base, 'remote.git')).splitlines())
        def checkouts():
            out = {}
            for d in ('head', 'dev', 'tag'):
                p = os.path.join(base, d)
                head = subprocess.run(['git', '-C', p, 'symbolic-ref', '-q', 'HEAD'], capture_output=True, text=True).stdout.strip()
                out[p] = {'commit': run('git', '-C', p, 'rev-parse', 'HEAD').strip(), 'branch': head,
                          'commits': int(run('git', '-C', p, 'rev-list', '--count', 'HEAD')),
                          'shallow': os.path.exists(os.path.join(p, '.git', 'shallow'))}
            return out
        apply('git.written')
        first, before = checkouts(), refs()
        git('checkout', '-q', 'dev')
        git('commit', '-q', '--allow-empty', '-m', 'dev moved')
        git('push', '-q', 'origin', 'dev')
        apply('git.written')
        print(json.dumps({'remote': before, 'first': first, 'moved': refs(), 'second': checkouts()}, indent=1, sort_keys=True))
        sys.exit()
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
