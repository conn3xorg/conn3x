# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Writes filters.ansible.json: for generated strings, what Ansible's
# templating gives for {{ x | dirname }}, {{ x | basename }} and
# {{ x | lower }}. TestFiltersMatchAnsible checks the converter's HCL
# against it. Made with ansible-core 2.22.0 (ansible-requirements.txt):
#   python3 -I filters.gen.py > filters.ansible.json
import json, random, sys, unicodedata
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template

rnd = random.Random(1556)
pieces = ['/', '//', 'a', 'B', 'z9', '.', '..', ' ', '\n', '\t', '$', '~', 'x.y', '\\', ':', '-',
          'İ', 'É', 'ß', 'Σ', 'ǅ', 'ﬁ', 'é']
values = ['', '/', '//', '///', '.', '..', 'a', 'a/', '/a', '/a/', 'a//b', '//a', '/a/b/', 'a/b//',
          '/etc/sysctl.d/90-swap.conf', '/etc/kubernetes/kubeadm-kubelet-config.yaml', 'Ubuntu', 'Debian']
while len(values) < 600:
    values.append(''.join(rnd.choice(pieces) for _ in range(rnd.randint(1, 8))))
# Conn3x reads variables as NFC text, as it reads any value.
values = [v for v in values if unicodedata.normalize('NFC', v) == v]

loader = DataLoader()
cases = []
for v in values:
    t = Templar(loader=loader, variables={'x': v})
    row = [v]
    for f in ['dirname', 'basename', 'lower']:
        out = t.template(trust_as_template('{{ x | %s }}' % f))
        assert isinstance(out, str), (v, f, out)
        row.append(out)
    cases.append(row)
json.dump({'ansible': '2.22.0', 'cases': cases}, sys.stdout, ensure_ascii=False, indent=0)
print()
