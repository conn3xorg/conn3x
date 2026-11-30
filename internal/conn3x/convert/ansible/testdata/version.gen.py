# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Writes version.ansible.json: for generated pairs of versions, what
# ansible-core's version test gives for each operator spelling, T, F, or E
# where it fails. TestVersionMatchesAnsible checks the converter against
# it. Made with ansible-core 2.22.0 (ansible-requirements.txt):
#   python3 -I version.gen.py > version.ansible.json
import json, random
from ansible.plugins.test.core import TestModule

test = TestModule().tests()['version']
ops = ['==', '=', 'eq', '<', 'lt', '<=', 'le', '>', 'gt', '>=', 'ge', '!=', '<>', 'ne']
rnd = random.Random(1522)
parts = ['0', '1', '2', '9', '10', '12', '99', '100', '01', '007', '00', '123456789012345678901234567890']

def dotted():
    return '.'.join(rnd.choice(parts) for _ in range(rnd.randint(1, 4)))

pairs = [(dotted(), dotted()) for _ in range(300)]
for _ in range(60):
    a = dotted()
    pairs.append((a, a))
    pairs.append((a, a + '.' + rnd.choice(parts)))
    pairs.append((a + '.' + rnd.choice(parts), a))
# Forms outside numbers and dots, which the converter refuses.
other = ['1.2a', '1.2.post1', 'v1.2', ' 1.2', '1.2 ', '1..2', '.1', '1.', '1-2', '1.2B', '١.٢', '', '1.2.0rc1']
pairs += [(o, '1.2') for o in other] + [('1.2', o) for o in other]

def run(a, b, op):
    try:
        return 'T' if test(a, b, op) else 'F'
    except Exception:
        return 'E'

rows = [json.dumps([a, b, ''.join(run(a, b, op) for op in ops)], ensure_ascii=False) for a, b in pairs]
print('{"ops": %s, "cases": [\n%s\n]}' % (json.dumps(ops), ',\n'.join(rows)))
