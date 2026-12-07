# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Writes lex.jinja.json: what Jinja renders each template below to under
# every trim_blocks and lstrip_blocks setting, with x true, y false, v
# "V" and xs ["a", "b"]. TestLexMatchesJinja checks the parser against it.
# Made with Jinja 3.1.6, the version salt-requirements.txt pins:
#   python -I lex.gen.py > lex.jinja.json
import json, jinja2

templates = [
    "a\n{% if x %}\nb\n{% endif %}\nc\n",
    "  {% if x %}\n  b\n  {% endif %}\nc",
    "{% if x %}b{% endif %}\n\t{% if y %}c{% else %}d{% endif %}\n",
    "a {% if x %}b{% endif %} c\n  {# note #}\n  x\n",
    "  {%- if x %}\n b\n  {%+ endif %}\n  {% if x -%}\n  c\n  {%- endif +%}\nd",
    "{% for i in xs %}\n  {{ i }}\n  {% endfor %}\n",
    "  {{ v }}\n  {% for i in xs %}{{ i }}{% endfor %}\n    {% if y %}\nn\n    {% elif x %}\ne\n    {% endif %}\n",
    " \t {# c #}\n{% if x %} {% if x %}\n {% endif %} {% endif %}\n",
]
out = []
for src in templates:
    rendered = {}
    for trim in (False, True):
        for lstrip in (False, True):
            env = jinja2.Environment(trim_blocks=trim, lstrip_blocks=lstrip, keep_trailing_newline=True)
            rendered[f'{trim},{lstrip}'] = env.from_string(src).render(x=True, y=False, v='V', xs=['a', 'b'])
    out.append({'template': src, 'rendered': rendered})
print(json.dumps(out, indent=1))
