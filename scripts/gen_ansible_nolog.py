#!/usr/bin/env python3
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
"""Writes the table of every module Ansible can load and the arguments its
argspec marks no_log, for conn3x convert ansible (#2220).

Run it with the Python that has ansible-core and the ansible package
installed, from the repository's root:

    "$(head -1 "$(which ansible)" | cut -c3-)" scripts/gen_ansible_nolog.py \
        > internal/conn3x/convert/ansible/nologargs.txt

It reads ansible-core's modules and module_utils, and every collection
in the ansible package's ansible_collections and in each
ANSIBLE_COLLECTIONS_PATH directory (by default ~/.ansible/collections
and /usr/share/ansible/collections), walking each Python file's syntax
tree for a dict or a dict() call that sets no_log=True, with its
aliases, and each PowerShell module for no_log = $true. Arguments a
collection's module_utils, doc_fragments or action plugins set go to
every module in it, and in every collection that depends on it, as
network platforms take ansible.netcommon's provider. Redirects in a
collection's meta/runtime.yml, and ansible-core's builtin routing, are
modules too, with their target's arguments.

The output, kept small as it's embedded in conn3x: a header of # lines
with the versions read; a line "!name,name,..." of every argument name;
a line "=i,i,..." for each set of arguments some module may hide, the
first empty, each i a name's place in the ! line; then, for each
collection, a line "@namespace.collection<TAB>set", the arguments every
module in it may hide, followed by a line "n<TAB>rest<TAB>set" for each
of its modules, in order, without <TAB>set for the empty one: the
module's name is the first n characters of the one before it, then rest. Every number, n, i and a set's place among
the = lines, is in base 36.
"""

import ast
import glob
import json
import os
import re
import sys

import yaml

import ansible
from ansible import release


def literal(n):
    try:
        return ast.literal_eval(n)
    except Exception:
        return None


def spec(n):
    """Whether a dict node or a dict() call sets no_log=True, and its aliases."""
    no_log, aliases = False, []
    if isinstance(n, ast.Dict):
        items = [(k.value, v) for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)]
    elif isinstance(n, ast.Call) and getattr(n.func, "id", None) == "dict":
        items = [(kw.arg, kw.value) for kw in n.keywords]
    else:
        return False, []
    for k, v in items:
        if k == "no_log" and isinstance(v, ast.Constant) and v.value is True:
            no_log = True
        if k == "aliases":
            aliases = [a for a in (literal(v) or []) if isinstance(a, str)]
    return no_log, aliases


def py_args(path):
    try:
        tree = ast.parse(open(path, encoding="utf-8", errors="replace").read())
    except Exception:
        return set()
    out = set()

    def add(name, value):
        no_log, aliases = spec(value)
        if no_log and isinstance(name, str):
            out.update([name] + aliases)

    for n in ast.walk(tree):
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if isinstance(k, ast.Constant):
                    add(k.value, v)
        elif isinstance(n, ast.Call):
            for kw in n.keywords:
                if kw.arg:
                    add(kw.arg, kw.value)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                    add(t.slice.value, n.value)
    return out


# A PowerShell argspec entry: name = @{ ...; no_log = $true; ... }, with
# its aliases.
PS_ENTRY = re.compile(r"""['"]?([A-Za-z_][\w-]*)['"]?\s*=\s*@\{([^{}]*)\}""")
PS_NOLOG = re.compile(r"no_log\s*=\s*\$true", re.I)
PS_ALIASES = re.compile(r"aliases\s*=\s*(?:@\()?([^;)\n]*)", re.I)


def ps_args(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    out = set()
    for m in PS_ENTRY.finditer(text):
        if PS_NOLOG.search(m.group(2)):
            out.add(m.group(1))
            a = PS_ALIASES.search(m.group(2))
            if a:
                out.update(re.findall(r"""['"]([^'"]+)['"]""", a.group(1)))
    return out


def file_args(path):
    return ps_args(path) if path.endswith(".ps1") else py_args(path)


def module_name(path):
    name = os.path.splitext(os.path.basename(path))[0]
    return name[1:] if name.startswith("_") else name  # a deprecated module


def read_collection(root, mods, shared):
    """Adds a collection's modules and their arguments, and the ones every
    module in it shares, to mods and shared, keyed by the collection's name."""
    for p in glob.glob(os.path.join(root, "plugins", "modules", "**", "*"), recursive=True):
        if p.endswith((".py", ".ps1")) and not p.endswith("__init__.py"):
            mods.setdefault(module_name(p), set()).update(file_args(p))
    for sub in ("module_utils", "doc_fragments", "action"):
        for p in glob.glob(os.path.join(root, "plugins", sub, "**", "*"), recursive=True):
            if p.endswith((".py", ".ps1", ".psm1")):
                shared.update(file_args(p))


def routes(runtime):
    try:
        doc = yaml.safe_load(open(runtime)) or {}
    except (OSError, yaml.YAMLError):
        return {}
    out = {}
    for name, r in ((doc.get("plugin_routing") or {}).get("modules") or {}).items():
        if isinstance(r, dict) and isinstance(r.get("redirect"), str):
            out[name] = r["redirect"]
    return out


def main():
    core = os.path.dirname(ansible.__file__)
    table = {}  # collection -> (modules -> args, shared args)
    redirects = {}  # collection -> name -> target
    deps = {}  # collection -> the collections it depends on
    versions = ["ansible-core " + release.__version__]

    mods, shared = {}, set()
    for p in glob.glob(os.path.join(core, "modules", "*.py")):
        if not p.endswith("__init__.py"):
            mods.setdefault(module_name(p), set()).update(file_args(p))
    for sub in ("module_utils", "plugins/action"):
        for p in glob.glob(os.path.join(core, sub, "**", "*"), recursive=True):
            if p.endswith((".py", ".ps1", ".psm1")):
                shared.update(file_args(p))
    table["ansible.builtin"] = (mods, shared)
    redirects["ansible.builtin"] = routes(os.path.join(core, "config", "ansible_builtin_runtime.yml"))

    # ConfigManager leaves the default's {{ ANSIBLE_HOME }} unrendered, so
    # the default paths are written out.
    env = os.environ.get("ANSIBLE_COLLECTIONS_PATH") or os.environ.get("ANSIBLE_COLLECTIONS_PATHS")
    paths = env.split(os.pathsep) if env else ["~/.ansible/collections", "/usr/share/ansible/collections"]
    shown = dict((os.path.expanduser(p), p) for p in paths)  # ~ kept, so no home directory is written
    paths = [os.path.expanduser(p) for p in paths]
    paths.append(os.path.dirname(core))  # the ansible package's
    for base in paths:
        for root in sorted(glob.glob(os.path.join(base, "ansible_collections", "*", "*"))):
            if not os.path.isdir(os.path.join(root, "plugins")) and not os.path.isdir(os.path.join(root, "meta")):
                continue
            ns, coll = root.split(os.sep)[-2:]
            name = ns + "." + coll
            mods, shared = table.setdefault(name, ({}, set()))
            read_collection(root, mods, shared)
            redirects.setdefault(name, {}).update(routes(os.path.join(root, "meta", "runtime.yml")))
            try:
                info = json.load(open(os.path.join(root, "MANIFEST.json")))["collection_info"]
                v = info["version"]
            except (OSError, ValueError, KeyError):
                continue
            deps.setdefault(name, set()).update(info.get("dependencies") or {})
            if base != paths[-1]:
                versions.append(name + " " + v + " (" + shown[base] + ")")
    try:
        import importlib.metadata as md

        versions.insert(1, "ansible " + md.version("ansible"))
    except Exception:
        pass

    # A collection's modules can take the argspecs of the module_utils of
    # a collection it depends on, as network platforms take
    # ansible.netcommon's provider: those arguments are its shared ones too.
    for name, ds in deps.items():
        for d in ds:
            if d in table and name in table:
                table[name][1].update(table[d][1])

    # A redirect is a module with its target's arguments; one whose target
    # isn't here stays out, so the converter treats it as unknown.
    for name, rs in redirects.items():
        mods, _ = table.setdefault(name, ({}, set()))
        for short, target in rs.items():
            short = short.split(".")[-1]
            tcoll, _, tmod = target.rpartition(".")
            if tcoll in table and tmod in table[tcoll][0] and short not in mods:
                mods[short] = set(table[tcoll][0][tmod]) | table[tcoll][1]

    names = sorted({a for mods, shared in table.values() for args in list(mods.values()) + [shared] for a in args})
    index = {a: i for i, a in enumerate(names)}

    sets = sorted({",".join(base36(index[a]) for a in sorted(args)) for mods, shared in table.values() for args in list(mods.values()) + [shared]}, key=lambda x: (len(x), x))
    set_index = {x: i for i, x in enumerate(sets)}

    def refs(args):
        return base36(set_index[",".join(base36(index[a]) for a in sorted(args))])

    print("# Generated by scripts/gen_ansible_nolog.py; do not edit.")
    for v in versions:
        print("# " + v)
    print("!" + ",".join(names))
    for x in sets:
        print("=" + x)
    for name in sorted(table):
        mods, shared = table[name]
        if not mods:
            continue
        print("@" + name + "\t" + refs(shared))
        prev = ""
        for m in sorted(mods):
            n = len(os.path.commonprefix([prev, m]))
            r = refs(mods[m])
            print(base36(n) + "\t" + m[n:] + ("" if r == "0" else "\t" + r))
            prev = m


def base36(n):
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while True:
        n, r = divmod(n, 36)
        out = digits[r] + out
        if n == 0:
            return out

if __name__ == "__main__":
    sys.exit(main())
