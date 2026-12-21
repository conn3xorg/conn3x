#!/usr/bin/env python3
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
"""Writes the table of every module Ansible can load and the arguments its
argspec marks no_log, for conn3x convert ansible (#2220).

Run it with the Python that has ansible-core and the ansible package
installed, from the repository's root:

    "$(head -1 "$(which ansible)" | cut -c3-)" scripts/gen_ansible_nolog.py \
        > internal/conn3x/convert/ansible/nologargs.txt

It reads ansible-core and every collection in the ansible package's
ansible_collections and in each ANSIBLE_COLLECTIONS_PATH directory (by
default ~/.ansible/collections and /usr/share/ansible/collections),
the first copy of each as Ansible finds it. It walks each Python file's
syntax tree for a dict or a dict() call that sets no_log=True, with its
aliases, and each PowerShell file for no_log = $true, in either of its
argspec forms. A module hides what its own argspecs do, and those of
every module_utils file it imports, transitively, and of its action
plugin; an import the walk can't follow gives it all of its
collection's module_utils. A suboption's argument, one under another
option's options, has a ^ before it; when an options isn't a literal
the walk can read, every one in the file counts as a suboption's. Each
collection also has every argument any of its files, or a collection
it depends on, hides, for another version of a module that takes one.
Redirects in a collection's meta/runtime.yml, and ansible-core's builtin
routing, are modules too, followed to the end of their chain.

The output, kept small as it's embedded in conn3x: a header of # lines
with the versions read; a line "!name,name,..." of every argument name;
a line "%NAME,..." of every environment variable a no_log argument falls
back to; a line "?name,..." of every ansible.builtin name ansible-core
routes to a collection that isn't installed; a line "=i,i,..." for each
set of arguments, the first empty, each i a
name's place in the ! line; then, for each collection, a line
"@namespace.collection<TAB>set", the collection's arguments, followed
by a line "n<TAB>rest<TAB>set" for each of its modules, in order,
without <TAB>set for the empty one: the module's name is the first n
characters of the one before it, then rest. Every number, n, i and a
set's place among the = lines, is in base 36.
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


# NOLOG_ENVS are the environment variables a no_log argument falls back
# to, as google.cloud's service_account_contents does to
# GCP_SERVICE_ACCOUNT_CONTENTS: a task's environment can give one.
NOLOG_ENVS = set()


def spec(n):
    """Whether a dict node or a dict() call sets no_log=True, and its
    aliases; the environment variables it falls back to go to NOLOG_ENVS."""
    no_log, aliases, envs = False, [], []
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
        if k == "fallback" and isinstance(v, ast.Tuple) and len(v.elts) > 1:
            envs = [e for e in (literal(v.elts[1]) or []) if isinstance(e, str)]
    if no_log:
        NOLOG_ENVS.update(envs)
    return no_log, aliases


def py_args(path):
    """What path's argspecs mark no_log, each a suboption's, under another
    option's options, with a ^ before it. When an options isn't a literal
    the walk can read, every one counts as a suboption."""
    try:
        tree = ast.parse(open(path, encoding="utf-8", errors="replace").read())
    except Exception:
        return set()
    nested, opaque = set(), False
    for n in ast.walk(tree):
        values = []
        if isinstance(n, ast.Dict):
            values = [v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and k.value == "options"]
        elif isinstance(n, ast.Call):
            values = [kw.value for kw in n.keywords if kw.arg == "options"]
        for v in values:
            if isinstance(v, ast.Dict) or isinstance(v, ast.Call) and getattr(v.func, "id", None) == "dict":
                nested.update(id(x) for x in ast.walk(v))
            elif not (isinstance(v, ast.Constant) and v.value is None):
                opaque = True
    out = set()

    def add(name, value):
        no_log, aliases = spec(value)
        if no_log and isinstance(name, str):
            mark = "^" if opaque or id(value) in nested else ""
            out.update(mark + x for x in [name] + aliases)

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


# A PowerShell argspec entry, in either form: name = @{ ...; no_log =
# $true; ... }, or Name = 'name' followed by Option = @{ ...; no_log =
# $true; ... }, as microsoft.ad's modules write it; with its aliases.
PS_ENTRY = re.compile(r"""['"]?([A-Za-z_][\w-]*)['"]?\s*=\s*@\{([^{}]*)\}""")
PS_NAMED = re.compile(r"""\bName\s*=\s*['"]([^'"]+)['"]\s*;?\s*Option\s*=\s*@\{([^{}]*)\}""", re.I)
PS_NOLOG = re.compile(r"no_log\s*=\s*\$true", re.I)
PS_ALIASES = re.compile(r"aliases\s*=\s*(?:@\()?([^;)\n]*)", re.I)
PS_REQUIRES = re.compile(r"^\s*#(?:Requires\s+-Module|AnsibleRequires\s+-(?:PowerShell|CSharpUtil))\s+(\S+)", re.I | re.M)

PS_EXTS = (".ps1", ".psm1", ".cs")


def ps_args(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    out = set()
    mark = "^" if re.search(r"\boptions\s*=", text, re.I) else ""  # suboptions the regexps can't place
    for rx in (PS_ENTRY, PS_NAMED):
        for m in rx.finditer(text):
            if PS_NOLOG.search(m.group(2)) and m.group(1).lower() != "option":
                out.add(mark + m.group(1))
                a = PS_ALIASES.search(m.group(2))
                if a:
                    out.update(mark + x for x in re.findall(r"""['"]([^'"]+)['"]""", a.group(1)))
    return out


def module_name(path):
    name = os.path.splitext(os.path.basename(path))[0]
    return name[1:] if name.startswith("_") else name  # a deprecated module


class Index:
    """Every Python and PowerShell file of ansible-core and the
    collections, by its dotted name, and what each one's argspecs hide,
    with those of every module_utils file it imports, transitively."""

    def __init__(self):
        self.files = {}  # dotted name -> path; the first found wins, as Ansible's search does
        self.names = {}  # path -> dotted name
        self.closed = {}
        self.utils = {}  # collection -> every module_utils file's args, for an import the walk can't follow

    def add_tree(self, base, top):
        for p in glob.glob(os.path.join(base, top, "**", "*"), recursive=True):
            if not p.endswith((".py",) + PS_EXTS):
                continue
            rel = os.path.relpath(p, base)
            dotted = os.path.splitext(rel)[0].replace(os.sep, ".")
            if dotted.endswith(".__init__"):
                dotted = dotted[: -len(".__init__")]
            if self.files.setdefault(dotted, p) == p:
                self.names[p] = dotted
            if p.endswith(PS_EXTS) and "module_utils" in rel:
                self.files.setdefault(os.path.splitext(os.path.basename(p))[0], p)  # Ansible.ModuleUtils.X, Ansible.Basic

    def dotted(self, path):
        return self.names.get(path)

    def collection(self, dotted):
        parts = (dotted or "").split(".")
        return parts[1] + "." + parts[2] if parts[0] == "ansible_collections" and len(parts) > 2 else "ansible.builtin"

    def imports(self, path):
        """The files path imports, and whether it imports a module_utils
        file the walk can't find."""
        dotted = self.dotted(path) or ""
        pkg = dotted.split(".")[:-1] if not path.endswith("__init__.py") else dotted.split(".")
        found, lost = set(), False
        text = open(path, encoding="utf-8", errors="replace").read()
        groups = []
        if path.endswith(".py"):
            try:
                tree = ast.parse(text)
            except Exception:
                return found, True
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom):
                    parts = pkg[: len(pkg) - n.level + 1] if n.level else []
                    m = ".".join(parts + ([n.module] if n.module else []))
                    groups.append([m] + [m + "." + a.name for a in n.names])
                elif isinstance(n, ast.Import):
                    groups.extend([a.name] for a in n.names)
        else:
            for m in PS_REQUIRES.findall(text):
                if m.startswith("."):
                    level = len(m) - len(m.lstrip("."))
                    m = ".".join(pkg[: len(pkg) - level + 1] + [m.lstrip(".")])
                groups.append([m])
        for g in groups:
            hits = [self.files[c] for c in g if c in self.files]
            found.update(hits)
            if not hits and any("module_utils" in c or c.startswith("Ansible.") for c in g):
                lost = True
        return found, lost

    def own(self, path):
        return ps_args(path) if path.endswith(PS_EXTS) else py_args(path)

    def args(self, path):
        """What path's argspecs hide, with every file it imports."""
        if path in self.closed:
            return self.closed[path]
        self.closed[path] = set()  # a cycle adds nothing more
        out = set(self.own(path))
        found, lost = self.imports(path)
        for f in found:
            out |= self.args(f)
        if lost:
            out |= self.collection_utils(self.collection(self.dotted(path)))
        self.closed[path] = out
        return out

    def collection_utils(self, coll):
        if coll not in self.utils:
            self.utils[coll] = set()
            prefix = "ansible.module_utils." if coll == "ansible.builtin" else "ansible_collections." + coll + ".plugins.module_utils."
            for d, p in list(self.files.items()):
                if d.startswith(prefix):
                    self.utils[coll] |= self.own(p)
        return self.utils[coll]


def tree_args(index, top):
    """Every argument any Python or PowerShell file under top hides,
    without the ^ that marks a suboption's."""
    out = set()
    for p in glob.glob(os.path.join(top, "**", "*"), recursive=True):
        if p.endswith((".py",) + PS_EXTS):
            out.update(a.lstrip("^") for a in index.own(p))
    return out


def read_modules(index, mod_dir, action_dir, mods):
    """Adds the modules under mod_dir, each with what its argspecs and
    those of what it imports hide, and its action plugin's, to mods."""
    for p in glob.glob(os.path.join(mod_dir, "**", "*"), recursive=True):
        if p.endswith((".py", ".ps1")) and not p.endswith("__init__.py"):
            mods.setdefault(module_name(p), set()).update(index.args(p))
    for p in glob.glob(os.path.join(action_dir, "*.py")):
        if module_name(p) in mods:
            mods[module_name(p)].update(index.args(p))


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
    site = os.path.dirname(core)
    table = {}  # collection -> modules -> args
    shared = {}  # collection -> every argument any of its files hides
    deps = {}  # collection -> the collections it depends on
    redirects = {}  # collection -> name -> target
    versions = ["ansible-core " + release.__version__]

    # ConfigManager leaves the default's {{ ANSIBLE_HOME }} unrendered, so
    # the default paths are written out.
    env = os.environ.get("ANSIBLE_COLLECTIONS_PATH") or os.environ.get("ANSIBLE_COLLECTIONS_PATHS")
    paths = env.split(os.pathsep) if env else ["~/.ansible/collections", "/usr/share/ansible/collections"]
    shown = dict((os.path.expanduser(p), p) for p in paths)  # ~ kept, so no home directory is written
    paths = [os.path.expanduser(p) for p in paths]
    paths.append(site)  # the ansible package's

    index = Index()
    index.add_tree(site, "ansible")
    for base in paths:
        index.add_tree(base, "ansible_collections")

    table["ansible.builtin"] = {}
    shared["ansible.builtin"] = tree_args(index, core)
    read_modules(index, os.path.join(core, "modules"), os.path.join(core, "plugins", "action"), table["ansible.builtin"])
    redirects["ansible.builtin"] = routes(os.path.join(core, "config", "ansible_builtin_runtime.yml"))

    for base in paths:
        for root in sorted(glob.glob(os.path.join(base, "ansible_collections", "*", "*"))):
            if not os.path.isdir(os.path.join(root, "plugins")) and not os.path.isdir(os.path.join(root, "meta")):
                continue
            ns, coll = root.split(os.sep)[-2:]
            name = ns + "." + coll
            if name in table:
                continue  # a later path's copy, which Ansible doesn't load
            mods = table.setdefault(name, {})
            shared[name] = tree_args(index, os.path.join(root, "plugins"))
            read_modules(index, os.path.join(root, "plugins", "modules"), os.path.join(root, "plugins", "action"), mods)
            redirects.setdefault(name, {}).update(routes(os.path.join(root, "meta", "runtime.yml")))
            try:
                info = json.load(open(os.path.join(root, "MANIFEST.json")))["collection_info"]
                v = info["version"]
            except (OSError, ValueError, KeyError):
                continue
            deps[name] = set(info.get("dependencies") or {})
            if base != paths[-1]:
                versions.append(name + " " + v + " (" + shown[base] + ")")
    try:
        import importlib.metadata as md

        versions.insert(1, "ansible " + md.version("ansible"))
    except Exception:
        pass

    # A redirect is a module with its target's arguments, followed to the
    # end of its chain, as ansible.builtin's mysql_user goes to
    # community.mysql and on to ansible.mysql; one whose end isn't here
    # stays out, so the converter treats it as unknown.
    def follow(coll, mod, hops=0):
        if mod in table.get(coll, {}):
            return table[coll][mod]
        target = redirects.get(coll, {}).get(mod) or redirects.get(coll, {}).get(coll + "." + mod)
        if not target or hops > 16:
            return None
        tcoll, _, tmod = target.rpartition(".")
        return follow(tcoll, tmod, hops + 1)

    routed = set()  # ansible.builtin names routed to a collection that isn't here
    for name, rs in redirects.items():
        mods = table.setdefault(name, {})
        for short in list(rs):
            short = short.split(".")[-1]
            if short not in mods:
                args = follow(name, short)
                if args is not None:
                    mods[short] = set(args)
                elif name == "ansible.builtin":
                    routed.add(short)

    # Another version of a module can take an argument this one doesn't,
    # which another module of its collection, or of one it depends on, as
    # network platforms do ansible.netcommon, hides: each is the
    # collection's too, counted wherever a task gives it.
    for name, ds in deps.items():
        for d in ds:
            shared.setdefault(name, set()).update(shared.get(d, set()))
    all_sets = [args for mods in table.values() for args in mods.values()] + [shared.get(n, set()) for n in table]
    names = sorted({a for args in all_sets for a in args})
    index_of = {a: i for i, a in enumerate(names)}

    def key(args):
        return ",".join(base36(index_of[a]) for a in sorted(args))

    sets = sorted({key(args) for args in all_sets} | {""}, key=lambda x: (len(x), x))
    set_index = {x: i for i, x in enumerate(sets)}

    print("# Generated by scripts/gen_ansible_nolog.py; do not edit.")
    for v in versions:
        print("# " + v)
    print("!" + ",".join(names))
    print("%" + ",".join(sorted(NOLOG_ENVS)))
    print("?" + ",".join(sorted(routed)))
    for x in sets:
        print("=" + x)
    for name in sorted(table):
        mods = table[name]
        if not mods:
            continue
        print("@" + name + "\t" + base36(set_index[key(shared.get(name, set()))]))
        prev = ""
        for m in sorted(mods):
            n = len(os.path.commonprefix([prev, m]))
            r = base36(set_index[key(mods[m])])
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
