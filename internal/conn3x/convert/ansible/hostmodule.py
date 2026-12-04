#!/usr/bin/env python3
# Written by conn3x convert ansible -host-modules. A Conn3x script step
# program that runs an Ansible module already installed on the host, from
# ansible-core or a collection you installed there. Nothing from Ansible is
# in this file or shipped with Conn3x: it starts the module as its own
# process, hands it a file of the task's arguments and reads the JSON it
# prints.
#
# read   runs the module in check mode, with diff, and keeps whether it
#        would change anything.
# plan   is in sync when check mode said it wouldn't.
# apply  runs the module for real.
# remove refuses: a module run can't be undone in general. Leave on_remove
#        at "forget", and add a task with state: absent if it needs one.
#
# Drift is only what the module's check mode can see. A module without
# check mode can't be planned, so it's refused.
#
# args: {"module": "community.general.xattr", "params": {...}}
#   module may be a short name, such as xattr. It's then looked for as
#   Ansible does, on the host: in "collections" (a play's collections
#   keyword) if given, then in ansible-core, then where the installed
#   ansible-core's routing table, config/ansible_builtin_runtime.yml,
#   redirects it.
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

# Result keys that say how the module ran rather than what it found.
NOISE = {"changed", "diff", "invocation", "warnings", "deprecations", "failed", "skipped"}


def collection_paths():
    """Directories that may hold ansible_collections, as Ansible searches."""
    paths = []
    for var in ("ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_COLLECTIONS_PATHS"):
        paths += [p for p in os.environ.get(var, "").split(os.pathsep) if p]
    homes = [os.path.expanduser("~"), "/root"]
    if os.environ.get("SUDO_USER"):
        homes.append(os.path.expanduser("~" + os.environ["SUDO_USER"]))
    paths += [os.path.join(h, ".ansible", "collections") for h in homes]
    paths += ["/usr/share/ansible/collections", "/etc/ansible/collections"]
    out = []
    for p in paths:
        # Ansible accepts the ansible_collections directory itself too.
        if os.path.basename(os.path.normpath(p)) == "ansible_collections":
            p = os.path.dirname(os.path.normpath(p))
        if os.path.isdir(os.path.join(p, "ansible_collections")) and p not in out:
            out.append(p)
    return out


def target(name):
    """The Python module path of a full module name, and its collection."""
    parts = name.split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("module %r isn't NAME or NAMESPACE.COLLECTION.NAME" % name)
    if parts[0] == "ansible" and parts[1] in ("builtin", "legacy"):
        return "ansible.modules." + parts[2], None
    ns, coll, mod = parts
    return "ansible_collections.%s.%s.plugins.modules.%s" % (ns, coll, mod), ns + "." + coll


def spec(n):
    try:
        return importlib.util.find_spec(n)
    except (ImportError, ValueError):
        return None


def package_dir(n):
    s = spec(n)
    locs = list(s.submodule_search_locations or []) if s else []
    return locs[0] if locs else None


def routing(table, name):
    """What a runtime.yml routing table on the host says of module name."""
    if not table:
        return {}
    try:
        import yaml  # ansible-core depends on PyYAML
        with open(table) as f:
            data = yaml.safe_load(f) or {}
        entry = ((data.get("plugin_routing") or {}).get("modules") or {}).get(name)
    except Exception:  # no table, or one that won't parse: no routing
        return {}
    return entry if isinstance(entry, dict) else {}


def find(name, collections):
    """Finds the module on the host as Ansible would, and how to run it.

    A short name is looked for in the play's collections, then in
    ansible-core, then wherever the installed ansible-core's own routing
    table redirects it. A collection's meta/runtime.yml can redirect too.
    """
    paths = collection_paths()
    sys.path[:0] = paths  # so find_spec looks where the module run will
    if spec("ansible.module_utils.basic") is None:
        raise RuntimeError(
            "ansible-core isn't installed for %s on this host, and %s needs it; "
            "install it, such as with: %s -m pip install ansible-core, or dnf install ansible-core"
            % (sys.executable, name, sys.executable))
    short = "." not in name
    if short:
        for c in collections or []:
            py, _ = target(c + "." + name)
            if spec(py) is not None:
                return py, paths
    cand = "ansible.builtin." + name if short else name
    seen = []
    while True:
        if cand in seen:
            raise RuntimeError("%s redirects in a loop: %s" % (name, " -> ".join(seen + [cand])))
        seen.append(cand)
        py, coll = target(cand)
        via = "" if len(seen) == 1 else " (ansible routes %s to %s)" % (name, cand)
        if coll and spec("ansible_collections." + coll) is None:
            raise RuntimeError(
                "the collection %s isn't installed on this host%s (looked in %s and Python's own path); "
                "install it, such as with: ansible-galaxy collection install %s"
                % (coll, via, ", ".join(paths) or "no collection directories", coll))
        if spec(py) is not None:
            return py, paths
        if coll:
            base = package_dir("ansible_collections." + coll)
            table = os.path.join(base, "meta", "runtime.yml") if base else None
        else:
            base = package_dir("ansible")
            table = os.path.join(base, "config", "ansible_builtin_runtime.yml") if base else None
        entry = routing(table, cand.split(".")[-1])
        if isinstance(entry.get("tombstone"), dict):
            raise RuntimeError("%s was removed%s: %s" % (
                cand, via, entry["tombstone"].get("warning_text") or "see its collection's changelog"))
        red = entry.get("redirect")
        if isinstance(red, str) and red.startswith("ansible.legacy."):
            red = "ansible.builtin." + red.split(".", 2)[2]
        if not isinstance(red, str) or red.count(".") != 2:
            where = "the collection " + coll if coll else "ansible-core"
            hint = ("; if it comes from a collection, write its full name, such as namespace.collection.%s"
                    % cand.split(".")[-1]) if short else "; check its name, or install a version that has it"
            raise RuntimeError("%s on this host has no module %s, and its routing doesn't send it anywhere%s"
                               % (where, cand.split(".")[-1], hint))
        cand = red


def run(a, check):
    name = a.get("module")
    if not isinstance(name, str) or not name:
        raise ValueError("args.module must name the Ansible module to run")
    py, paths = find(name, a.get("collections"))
    params = dict(a.get("params") or {})
    params.update(_ansible_check_mode=check, _ansible_diff=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(paths + [p for p in [env.get("PYTHONPATH")] if p])
    # NamedTemporaryFile is created 0600, so only root reads the arguments.
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump({"ANSIBLE_MODULE_ARGS": params}, f)
        f.flush()
        p = subprocess.run([sys.executable, "-m", py, f.name], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, env=env, cwd="/")
    res = None
    out = p.stdout.strip()
    # A module prints one JSON object, though a library may print first.
    for start in [0] + [i + 1 for i, c in enumerate(out) if c == "\n"]:
        if out[start:start + 1] == "{":
            try:
                res = json.loads(out[start:])
                break
            except ValueError:
                pass
    if not isinstance(res, dict):
        raise RuntimeError("%s printed no result (exit %d): %s"
                           % (name, p.returncode, (p.stderr or p.stdout).strip()[-600:]))
    if res.get("failed") or p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (name, res.get("msg") or "exit %d" % p.returncode))
    if check and res.get("skipped"):
        raise RuntimeError(
            "%s has no check mode, so Conn3x can't plan it or see drift (%s); "
            "write this task as a command step instead" % (name, res.get("msg", "skipped")))
    return res


def diffs(res):
    d = res.get("diff")
    if not d:
        return []
    return d if isinstance(d, list) else [d]


def main(req):
    mode, a = req.get("mode"), req.get("args") or {}
    if mode == "read":
        res = run(a, check=True)
        found = {k: v for k, v in res.items() if k not in NOISE}
        return {"state": {"would_change": bool(res.get("changed")), "diff": diffs(res), "result": found}}
    if mode == "plan":
        st = req.get("state") or {}
        if not st.get("would_change"):
            return {"in_sync": True, "changes": []}
        name = a.get("module")
        ch = [{"path": name, "before": d.get("before"), "after": d.get("after")}
              for d in st.get("diff") or [] if isinstance(d, dict) and ("before" in d or "after" in d)]
        if not ch:
            found = st.get("result") or {}
            msg = found.get("msg") if isinstance(found.get("msg"), str) else ""
            ch = [{"path": name, "summary": msg or "check mode says it would change something", "result": found}]
        return {"in_sync": False, "changes": ch}
    if mode == "apply":
        res = run(a, check=False)
        return {"state": {"would_change": False, "diff": [], "result": {}}, "changed": bool(res.get("changed"))}
    if mode == "remove":
        raise RuntimeError(
            "%s can't be undone by running it again; set on_remove = \"forget\", "
            "and add a step with state = \"absent\" if it needs one" % a.get("module"))
    raise ValueError("unknown mode %r" % mode)


try:
    result = main(json.load(sys.stdin))
except Exception as e:  # every failure is the protocol's error
    result = {"error": str(e)}
print(json.dumps(result))
