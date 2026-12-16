#!/usr/bin/env python3
"""Builds dnscrypt_gui.py from the fragments in src/ (joined in filename order).

Rules checked on every build; a violation stops it and nothing is written:
  layers      a fragment only uses names defined in itself or a lower-numbered fragment
  gui-free    fragments 20-59 never touch gi, Gtk, Adw or GLib
  privilege   the string "pkexec" appears only in src/87_window_privileged.py
  import      the assembled file imports cleanly against a stub gi

Fragments 80-87 are the body of one class (Window) and count as a single layer;
its methods call each other in cycles, so no order between them is enforced.

Usage: build.py [--check]    --check fails if dnscrypt_gui.py is out of date
"""
import ast
import builtins
import contextlib
import pathlib
import symtable
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "dnscrypt_gui.py"
PRIVILEGED = "87_window_privileged.py"
GUI_NAMES = {"gi", "Gtk", "Adw", "GLib"}
ALWAYS = set(dir(builtins)) | {"__name__", "__file__"}


def layer(path):
    return int(path.name[:2])


def is_window(path):
    return 80 <= layer(path) < 90


def read(path):
    return path.read_text(encoding="utf-8").strip("\n") + "\n"


def assemble(frags):
    out = ""
    prev = None
    for f in frags:
        if prev is None:
            sep = ""
        elif is_window(prev) and is_window(f):
            sep = "" if prev.name.startswith("80_") else "\n"
        else:
            sep = "\n\n"
        out += sep + read(f)
        prev = f
    return out


def bound_names(tree):
    names = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                names |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
    return names


def used_names(text):
    top = symtable.symtable(text, "<fragment>", "exec")
    used = set()

    def walk(table):
        for s in table.get_symbols():
            if table is top:
                if s.is_referenced() and not s.is_assigned():
                    used.add(s.get_name())
            elif s.is_referenced() and s.is_global():
                used.add(s.get_name())
        for child in table.get_children():
            walk(child)

    walk(top)
    return used


def check(frags):
    problems = []
    units = []
    window = [f for f in frags if is_window(f)]
    for f in frags:
        if not is_window(f):
            units.append((layer(f), f.name, read(f)))
    if window:
        units.append((80, "window (80-87)", assemble(window)))
    for f in window[1:]:
        try:
            ast.parse("class _W:\n" + read(f))
        except SyntaxError as e:
            problems.append(f"{f.name}: does not parse as a class body: {e}")
    for f in frags:
        if f.name != PRIVILEGED and "pkexec" in f.read_text(encoding="utf-8"):
            problems.append(f"{f.name}: pkexec may only appear in {PRIVILEGED}")

    parsed = []
    for lay, name, text in sorted(units):
        try:
            tree = ast.parse(text)
        except SyntaxError as e:
            problems.append(f"{name}: {e}")
            continue
        parsed.append((lay, name, text, tree, bound_names(tree)))
    defined = {}
    for lay, name, _t, _tree, bound in parsed:
        for b in bound:
            defined.setdefault(b, []).append((lay, name))
    for lay, name, text, _tree, bound in parsed:
        used = used_names(text)
        if 20 <= lay < 60 and used & GUI_NAMES:
            problems.append(f"{name}: layers 20-59 must not use {', '.join(sorted(used & GUI_NAMES))}")
        for n in sorted(used - ALWAYS - bound):
            owners = defined.get(n, [])
            if not any(o[0] < lay for o in owners):
                where = f"defined in {owners[0][1]}" if owners else "not defined anywhere"
                problems.append(f"{name}: uses {n}, {where}")
    return problems


@contextlib.contextmanager
def fake_gi():
    cache = {}

    class Meta(type):
        def __getattr__(cls, name):
            if name.startswith("__"):
                raise AttributeError(name)
            return stub(name)

    def stub(name):
        if name not in cache:
            cache[name] = Meta(name, (), {})
        return cache[name]

    class Namespace:
        def __getattr__(self, name):
            if name == "get_user_cache_dir":
                return lambda: "/tmp"
            return stub(name)

    gi = types.ModuleType("gi")
    gi.require_version = lambda *a: None
    repo = types.ModuleType("gi.repository")
    repo.Gtk, repo.Adw, repo.GLib = Namespace(), Namespace(), Namespace()
    gi.repository = repo
    saved = {k: sys.modules.get(k) for k in ("gi", "gi.repository")}
    sys.modules.update({"gi": gi, "gi.repository": repo})
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def load(text, filename="dnscrypt_gui.py"):
    with fake_gi():
        ns = {"__name__": "dnscrypt_gui_check"}
        exec(compile(text, filename, "exec"), ns)
    return ns


def main():
    frags = sorted(SRC.glob("[0-9][0-9]_*.py"))
    if not frags:
        print("no fragments in src/")
        return 1
    problems = check(frags)
    text = assemble(frags)
    if not problems:
        try:
            load(text)
        except Exception as e:
            problems.append(f"import check failed: {type(e).__name__}: {e}")
    if problems:
        print("build stopped:")
        for p in problems:
            print("  -", p)
        return 1
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.name} is out of date; run build.py")
            return 1
        print(f"{OUT.name} is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.name}: {len(text.splitlines())} lines from {len(frags)} fragments")
    return 0


if __name__ == "__main__":
    sys.exit(main())
