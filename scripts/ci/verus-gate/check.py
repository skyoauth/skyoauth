"""The checks of the Verus proof gate on one tree (scripts/ci/verus-gate.sh).

    python3 -I check.py --crate-dir DIR --crate NAME --verus-status N
        --verus-out FILE --vir FILE --bodies FILE --trusted FILE
        --anon-consts FILE --floor N --verus-version V --verus-commit C
        [--expect-vstd]

Inputs: the stdout of one `cargo verus verify` of the crate with
`--output-json --time --log vir` forwarded to it alone (--verus-out, and
its exit status), the VIR log that run wrote (--vir), and the body
lister's listing of an ordinary build of the same tree (--bodies). Prints
one line per problem and exits 1 if there is any, 0 otherwise.

Every check fails closed: missing or empty output, an output shape other
than the one Verus prints at the pinned commit, and a name that cannot be
matched are problems, never skipped checks.

1. Verus: exit status 0 (otherwise its outputs are incomplete and only
   the source rule runs besides). Its stdout is the `verification
   results::` line of each dependency it verified (vstd; --expect-vstd
   requires exactly one, i.e. vstd was verified in this run) and then
   exactly one JSON document, the crate's, with exactly the keys read
   below. It must report the pinned version and commit, success with 0
   errors over the entire crate, and `verified` at least --floor (the
   crate's count, not vstd's).
2. Bodies: every body owner of the ordinary build is verified. A fn,
   method, const or static needs exactly one `function-breakdown` entry
   whose `def-path` is its name, with `success`; a closure or inline const
   needs its typeck root to; an anonymous const (array length, const
   argument) needs an entry in --anon-consts, which must list exactly the
   current ones. Any other kind of body is a problem.
3. Spans, paired by name: each fn, method, const or static is a VIR
   function at the same DefPath with the same span. This catches a body of
   the same name chosen by cfg (a "cfg twin").
4. Trusted items: the derived set equals --trusted (lines `PATH KIND
   REASON`). From the VIR log, for the crate's own items: `trusted` (a
   function whose effective `#[verus::trusted]` permits assumptions,
   inherited ones included), `external_body`, `assume_specification` (a
   function with a proxy), `assume_termination`, `assume` and `admit` (in
   a function body), `external_type_specification`, and `external` (an
   external function or type). From the sources outside `//` comments,
   where VIR names no item, by FILE:LINE: `trusted_scope` (each `trusted`
   token: the root of a trusted scope), `external_trait_specification`,
   `external_trait_extension`, `external_derive`, `assume_external_impl`.
5. Source rule: in the crate's .rs files, `verus_keep_ghost`,
   `verus_keep_ghost_body` and `verus_only` appear only in the form
   `#[cfg(verus_keep_ghost)]` alone on a line directly above a one-line
   `use ...;`. A cfg inside a body keeps the item's name and span, so
   checks 2 and 3 cannot see it.

At the pinned commit, `-V check-api-safety` panics on a derived `Clone` or
`PartialEq` inside `verus!` (vir/src/safe_api.rs) and rejects calling a
closure (the requires of `vstd::pervasive::exec_nonstatic_call`), and
Verus silently skips `#[derive(Hash)]` inside `verus!` (check 2 catches it).
"""

import argparse
import collections
import json
import os
import re
import sys

problems = []


def problem(msg):
    problems.append(msg)


# --- 1. Verus's stdout ---------------------------------------------------

TOP_KEYS = {"func-details", "verification-results", "times-ms", "verus"}
RESULT_KEYS = {"encountered-error", "encountered-vir-error", "success", "verified",
               "errors", "is-verifying-entire-crate"}
VERUS_KEYS = {"profile", "version", "platform", "toolchain", "commit"}
MODULE_KEYS = {"module", "time", "time-micros", "rlimit", "function-breakdown"}
ENTRY_KEYS = {"function", "def-path", "mode:", "time", "time-micros", "rlimit", "success"}
DEP_LINE = re.compile(r"verification results:: [0-9]+ verified, 0 errors")


def schema(what, obj, keys):
    if not isinstance(obj, dict) or set(obj) != keys:
        got = sorted(obj) if isinstance(obj, dict) else type(obj).__name__
        problem(f"unknown JSON schema: {what} has keys {got}, expected {sorted(keys)}")
        return False
    return True


def read_verus(path, args):
    """The verified def-paths: {def-path: [success, ...]}, or None."""
    if not os.path.isfile(path):
        problem(f"missing output: no Verus stdout at {path}")
        return None
    lines = open(path, encoding="utf-8").read().split("\n")
    start = next((i for i, line in enumerate(lines) if line == "{"), None)
    if start is None:
        problem("missing output: Verus printed no JSON document (a cached run verifies nothing)")
        return None
    deps = lines[:start]
    for line in deps:
        if not DEP_LINE.fullmatch(line):
            problem(f"unknown Verus output before the JSON document: {line!r}")
    if args.expect_vstd and len(deps) != 1:
        problem(f"expected one dependency (vstd) verified in this run, found {len(deps)} result lines")
    text = "\n".join(lines[start:])
    try:
        doc, end = json.JSONDecoder().raw_decode(text)
    except ValueError as e:
        problem(f"unknown JSON schema: Verus's JSON does not parse: {e}")
        return None
    if text[end:].strip():
        problem("unknown JSON schema: more than one JSON document from Verus")
        return None
    if not schema("the document", doc, TOP_KEYS):
        return None
    if schema("verus", doc["verus"], VERUS_KEYS):
        v = doc["verus"]
        if v["version"] != args.verus_version or v["commit"] != args.verus_commit:
            problem(f"Verus is {v['version']} at {v['commit']}, not the pinned "
                    f"{args.verus_version} at {args.verus_commit}")
    vr = doc["verification-results"]
    if schema("verification-results", vr, RESULT_KEYS):
        want = {"encountered-error": False, "encountered-vir-error": False, "success": True,
                "errors": 0, "is-verifying-entire-crate": True}
        if any(vr[k] != v for k, v in want.items()) or type(vr["verified"]) is not int:
            problem(f"verification-results is not a complete successful run: {json.dumps(vr)}")
        elif vr["verified"] < args.floor:
            problem(f"verified count {vr['verified']} is below the floor {args.floor} (verus-pins.env)")
    try:
        modules = doc["times-ms"]["smt"]["smt-run-module-times"]
    except (KeyError, TypeError):
        problem("unknown JSON schema: no times-ms.smt.smt-run-module-times (is --time passed?)")
        return None
    if not isinstance(modules, list):
        problem("unknown JSON schema: smt-run-module-times is not a list")
        return None
    verified = collections.defaultdict(list)
    for m in modules:
        if not schema("a module of smt-run-module-times", m, MODULE_KEYS):
            continue
        for e in m["function-breakdown"]:
            if not schema("a function-breakdown entry", e, ENTRY_KEYS):
                continue
            if not isinstance(e["def-path"], str) or type(e["success"]) is not bool:
                problem(f"unknown JSON schema: function-breakdown entry {json.dumps(e)}")
                continue
            verified[e["def-path"]].append(e["success"])
    if not verified:
        problem("empty listing: Verus reported no verified function")
    return verified


# --- The VIR log ---------------------------------------------------------

class Str(str):
    """A quoted string of the VIR log, as opposed to an atom."""


VIR_TOKEN = re.compile(r'\s+|\(|\)|"(?:[^"\\]|\\.)*"|[^\s()"]+')
VIR_SPANNED = {"Function", "Datatype", "AssocTypeImpl"}
VIR_PLAIN = {"external_fn", "external_type", "trait", "trait_impl", "module_id",
             "group_id", "arch_word_bits"}


def parse_vir(text):
    stack, pos = [[]], 0
    for m in VIR_TOKEN.finditer(text):
        if m.start() != pos:
            raise ValueError(f"unexpected character at offset {pos}")
        pos, t = m.end(), m.group()
        if t[0].isspace():
            continue
        if t == "(":
            stack.append([])
        elif t == ")":
            if len(stack) == 1:
                raise ValueError(f"unbalanced ')' at offset {m.start()}")
            x = stack.pop()
            stack[-1].append(x)
        elif t[0] == '"':
            stack[-1].append(Str(t[1:-1]))
        else:
            stack[-1].append(t)
    if pos != len(text) or len(stack) != 1:
        raise ValueError("truncated")
    return stack[0]


def fields(node):
    """The `:key value` pairs of a node `(Head :key value ...)`."""
    if not isinstance(node, list) or len(node) % 2 != 1:
        raise ValueError(f"not a keyword node: {flat(node)[:120]}")
    out = {}
    for i in range(1, len(node), 2):
        k = node[i]
        if not isinstance(k, str) or isinstance(k, Str) or not k.startswith(":"):
            raise ValueError(f"not a keyword node: {flat(node)[:120]}")
        out[k] = node[i + 1]
    return out


def flat(x):
    if isinstance(x, list):
        return "(" + " ".join(flat(y) for y in x) + ")"
    return f'"{x}"' if isinstance(x, Str) else x


def walk(x):
    yield x
    if isinstance(x, list):
        for y in x:
            yield from walk(y)


def strip_ctxt(span):
    return re.sub(r" \(#[0-9]+\)$", "", span)


def friendly(path):
    return "::".join(re.sub(r"^(t%|tdis%[0-9]+%|vdis%[0-9]+%)", "", s) for s in path.split("::"))


def read_vir(path, crate):
    """({def path without crate: span}, [(item, kind)]), or None."""
    if not os.path.isfile(path):
        problem(f"missing output: no VIR log at {path}")
        return None
    try:
        forms = parse_vir(open(path, encoding="utf-8").read())
    except ValueError as e:
        problem(f"unknown VIR log format: {e}")
        return None
    own = crate + "::"
    functions, trusted = {}, []

    def item(path):
        return friendly(path[len(own):] if path.startswith(own) else path)

    try:
        for f in forms:
            if not isinstance(f, list) or not f:
                raise ValueError(f"unexpected top-level form {flat(f)[:120]}")
            if f[0] == "@":
                if len(f) != 3 or not isinstance(f[1], Str) or not isinstance(f[2], list) \
                        or f[2][0] not in VIR_SPANNED:
                    raise ValueError(f"unexpected top-level form {flat(f)[:120]}")
                head, kw, span = f[2][0], fields(f[2]), strip_ctxt(f[1])
                if head == "AssocTypeImpl":
                    continue
                mod, name, proxy = kw[":owning_module"], kw[":name"], kw[":proxy"]
                named = name[2] if isinstance(name, list) and len(name) == 3 else None
                if head == "Function":
                    if not (name[:2] == ["Fun", ":path"] and isinstance(named, str)):
                        raise ValueError(f"unexpected function name {flat(name)}")
                    attrs = fields(kw[":attrs"])
                    flags = {}
                    for attr in (":is_external_body", ":no_cheating_trusted", ":exec_assume_termination"):
                        if attrs[attr] not in ("true", "false"):
                            raise ValueError(f"unexpected {attr} {flat(attrs[attr])}")
                        flags[attr] = attrs[attr] == "true"
                elif not (name[:2] == ["Dt", "Path"] and isinstance(named, str)):
                    raise ValueError(f"unexpected datatype name {flat(name)}")
                if not (isinstance(mod, str) and (mod == crate or mod.startswith(own))
                        or named.startswith(own)):
                    continue
                if head == "Function":
                    if proxy != "None":
                        trusted.append((item(named), "assume_specification"))
                    elif named.startswith(own):
                        key = named[len(own):]
                        if key in functions:
                            raise ValueError(f"two VIR functions at {named}")
                        functions[key] = span
                    for attr, kind in ((":is_external_body", "external_body"),
                                       (":no_cheating_trusted", "trusted"),
                                       (":exec_assume_termination", "assume_termination")):
                        if flags[attr]:
                            trusted.append((item(named), kind))
                    for node in walk(kw[":body"]):
                        if isinstance(node, list) and node[:1] == ["AssertAssume"]:
                            a = fields(node)
                            if a[":is_assume"] == "true":
                                admit = flat(a[":expr"]).endswith("(Const (Bool false)))")
                                trusted.append((item(named), "admit" if admit else "assume"))
                elif proxy != "None":
                    trusted.append((item(named), "external_type_specification"))
                elif flat(kw[":transparency"]).startswith("(DatatypeTransparency Never"):
                    trusted.append((item(named), "external_body"))
            elif f[0] in VIR_PLAIN:
                if f[0] in ("external_fn", "external_type"):
                    p = f[1][2] if f[0] == "external_fn" else f[1]
                    if not isinstance(p, str):
                        raise ValueError(f"unexpected {flat(f)}")
                    if p.startswith(own):
                        trusted.append((item(p), "external"))
            else:
                raise ValueError(f"unknown top-level form {flat(f)[:120]}")
    except (ValueError, KeyError, IndexError) as e:
        problem(f"unknown VIR log format: {e!r}")
        return None
    if not functions:
        problem("empty listing: the VIR log has no function of the crate")
    return functions, trusted


# --- 2 and 3. Bodies and spans -------------------------------------------

NAMED = {"Fn", "AssocFn", "Const", "AssocConst"}
INSIDE_ROOT = {"Closure", "InlineConst"}


def read_list(path, columns):
    """Non-comment lines of a reviewed list, split into `columns` fields."""
    out = []
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, columns - 1)
        if len(parts) != columns:
            problem(f"{path}:{n}: expected {columns} fields: {line}")
            continue
        out.append(parts)
    return out


def check_bodies(path, verified, functions, anon_path, anon_name):
    if not os.path.isfile(path):
        problem(f"missing output: no body listing at {path}")
        return 0
    rows = [line.split("\t") for line in open(path, encoding="utf-8").read().splitlines()]
    if not rows:
        problem("empty listing: the body lister listed no body")
    reviewed = {p[0] for p in read_list(anon_path, 2)}
    anon = set()
    for row in rows:
        if len(row) != 5:
            problem(f"unknown body listing line: {row!r}")
            continue
        name, kind, vpath, root, span = row
        if kind in NAMED or kind.startswith("Static"):
            ok = verified.get(name, []) if verified is not None else []
            if ok != [True]:
                state = "not reported" if not ok else f"reported {len(ok)} time(s), success {ok}"
                problem(f"body not verified: {name} ({kind} at {span}; Verus: {state})")
            if functions is not None:
                if vpath not in functions:
                    problem(f"no verified VIR function for {name} (DefPath {vpath})")
                elif functions[vpath] != span:
                    problem(f"span mismatch: {name} is built from {span} but Verus verified {functions[vpath]}")
        elif kind in INSIDE_ROOT:
            if verified is not None and verified.get(root, []) != [True]:
                problem(f"body not verified: {name} ({kind} at {span}; its root {root} is not verified)")
        elif kind == "AnonConst":
            anon.add(name)
            if name not in reviewed:
                problem(f"anonymous const not reviewed: {name} at {span} (add it to {anon_name})")
        else:
            problem(f"unknown body kind {kind}: {name} at {span}")
    for name in sorted(reviewed - anon):
        problem(f"reviewed anonymous const no longer built: {name} (remove it from {anon_name})")
    return len(rows)


# --- 4 and 5. Sources ----------------------------------------------------

CFG_WORD = re.compile(r"\bverus_(?:keep_ghost_body|keep_ghost|only)\b")
TRUST_WORDS = {"trusted": "trusted_scope", "external_trait_specification": None,
               "external_trait_extension": None, "external_derive": None,
               "assume_external_impl": None}
TRUST_WORD = re.compile(r"\b(" + "|".join(TRUST_WORDS) + r")\b")


def sources(crate_dir):
    out = []
    for d, dirs, files in os.walk(crate_dir):
        dirs[:] = sorted(x for x in dirs if x != "target")
        out += [os.path.join(d, f) for f in sorted(files) if f.endswith(".rs")]
    if not out:
        problem(f"empty listing: no .rs file under {crate_dir}")
    return out


def check_sources(crate_dir, root):
    trusted = []
    for path in sources(crate_dir):
        rel = os.path.relpath(path, root)
        lines = open(path, encoding="utf-8").read().split("\n")
        for i, line in enumerate(lines):
            if CFG_WORD.search(line):
                nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
                allowed = (line.strip() == "#[cfg(verus_keep_ghost)]"
                           and re.fullmatch(r"use [^;]*;", nxt) is not None)
                if not allowed:
                    problem(f"verus cfg outside the allowed form: {rel}:{i + 1}: {line.strip()}")
            for m in TRUST_WORD.finditer(line.split("//")[0]):
                trusted.append((f"{rel}:{i + 1}", TRUST_WORDS[m.group(1)] or m.group(1)))
    return trusted


# --- Main ----------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    for a in ("crate-dir", "crate", "verus-out", "vir", "bodies", "trusted",
              "anon-consts", "verus-version", "verus-commit"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--verus-status", type=int, required=True)
    ap.add_argument("--floor", type=int, required=True)
    ap.add_argument("--expect-vstd", action="store_true")
    args = ap.parse_args()
    root = os.path.dirname(os.path.abspath(args.crate_dir))
    trusted_name = os.path.relpath(args.trusted, root)

    derived = check_sources(args.crate_dir, root)
    listed = read_list(args.trusted, 3)
    if args.verus_status != 0:
        # Its errors are on its stderr; its outputs are incomplete.
        problem(f"Verus exited with status {args.verus_status}")
        vir = None
    else:
        verified = read_verus(args.verus_out, args)
        vir = read_vir(args.vir, args.crate)
        functions = vir[0] if vir else None
        n = check_bodies(args.bodies, verified, functions, args.anon_consts,
                         os.path.relpath(args.anon_consts, root))
    if vir is not None:
        derived += vir[1]
        have = collections.Counter(derived)
        want = collections.Counter((p, k) for p, k, _ in listed)
        for item, kind in sorted((have - want).elements()):
            problem(f"trusted item not reviewed: {item} {kind} (add it to {trusted_name} with a reason)")
        for item, kind in sorted((want - have).elements()):
            problem(f"reviewed trusted item no longer present: {item} {kind} (remove it from {trusted_name})")

    for p in problems:
        print(f"verus-gate: {p}")
    if problems:
        print(f"verus-gate: FAILED with {len(problems)} problem(s)")
        return 1
    print(f"verus-gate: passed: {n} bodies built, each verified; "
          f"{len(functions)} VIR functions; {len(listed)} trusted items, as reviewed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
