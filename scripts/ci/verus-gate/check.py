"""The checks of the Verus proof gate on one tree (scripts/ci/verus-gate.sh).

    python3 -I check.py manifests --tree DIR
    python3 -I check.py metadata --tree DIR --metadata FILE --dependencies TEXT
    python3 -I check.py proof --tree DIR --verus-status N --verus-out FILE
        --vir FILE --lister FILE --floor N --verus-version V
        --verus-commit C [--expect-vstd]

DIR is a copy of the repository; the crate is DIR/core (skyoauth-core,
skyoauth_core). Each stage prints one line per problem and exits 1 if
there is any, 0 otherwise. Every check fails closed: missing or empty
output, an output or manifest shape other than the one known here, and a
name that cannot be matched are problems, never skipped checks. What is
allowed is listed; anything else is a problem.

manifests (before any cargo command on the tree, so that nothing in it
configures cargo or the compiler unchecked):
  1. The tree holds no symlink (cargo follows one that this check does
     not walk into). Every `.cargo/config` and `.cargo/config.toml` holds
     only `[alias]`, with the names in ALLOWED_ALIASES (an alias such as
     `verus` would stand in for a cargo subcommand).
  2. No Cargo.toml has `[patch]`, `[replace]`, `cargo-features`,
     `trusted_crates` (Verus's unverified dependencies) or
     `[workspace.metadata.verus]`.
  3. core/Cargo.toml has only the keys in CORE_MANIFEST: no `[features]`,
     `[lib]`, `build` or other targets.

metadata (over `cargo metadata --locked`, before any build):
  4. The crate has its lib target alone (no build script), no features,
     and `[package.metadata.verus]` is `verify = true` alone.
  5. Its dependency closure (normal and build dependencies, transitively)
     is exactly --dependencies (`NAME VERSION CHECKSUM FEATURES` lines,
     from verus-pins.env), each from crates.io with that Cargo.lock
     checksum and those resolved features.

proof (over one `cargo verus verify` of the crate with `--output-json
--time --log vir` forwarded to it alone, and the body lister's records of
an ordinary `cargo check` of the same tree):
  6. Verus: exit status 0 (otherwise its outputs are incomplete and only
     the source checks run besides). Its stdout is the `verification
     results::` line of each dependency it verified (vstd; --expect-vstd
     requires exactly one, with a positive count) and then exactly one JSON document, the crate's,
     with exactly the keys read below. It reports the pinned version and
     commit, success with 0 errors over the entire crate, `verified` at
     least --floor (the crate's count, not vstd's), and `func-details`
     only of the crate, vstd, core, alloc and std.
  7. Bodies: every body owner of the ordinary build is verified. A fn,
     method, const or static needs exactly one `function-breakdown` entry
     whose `def-path` is its name, with `success`; a closure needs its
     typeck root to; an anonymous const (array length, const argument,
     inline const) needs an entry, with its span, in
     core/reviewed-anon-consts.txt, which must list exactly the current
     ones. Any other kind of body is a problem.
  8. Spans, paired by name: each fn, method, const or static is a VIR
     function at the same DefPath with the same span. This catches a body
     of the same name chosen by a cfg (a "cfg twin"). An impl may have
     another number in Verus's DefPath, since Verus adds impls of its own
     (an enum's field accessors, after the enum): the impls so paired must
     be one to one, and Verus's number of each the ordinary one plus the
     number of Verus's accessor impls before it (impls whose functions are
     all `arrow_*` spec functions).
  9. Trusted items: the derived set equals core/trusted-items.txt (lines
     `PATH KIND REASON`). From the VIR log, for the crate's own items:
     the function attributes in TRUSTED_ATTRS (`trusted` is a function
     whose effective `#[verus::trusted]` permits assumptions, inherited
     ones included), `assume_specification` (a function with a proxy),
     `assume` and `admit` (in a function body),
     `external_type_specification`, `external_body` (an opaque datatype)
     and `external` (an external function or type). Any other attribute of
     a function of the crate that is not at its default is a problem
     unless BENIGN_ATTRS lists it. From the sources, by FILE:LINE:
     `trusted_scope` (each `#[verus::trusted]`) and the words in
     TRUST_WORDS.
  10. Source files: the files the compiler read for the crate are regular
     files, neither symbolic links nor under one, named core/src/**/*.rs;
     the source rule reads exactly these.
  11. Source rule, over the tokens of those files (comments and literals
     are not code): every attribute is in ALLOWED_ATTRS or a lint level
     with plain lint names; every macro called is in ALLOWED_MACROS (so no
     `macro_rules!`, `cfg!`, `env!`, `include!` ...), where inside `verus!`
     a spec clause keyword of CLAUSE_WORDS before `!` is the clause and a
     negation (`ensures !(x)`), not a call. That reading holds only in
     clause position: elsewhere (`ensures!(x);` as a statement) it is a
     call that rustc refuses, since no macro of that name is in scope
     (negative test clause-word-call); no `extern`; no glob
     import but `use vstd::prelude::*;`; no renaming import (`as` could
     bind `verus` to another of vstd's macros) and no import of a name in
     CLAUSE_WORDS (it could bring a macro of that name). A cfg is allowed in two
     forms only: `#[cfg(test)] mod tests;` and `#[cfg(verus_keep_ghost)]`
     on a `use crate::...;` of plain names (no `self`, `super` or glob).
     Each name imported so must be listed in core/ghost-imports.txt (lines
     `PATH REASON`, which must list exactly the current ones), be a spec
     or proof function of the crate in the VIR log and neither a type nor
     a trait there, and be defined in no namespace of the ordinary build:
     so it cannot shadow a name that the ordinary build resolves
     elsewhere, and exec code cannot call it.

At the pinned commit, `-V check-api-safety` panics on a derived `Clone` or
`PartialEq` inside `verus!` (vir/src/safe_api.rs) and rejects calling a
closure (the requires of `vstd::pervasive::exec_nonstatic_call`), and
Verus silently skips `#[derive(Hash)]` inside `verus!` (check 7 catches
it).
"""

import argparse
import collections
import json
import os
import re
import sys
import tomllib

CRATE = "skyoauth_core"
PACKAGE = "skyoauth-core"
TRUSTED_LIST = "core/trusted-items.txt"
ANON_LIST = "core/reviewed-anon-consts.txt"
GHOST_LIST = "core/ghost-imports.txt"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

problems = []


def problem(msg):
    problems.append(msg)


def finish(passed):
    for p in problems:
        print(f"verus-gate: {p}")
    if problems:
        print(f"verus-gate: FAILED with {len(problems)} problem(s)")
        return 1
    print(f"verus-gate: passed: {passed}")
    return 0


def read_list(path, columns):
    """Non-comment lines of a reviewed list, split into `columns` fields."""
    if not os.path.isfile(path):
        problem(f"missing reviewed list {path}")
        return []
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


def load_toml(path, rel):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError) as e:
        problem(f"{rel} does not parse as TOML: {e}")
        return None


def tree_files(tree, match):
    """(path, path in the tree) of the tree's files whose tree path matches."""
    for d, dirs, files in os.walk(tree):
        dirs[:] = sorted(x for x in dirs if x != ".git")
        for f in sorted(files):
            p = os.path.join(d, f)
            if match(os.path.relpath(p, tree)):
                yield p, os.path.relpath(p, tree)


# --- manifests ---------------------------------------------------------------

# The reviewed cargo aliases.
ALLOWED_ALIASES = {"coverage"}
# The keys core/Cargo.toml may have, by table ("" is the top level).
CORE_MANIFEST = {
    "": {"package", "dependencies", "lints"},
    "package": {"name", "description", "version", "edition", "license-file",
                "rust-version", "publish", "metadata"},
}


def find_key(obj, key, where=""):
    """The dotted paths of every `key` in a TOML document."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{where}.{k}" if where else k
            if k == key:
                yield here
            yield from find_key(v, key, here)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from find_key(v, key, f"{where}[{i}]")


def stage_manifests(args):
    tree = args.tree
    for d, dirs, files in os.walk(tree):
        for name in sorted(dirs + files):
            if os.path.islink(os.path.join(d, name)):
                problem(f"symlink in the tree: {os.path.relpath(os.path.join(d, name), tree)}")
    if problems:  # nothing is read through a link
        return finish("")
    configs = list(tree_files(tree, lambda r: re.search(r"(^|/)\.cargo/config(\.toml)?$", r)))
    for path, rel in configs:
        doc = load_toml(path, rel)
        if doc is not None and set(doc) - {"alias"}:
            problem(f"cargo configuration other than [alias] in {rel}: {sorted(set(doc) - {'alias'})}")
        for name in sorted(set((doc or {}).get("alias", {})) - ALLOWED_ALIASES):
            problem(f"cargo alias not reviewed in {rel}: {name}")
    manifests = list(tree_files(tree, lambda r: os.path.basename(r) == "Cargo.toml"))
    if not any(rel == "Cargo.toml" for _, rel in manifests):
        problem("missing output: no Cargo.toml at the root of the tree")
    for path, rel in manifests:
        doc = load_toml(path, rel)
        if doc is None:
            continue
        for key in ("patch", "replace"):
            if key in doc:
                problem(f"[{key}] in {rel}: dependencies come from crates.io as locked")
        if "cargo-features" in doc:
            # Cargo accepts them under Verus, which sets RUSTC_BOOTSTRAP=1;
            # profile-rustflags would pass flags to the compiler unchecked.
            problem(f"cargo-features in {rel}: no unstable cargo feature may configure the build")
        for p in find_key(doc, "trusted_crates"):
            problem(f"trusted_crates in {rel} ({p}): no dependency may go unverified")
        if "verus" in doc.get("workspace", {}).get("metadata", {}):
            problem(f"[workspace.metadata.verus] in {rel}")
    core = load_toml(os.path.join(tree, "core/Cargo.toml"), "core/Cargo.toml")
    if core is not None:
        for table, keys in CORE_MANIFEST.items():
            have = core if not table else core.get(table, {})
            for k in sorted(set(have) - keys):
                problem(f"core/Cargo.toml: [{table + '.' if table else ''}{k}] is not allowed "
                        f"(the crate is its lib target alone, without features)")
    return finish(f"{len(configs)} cargo configuration(s) and {len(manifests)} manifest(s) checked")


# --- metadata ----------------------------------------------------------------

def stage_metadata(args):
    try:
        meta = json.load(open(args.metadata, encoding="utf-8"))
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        problem(f"missing output: cargo metadata is not readable: {e!r}")
        return finish("")
    lock = load_toml(os.path.join(args.tree, "Cargo.lock"), "Cargo.lock") or {}
    locked = {(p.get("name"), p.get("version")): p for p in lock.get("package", [])}
    core = [p for p in packages.values() if p["name"] == PACKAGE]
    if len(core) != 1:
        problem(f"{len(core)} packages named {PACKAGE} in cargo metadata")
        return finish("")
    core = core[0]
    targets = [(t["name"], t["kind"], t["crate_types"]) for t in core["targets"]]
    if targets != [(CRATE, ["lib"], ["lib"])]:
        problem(f"{PACKAGE} must have its lib target alone, without a build script: it has {targets}")
    elif os.path.realpath(core["targets"][0]["src_path"]) != \
            os.path.realpath(os.path.join(args.tree, "core/src/lib.rs")):
        problem(f"{PACKAGE}'s lib is {core['targets'][0]['src_path']}, not core/src/lib.rs")
    if core["features"]:
        problem(f"{PACKAGE} has features: {sorted(core['features'])}")
    if core.get("links"):
        problem(f"{PACKAGE} has links = {core['links']!r}")
    if core.get("metadata") != {"verus": {"verify": True}}:
        problem(f"{PACKAGE}'s [package.metadata] must be verus.verify = true alone: {core.get('metadata')}")

    closure, todo = set(), [core["id"]]
    while todo:
        for d in nodes[todo.pop()]["deps"]:
            if any(k["kind"] != "dev" for k in d["dep_kinds"]) and d["pkg"] not in closure:
                closure.add(d["pkg"])
                todo.append(d["pkg"])
    have = set()
    for pid in closure:
        p = packages[pid]
        lk = locked.get((p["name"], p["version"]), {})
        if p["source"] != CRATES_IO or lk.get("source") != CRATES_IO:
            problem(f"dependency {p['name']} {p['version']} is not from crates.io: {p['source']}")
        have.add((p["name"], p["version"], lk.get("checksum", "-"),
                  ",".join(sorted(nodes[pid]["features"])) or "-"))
    want = set()
    for line in args.dependencies.strip().splitlines():
        parts = line.split()
        if len(parts) != 4:
            problem(f"CORE_DEPENDENCIES (verus-pins.env): expected NAME VERSION CHECKSUM FEATURES: {line}")
            continue
        want.add(tuple(parts))
    for d in sorted(have - want):
        problem(f"dependency not reviewed: {' '.join(d)} (CORE_DEPENDENCIES in verus-pins.env)")
    for d in sorted(want - have):
        problem(f"reviewed dependency no longer resolved: {' '.join(d)} (CORE_DEPENDENCIES in verus-pins.env)")
    return finish(f"{PACKAGE} is its lib alone; its {len(have)} dependencies are the reviewed ones")


# --- proof: Verus's stdout -----------------------------------------------------

TOP_KEYS = {"func-details", "verification-results", "times-ms", "verus"}
RESULT_KEYS = {"encountered-error", "encountered-vir-error", "success", "verified",
               "errors", "is-verifying-entire-crate"}
VERUS_KEYS = {"profile", "version", "platform", "toolchain", "commit"}
MODULE_KEYS = {"module", "time", "time-micros", "rlimit", "function-breakdown"}
ENTRY_KEYS = {"function", "def-path", "mode:", "time", "time-micros", "rlimit", "success"}
DETAIL_KEYS = {"obligation_proof_notes", "failed_proof_notes"}
DETAIL_CRATES = {CRATE, "vstd", "core", "alloc", "std"}
DEP_LINE = re.compile(r"verification results:: ([0-9]+) verified, 0 errors")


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
    elif args.expect_vstd:
        m = DEP_LINE.fullmatch(deps[0])
        if m and int(m.group(1)) == 0:
            problem("vstd was verified with a count of 0: nothing shows that it was verified")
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
    details = doc["func-details"]
    if not isinstance(details, dict) or not details:
        problem("unknown JSON schema: func-details is not a nonempty object")
    else:
        for name, d in sorted(details.items()):
            if schema(f"func-details of {name}", d, DETAIL_KEYS) \
                    and name.split("::")[0] not in DETAIL_CRATES:
                problem(f"func-details of a crate other than {', '.join(sorted(DETAIL_CRATES))}: "
                        f"{name} (a dependency not verified in this run)")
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


# --- proof: the VIR log ----------------------------------------------------------

class Str(str):
    """A quoted string of the VIR log, as opposed to an atom."""


VIR_TOKEN = re.compile(r'\s+|\(|\)|"(?:[^"\\]|\\.)*"|[^\s()"]+')
VIR_SPANNED = {"Function", "Datatype", "AssocTypeImpl"}
VIR_PLAIN = {"external_fn", "external_type", "trait", "trait_impl", "module_id",
             "group_id", "arch_word_bits"}
# Function attributes with which Verus assumes something: each is a
# trusted item of that kind.
TRUSTED_ATTRS = {":is_external_body": "external_body", ":no_cheating_trusted": "trusted",
                 ":exec_assume_termination": "assume_termination",
                 ":exec_allows_no_decreases_clause": "exec_allows_no_decreases_clause",
                 ":assume_compatibility_with_trait_spec": "assume_compatibility_with_trait_spec"}
# Function attributes of the crate that may differ from their default
# (false or None) without review: they assume nothing.
BENIGN_ATTRS = {":auto_ext_equal", ":inline", ":print_as_method", ":print_zero_args"}
# All function attributes at the pinned commit; another set is a problem.
FUNCTION_ATTRS = set(TRUSTED_ATTRS) | BENIGN_ATTRS | {
    ":broadcast_forall", ":broadcast_forall_only", ":no_auto_trigger", ":autospec",
    ":bit_vector", ":atomic", ":integer_ring", ":is_decrease_by", ":check_recommends",
    ":nonlinear", ":spinoff_prover", ":memoize", ":rlimit", ":print_zero_args",
    ":prophecy_dependent", ":size_of_broadcast_proof", ":is_type_invariant_fn", ":is_unsafe",
    ":impls_cannot_extend_spec", ":tracked_swap", ":tracked_take_option",
    ":create_open_invariant_credit", ":is_async", ":is_drop", ":has_trivial_clone",
    ":is_pin_new_unchecked"}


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


Vir = collections.namedtuple("Vir", "functions modes types trusted")


def read_vir(path):
    """The crate's VIR functions (span and mode by path), its datatype and
    trait paths (paths without the crate) and its trusted items, or None."""
    if not os.path.isfile(path):
        problem(f"missing output: no VIR log at {path}")
        return None
    try:
        forms = parse_vir(open(path, encoding="utf-8").read())
    except ValueError as e:
        problem(f"unknown VIR log format: {e}")
        return None
    own = CRATE + "::"
    functions, modes, types, trusted = {}, {}, set(), []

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
                    if set(attrs) != FUNCTION_ATTRS:
                        raise ValueError(f"function attributes {sorted(set(attrs) ^ FUNCTION_ATTRS)} "
                                         f"differ from the known ones")
                    for attr in TRUSTED_ATTRS:
                        if attrs[attr] not in ("true", "false"):
                            raise ValueError(f"unexpected {attr} {flat(attrs[attr])}")
                    if kw[":mode"] not in ("Spec", "Proof", "Exec"):
                        raise ValueError(f"unexpected mode {flat(kw[':mode'])}")
                elif not (name[:2] == ["Dt", "Path"] and isinstance(named, str)):
                    raise ValueError(f"unexpected datatype name {flat(name)}")
                if not (isinstance(mod, str) and (mod == CRATE or mod.startswith(own))
                        or named.startswith(own)):
                    continue
                if head == "Function":
                    if proxy != "None":
                        trusted.append((item(named), "assume_specification"))
                    elif named.startswith(own):
                        key = named[len(own):]
                        if key in functions:
                            raise ValueError(f"two VIR functions at {named}")
                        functions[key], modes[key] = span, kw[":mode"]
                    for attr, kind in TRUSTED_ATTRS.items():
                        if attrs[attr] == "true":
                            trusted.append((item(named), kind))
                    for attr, value in sorted(attrs.items()):
                        if attr not in TRUSTED_ATTRS and attr not in BENIGN_ATTRS \
                                and flat(value) not in ("false", "None"):
                            problem(f"unreviewed Verus attribute of {item(named)}: "
                                    f"{attr} {flat(value)[:80]}")
                    for node in walk(kw[":body"]):
                        if isinstance(node, list) and node[:1] == ["AssertAssume"]:
                            a = fields(node)
                            if a[":is_assume"] == "true":
                                admit = flat(a[":expr"]).endswith("(Const (Bool false)))")
                                trusted.append((item(named), "admit" if admit else "assume"))
                else:
                    if named.startswith(own):
                        types.add(named[len(own):])
                    if proxy != "None":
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
                elif f[0] == "trait":
                    if not isinstance(f[1], str):
                        raise ValueError(f"unexpected {flat(f)[:120]}")
                    if f[1].startswith(own):
                        types.add(f[1][len(own):])
            else:
                raise ValueError(f"unknown top-level form {flat(f)[:120]}")
    except (ValueError, KeyError, IndexError) as e:
        problem(f"unknown VIR log format: {e!r}")
        return None
    if not functions:
        problem("empty listing: the VIR log has no function of the crate")
    return Vir(functions, modes, types, trusted)


# --- proof: the body lister's records -------------------------------------------

Lister = collections.namedtuple("Lister", "bodies defs files")
RECORD_FIELDS = {"body": 5, "def": 2, "file": 2}


def read_lister(path):
    if not os.path.isfile(path):
        problem(f"missing output: no body lister records at {path}")
        return None
    out = Lister([], set(), [])
    for line in open(path, encoding="utf-8").read().splitlines():
        row = line.split("\t")
        if row[0] not in RECORD_FIELDS or len(row) != RECORD_FIELDS[row[0]] + 1:
            problem(f"unknown body lister record: {row!r}")
        elif row[0] == "body":
            out.bodies.append(row[1:])
        elif row[0] == "def":
            out.defs.add(row[1])
        else:
            out.files.append(row[1:])
    for what in out._fields:
        if not getattr(out, what):
            problem(f"empty listing: the body lister listed no {what}")
    return out


def span_key(span):
    """`core/src/a.rs:1:2: 3:4` as one field, `core/src/a.rs:1:2-3:4`."""
    return span.replace(": ", "-")


NAMED = {"Fn", "AssocFn", "Const", "AssocConst"}
IMPL_SEGMENT = re.compile(r"impl&%([0-9]+)")


def impl_shape(path):
    """A DefPath without the numbers of its impls."""
    return "::".join("impl&%" if IMPL_SEGMENT.fullmatch(s) else s for s in path.split("::"))


def pair_vir(name, vpath, span, shapes, impls):
    """Pairs a body with its VIR function: the one at its DefPath, where an
    impl may have another number, from its span. Records in `impls`, for
    each impl in the DefPath, the impl of Verus's it is paired with."""
    candidates = shapes.get(impl_shape(vpath), [])
    same = [p for p, s in candidates if s == span]
    if len(same) == 1:
        segments, paired = vpath.split("::"), same[0].split("::")
        for k, segment in enumerate(segments):
            if IMPL_SEGMENT.fullmatch(segment):
                impls["::".join(segments[:k + 1])].add("::".join(paired[:k + 1]))
    elif same:
        problem(f"more than one VIR function for {name} (DefPath {vpath}) from {span}: {', '.join(sorted(same))}")
    elif candidates:
        spans = ", ".join(sorted(s for _, s in candidates))
        problem(f"span mismatch: {name} is built from {span} but Verus verified {spans}")
    else:
        problem(f"no verified VIR function for {name} (DefPath {vpath})")


def accessor_impls(vir):
    """Verus's impls of an enum's field accessors, by parent: the impls whose
    VIR functions are all directly in them, named `arrow_*` and in Spec mode."""
    inside = collections.defaultdict(list)  # impl: (rest of the path, mode)
    for path in vir.functions:
        segments = path.split("::")
        for k, segment in enumerate(segments):
            if IMPL_SEGMENT.fullmatch(segment):
                inside["::".join(segments[:k + 1])].append((segments[k + 1:], vir.modes[path]))
    out = collections.defaultdict(set)
    for impl, functions in inside.items():
        if all(len(rest) == 1 and rest[0].startswith("arrow_") and mode == "Spec" for rest, mode in functions):
            parent, _, segment = impl.rpartition("::")
            out[parent].add(int(IMPL_SEGMENT.fullmatch(segment).group(1)))
    return out


def check_impls(impls, vir):
    """Verus numbers the impls of a module as the ordinary build does, with
    its impls of enums' field accessors (after each enum) among them: each
    impl of the ordinary build is one of Verus's, no two the same one, and
    Verus's number is the ordinary one plus the number of accessor impls
    before it under the same parent."""
    which, accessors = {}, accessor_impls(vir)
    for impl, paired in sorted(impls.items()):
        if len(paired) != 1:
            problem(f"impl {impl} of the ordinary build is more than one of Verus's: {', '.join(sorted(paired))}")
            continue
        (verus,) = paired
        if verus in which:
            problem(f"impls {which[verus]} and {impl} of the ordinary build are both Verus's {verus}")
        which[verus] = impl
        number = int(IMPL_SEGMENT.fullmatch(impl.rpartition("::")[2]).group(1))
        parent, _, segment = verus.rpartition("::")
        verus_number = int(IMPL_SEGMENT.fullmatch(segment).group(1))
        before = len([n for n in accessors[parent] if n < verus_number])
        if verus_number in accessors[parent] or verus_number != number + before:
            problem(f"impl {impl} of the ordinary build is Verus's {verus}, but Verus has "
                    f"{before} impl(s) of field accessors before it")


def check_bodies(bodies, verified, vir, anon_path):
    reviewed = {(name, span) for name, span, _ in read_list(anon_path, 3)}
    anon = set()
    shapes, impls = collections.defaultdict(list), collections.defaultdict(set)
    for path, span in (vir.functions.items() if vir is not None else ()):
        shapes[impl_shape(path)].append((path, span))
    for name, kind, vpath, root, span in bodies:
        if kind in NAMED or kind.startswith("Static"):
            ok = verified.get(name, []) if verified is not None else []
            if ok != [True]:
                state = "not reported" if not ok else f"reported {len(ok)} time(s), success {ok}"
                problem(f"body not verified: {name} ({kind} at {span}; Verus: {state})")
            if vir is not None:
                pair_vir(name, vpath, span, shapes, impls)
        elif kind == "Closure":
            if verified is not None and verified.get(root, []) != [True]:
                problem(f"body not verified: {name} ({kind} at {span}; its root {root} is not verified)")
        elif kind == "AnonConst":
            anon.add((name, span_key(span)))
            if (name, span_key(span)) not in reviewed:
                problem(f"anonymous const not reviewed: {name} {span_key(span)} (add it to {ANON_LIST})")
        else:
            problem(f"unknown body kind {kind}: {name} at {span}")
    if vir is not None:
        check_impls(impls, vir)
    for name, span in sorted(reviewed - anon):
        problem(f"reviewed anonymous const no longer built: {name} {span} (remove it from {ANON_LIST})")


# --- proof: the sources ----------------------------------------------------------

def source_files(files, tree):
    """The crate's source files, as (absolute path, path in the tree)."""
    root = os.path.realpath(tree)
    src = os.path.join(root, "core", "src")
    out = []
    for kind, path in files:
        if kind != "Real":
            problem(f"source not read from a file: {kind} {path}")
            continue
        rel = os.path.relpath(path, src) if os.path.isabs(path) else ".."
        parts = rel.split(os.sep)
        shown = os.path.relpath(path, root) if os.path.isabs(path) else path
        if (rel.startswith("..") or not path.endswith(".rs") or not os.path.isfile(path)
                or any(os.path.islink(os.path.join(src, *parts[:i + 1])) for i in range(len(parts)))):
            problem(f"source file not a regular core/src/**/*.rs file: {shown}")
        else:
            out.append((path, shown))
    if not any(shown == "core/src/lib.rs" for _, shown in out):
        problem("missing output: core/src/lib.rs is not among the compiler's source files")
    return out


RUST_TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<line>//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>(?:br|cr|r)(?P<hashes>\#*)")
  | (?P<str>(?:b|c)?"(?:[^"\\]|\\.)*")
  | (?P<char>b?'(?:[^'\\\n]|\\(?:[nrt0\\'"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}))')
  | (?P<lifetime>'(?:r\#)?[^\W\d]\w*)
  | (?P<ident>(?:r\#)?[^\W\d]\w*)
  | (?P<number>\d\w*)
  | (?P<punct>::|!=|[-+*/%^!&|=<>@.,;:\#$?~()\[\]{}])
""", re.VERBOSE | re.DOTALL)
BLOCK_COMMENT = re.compile(r"/\*|\*/")
Token = collections.namedtuple("Token", "kind text line raw")


def tokenize(text):
    """Rust tokens without comments; raw identifiers lose their `r#`."""
    out, pos, line = [], 0, 1
    while pos < len(text):
        m = RUST_TOKEN.match(text, pos)
        if not m:
            raise ValueError(f"line {line}: unexpected character {text[pos]!r}")
        kind, end = m.lastgroup, m.end()
        if kind in ("raw", "hashes"):
            close = text.find('"' + m.group("hashes"), end)
            if close < 0:
                raise ValueError(f"line {line}: unterminated raw string")
            kind, end = "str", close + 1 + len(m.group("hashes"))
        elif kind == "block":
            depth = 1
            while depth:
                n = BLOCK_COMMENT.search(text, end)
                if not n:
                    raise ValueError(f"line {line}: unterminated block comment")
                depth += 1 if n.group() == "/*" else -1
                end = n.end()
        word = text[pos:end]
        if kind == "ident":
            raw = word.startswith("r#")
            out.append(Token("ident", word[2:] if raw else word, line, raw))
        elif kind in ("str", "char", "number", "lifetime"):
            out.append(Token("literal", word, line, False))
        elif kind == "punct":
            out.append(Token("punct", word, line, False))
        line += word.count("\n")
        pos = end
    return out


KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while",
}
ALLOWED_MACROS = {"verus", "seq", "matches"}
# Verus's spec clause keywords (verus_syn's token.rs at the pinned commit).
# Inside `verus!`, `ensures !(x)` is the clause and a negation, not a call;
# rustc would read it as one, so no macro of these names may be in scope:
# neither std's nor vstd::prelude's macros have one at the pinned commit,
# and the source rule refuses an import of these names.
CLAUSE_WORDS = {"requires", "recommends", "ensures", "default_ensures", "returns", "decreases",
                "invariant", "invariant_except_break", "invariant_ensures"}
LINT_LEVELS = {"allow", "expect", "warn", "deny", "forbid"}
LINT_ARGS = re.compile(r"\([^\W\d]\w*(?:::[^\W\d]\w*)*(?:,[^\W\d]\w*(?:::[^\W\d]\w*)*)*,?\)")
# Outer attributes allowed anywhere, as render() prints them, besides lint
# levels. The trusted ones are trusted items (check 9).
ALLOWED_ATTRS = {"#[trigger]", "#[verus::trusted]", "#[verifier::external_body]",
                 "#[verifier::exec_allows_no_decreases_clause]"}
TRUST_WORDS = {"external_trait_specification", "external_trait_extension", "external_derive",
               "assume_external_impl"}


def render(tokens):
    out = ""
    for i, t in enumerate(tokens):
        if i and t.kind in ("ident", "literal") and tokens[i - 1].kind in ("ident", "literal"):
            out += " "
        out += t.text
    return out


def group_end(tokens, i):
    """The index after the bracketed group that starts at tokens[i]."""
    depth = 0
    for j in range(i, len(tokens)):
        if tokens[j].kind == "punct" and tokens[j].text in ("(", "[", "{"):
            depth += 1
        elif tokens[j].kind == "punct" and tokens[j].text in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return j + 1
    raise ValueError(f"line {tokens[i].line}: unbalanced {tokens[i].text}")


def statement_end(tokens, i):
    """The index after the `;` that ends the item starting at tokens[i]."""
    j = i
    while j < len(tokens) and tokens[j].text != ";":
        j = group_end(tokens, j) if tokens[j].text in ("(", "[", "{") else j + 1
    if j == len(tokens):
        raise ValueError(f"line {tokens[i].line}: unterminated item")
    return j + 1


def ghost_use(tokens):
    """The paths that `use crate::a::b;` or `use crate::a::{b, c};` imports,
    or None if the tokens are not of that form."""
    def plain(t):
        return t.kind == "ident" and not t.raw and t.text not in KEYWORDS

    if [t.text for t in tokens[:3]] != ["use", "crate", "::"] or tokens[-1].text != ";":
        return None
    body, prefix = tokens[3:-1], ["crate"]
    while len(body) > 2 and plain(body[0]) and body[1].text == "::":
        prefix.append(body[0].text)
        body = body[2:]
    if len(body) > 2 and body[0].text == "{" and body[-1].text == "}":
        inner = body[1:-1]
        if inner[-1].text == ",":
            inner = inner[:-1]
        names = inner[0::2]
        if any(t.text != "," for t in inner[1::2]):
            return None
    else:
        names = body
    if not names or (len(names) != 1 and body[0].text != "{") or not all(plain(t) for t in names):
        return None
    return ["::".join(prefix + [t.text]) for t in names]


def check_tokens(tokens, rel, trusted, ghosts):
    i, verus_end = 0, 0  # verus_end: the index after the `verus!` group being read
    while i < len(tokens):
        t = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if i >= verus_end and t.kind == "ident" and not t.raw and t.text == "verus" \
                and nxt is not None and nxt.text == "!" and i + 2 < len(tokens) \
                and tokens[i + 2].text in ("(", "[", "{") and not (i and tokens[i - 1].text == "::"):
            verus_end = group_end(tokens, i + 2)
        if t.kind == "punct" and t.text == "#":
            inner = nxt is not None and nxt.text == "!"
            start = i + 2 if inner else i + 1
            if start >= len(tokens) or tokens[start].text != "[":
                problem(f"unexpected '#' at {rel}:{t.line}")
                i += 1
                continue
            end = group_end(tokens, start)
            attr, content = render(tokens[i:end]), tokens[start + 1:end - 1]
            if content and content[0].text in LINT_LEVELS and LINT_ARGS.fullmatch(render(content[1:])):
                pass
            elif inner:
                problem(f"attribute not allowed: {rel}:{t.line}: {attr}")
            elif attr in ALLOWED_ATTRS:
                if attr == "#[verus::trusted]":
                    trusted.append((f"{rel}:{t.line}", "trusted_scope"))
            elif attr == "#[cfg(test)]" and render(tokens[end:end + 3]) == "mod tests;":
                i = end + 3
                continue
            elif attr == "#[cfg(verus_keep_ghost)]" and end < len(tokens) and tokens[end].text == "use":
                stop = statement_end(tokens, end)
                names = ghost_use(tokens[end:stop])
                if names is None:
                    problem(f"cfg(verus_keep_ghost) on other than a `use crate::...;` of plain names: "
                            f"{rel}:{t.line}: {render(tokens[end:stop])}")
                else:
                    ghosts += [(n, f"{rel}:{t.line}") for n in names]
                i = stop
                continue
            else:
                problem(f"attribute not allowed: {rel}:{t.line}: {attr}")
            i = end
            continue
        if t.kind == "ident" and nxt is not None and nxt.text == "!" \
                and (t.raw or t.text not in KEYWORDS):
            after = tokens[i + 2] if i + 2 < len(tokens) else None
            # A call has a bracket after `!`; only `macro_rules!` has a name there.
            # Anything else is a negation, as after `ensures`. Inside `verus!`, a
            # clause keyword written as itself and not as a path is followed by
            # its first expression, so `ensures !(x)` is a negation there too.
            call = after is not None and after.text in ("(", "[", "{")
            clause = i < verus_end and not t.raw and t.text in CLAUSE_WORDS \
                and not (i and tokens[i - 1].text == "::")
            if t.text == "macro_rules" or call and not clause and (
                    t.text not in ALLOWED_MACROS or (i and tokens[i - 1].text == "::")):
                problem(f"macro not allowed: {rel}:{t.line}: {t.text}!")
        elif t.kind == "ident" and not t.raw and t.text == "extern":
            problem(f"extern not allowed: {rel}:{t.line}")
        elif t.kind == "ident" and not t.raw and t.text == "use":
            stop = statement_end(tokens, i)
            stmt = render(tokens[i:stop])
            if any(x.text == "*" for x in tokens[i:stop]) and \
                    (stmt != "use vstd::prelude::*;" or (i and tokens[i - 1].text in ("pub", ")"))):
                problem(f"glob import not allowed (only a private `use vstd::prelude::*;`): {rel}:{t.line}: {stmt}")
            if any(x.kind == "ident" and not x.raw and x.text == "as" for x in tokens[i:stop]):
                problem(f"renaming import not allowed: {rel}:{t.line}: {stmt}")
            if any(x.kind == "ident" and x.text in CLAUSE_WORDS and y.text in (",", "}", ";")
                   for x, y in zip(tokens[i:stop], tokens[i + 1:stop])):
                problem(f"import of a Verus clause keyword not allowed: {rel}:{t.line}: {stmt}")
        elif t.kind == "ident" and t.text in TRUST_WORDS:
            trusted.append((f"{rel}:{t.line}", t.text))
        i += 1


def check_sources(files):
    trusted, ghosts = [], []
    for path, rel in files:
        try:
            check_tokens(tokenize(open(path, encoding="utf-8").read()), rel, trusted, ghosts)
        except (ValueError, UnicodeDecodeError) as e:
            problem(f"source rule cannot read {rel}: {e}")
    return trusted, ghosts


def check_ghosts(ghosts, vir, lister, ghost_path):
    reviewed = {p for p, _ in read_list(ghost_path, 2)}
    for name, where in ghosts:
        segs = name.split("::")[1:]
        if name not in reviewed:
            problem(f"ghost import not reviewed: {name} at {where} (add it to {GHOST_LIST})")
        if vir is not None:
            mode = vir.modes.get("::".join(["t%" + s for s in segs[:-1]] + segs[-1:]))
            if mode not in ("Spec", "Proof"):
                problem(f"ghost import is not a spec or proof function of the crate: {name} at {where} "
                        f"(VIR: {mode or 'no function'})")
            if "::".join("t%" + s for s in segs) in vir.types:
                problem(f"ghost import names a type or trait for Verus: {name} at {where}")
        if lister is not None and "::".join(segs) in lister.defs:
            problem(f"ghost import is defined in the ordinary build: {name} at {where}")
    for name in sorted(reviewed - {n for n, _ in ghosts}):
        problem(f"reviewed ghost import no longer present: {name} (remove it from {GHOST_LIST})")


def stage_proof(args):
    tree = args.tree
    lister = read_lister(args.lister)
    if lister is None or not lister.files:
        # The ordinary build failed: the lists below cannot be compared.
        problem("the source rule did not run: the body lister named no source file")
    files = source_files(lister.files, tree) if lister else []
    derived, ghosts = check_sources(files)
    listed = read_list(os.path.join(tree, TRUSTED_LIST), 3)
    vir = None
    if args.verus_status != 0:
        # Its errors are on its stderr; its outputs are incomplete.
        problem(f"Verus exited with status {args.verus_status}")
    else:
        verified = read_verus(args.verus_out, args)
        vir = read_vir(args.vir)
        if lister is not None:
            check_bodies(lister.bodies, verified, vir, os.path.join(tree, ANON_LIST))
    if files:
        check_ghosts(ghosts, vir, lister, os.path.join(tree, GHOST_LIST))
    if vir is not None and files:
        have = collections.Counter(derived + vir.trusted)
        want = collections.Counter((p, k) for p, k, _ in listed)
        for item, kind in sorted((have - want).elements()):
            problem(f"trusted item not reviewed: {item} {kind} (add it to {TRUSTED_LIST} with a reason)")
        for item, kind in sorted((want - have).elements()):
            problem(f"reviewed trusted item no longer present: {item} {kind} (remove it from {TRUSTED_LIST})")
    return finish(f"{len(lister.bodies) if lister else 0} bodies built, each verified; "
                  f"{len(files)} source files; {len(vir.functions) if vir else 0} VIR functions; "
                  f"{len(ghosts)} ghost imports and {len(listed)} trusted items, as reviewed")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="stage", required=True)
    sub.add_parser("manifests").add_argument("--tree", required=True)
    m = sub.add_parser("metadata")
    for a in ("tree", "metadata", "dependencies"):
        m.add_argument("--" + a, required=True)
    p = sub.add_parser("proof")
    for a in ("tree", "verus-out", "vir", "lister", "verus-version", "verus-commit"):
        p.add_argument("--" + a, required=True)
    p.add_argument("--verus-status", type=int, required=True)
    p.add_argument("--floor", type=int, required=True)
    p.add_argument("--expect-vstd", action="store_true")
    args = ap.parse_args()
    return {"manifests": stage_manifests, "metadata": stage_metadata, "proof": stage_proof}[args.stage](args)


if __name__ == "__main__":
    sys.exit(main())
