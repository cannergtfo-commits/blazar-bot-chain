#!/usr/bin/env python3
"""Build-input policy checks that follow cargo and rustc rather than scanning text
(HoS re-check 2843932: R4-M1, R4-M2, R4-L1). Run by scripts/ci.sh.

  check-build-inputs.py metadata
      `cargo metadata --offline --locked` (no --filter-platform): the workspace members
      are exactly the crates/*/Cargo.toml packages; every target's src_path is inside its
      package; every path dependency is a workspace member under crates/; no git+ source
      anywhere; and in the full resolve every package without a registry source is a
      workspace member (so no path crate can come in through [patch], a Cargo config or
      anything else). Because this resolve covers every lockfile platform, the crate
      cache must already contain every locked crate: run `cargo fetch --locked` first
      (scripts/ci.sh does this). The check itself stays --offline/--locked.

  check-build-inputs.py depinfo
      After the build: every file rustc read for a workspace target (its dep-info `.d`
      file) lies inside that target's crate directory. This follows the compiler, so
      #[path] built by macros, hidden behind strings, include!, symlinks, etc. are all
      seen. Only a short allowlist of shared inputs is exempt (DEPINFO_SHARED). Every
      lib/bin/test/example target must have at least one dep-info file written by this
      target directory, so a missing build fails closed.

Exit status 0 = OK, 1 = policy failure, 2 = could not run.
"""
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
CRATES = os.path.join(ROOT, "crates")
# Files outside a crate that rustc may legitimately read for it (repo-relative).
DEPINFO_SHARED = {"Cargo.toml", "Cargo.lock", "clippy.toml", ".clippy.toml"}
# Data fixtures one crate's tests read from another crate (include_bytes!; binary wasm).
DEPINFO_SHARED_GLOBS = ["crates/bbc-vm/tests/fixtures/*.wasm"]
TARGET_KINDS = {"lib", "rlib", "bin", "test", "example", "bench"}

failed = False


def fail(msg):
    global failed
    print(f"FAIL: {msg}")
    failed = True


def inside(path, d):
    return os.path.commonpath([path, d]) == d


def metadata(no_deps):
    args = ["cargo", "metadata", "--format-version", "1", "--offline", "--locked"]
    if no_deps:
        args.append("--no-deps")
    r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"check-build-inputs: cargo metadata failed:\n{r.stderr}")
        if "--offline" in r.stderr or "offline" in r.stderr:
            print(
                "hint: cargo metadata --offline --locked resolves all lockfile "
                "platforms; run `cargo fetch --locked` (no --target) first."
            )
        sys.exit(2)
    return json.loads(r.stdout)


def member_dirs():
    return {
        os.path.realpath(os.path.join(CRATES, d))
        for d in os.listdir(CRATES)
        if os.path.isfile(os.path.join(CRATES, d, "Cargo.toml"))
    }


def check_metadata():
    m = metadata(no_deps=True)
    if os.path.realpath(m["workspace_root"]) != ROOT:
        fail(f"workspace root is {m['workspace_root']}, expected {ROOT}")
    want = member_dirs()
    pkgs = {p["id"]: p for p in m["packages"]}
    got = {os.path.realpath(os.path.dirname(pkgs[i]["manifest_path"])) for i in m["workspace_members"]}
    for d in sorted(got - want):
        fail(f"workspace member outside crates/: {os.path.relpath(d, ROOT)} (R4-L1)")
    for d in sorted(want - got):
        fail(f"crates/{os.path.basename(d)} is not a workspace member")
    for i in m.get("workspace_default_members", []) or []:
        d = os.path.realpath(os.path.dirname(pkgs[i]["manifest_path"]))
        if d not in want:
            fail(f"default member outside crates/: {os.path.relpath(d, ROOT)}")
    for p in m["packages"]:
        pdir = os.path.realpath(os.path.dirname(p["manifest_path"]))
        if not inside(pdir, CRATES):
            fail(f"package {p['name']} manifest outside crates/: {p['manifest_path']}")
        for t in p["targets"]:
            if "custom-build" in t["kind"]:
                fail(f"{p['name']}: build script {t['src_path']} (not allowed)")
            if not inside(os.path.realpath(t["src_path"]), pdir):
                fail(f"{p['name']}: target {t['name']} src_path {t['src_path']} leaves the crate")
        for dep in p["dependencies"]:
            src = dep.get("source") or ""
            if src.startswith("git+"):
                fail(f"{p['name']}: git dependency {dep['name']} ({src})")
            if dep.get("path"):
                if os.path.realpath(dep["path"]) not in want:
                    fail(f"{p['name']}: path dependency {dep['name']} -> {dep['path']} is not a crates/ member")
    # Full resolve: nothing without a registry source except our members (catches path
    # crates injected by [patch] / Cargo config / [replace] however spelled).
    full = metadata(no_deps=False)
    for p in full["packages"]:
        src = p.get("source")
        if src is None:
            d = os.path.realpath(os.path.dirname(p["manifest_path"]))
            if d not in want:
                fail(f"resolved path package {p['name']} at {os.path.relpath(d, ROOT)} is not a crates/ member")
        elif not src.startswith("registry+"):
            fail(f"resolved package {p['name']} has non-registry source {src}")


def parse_depfile(path):
    """Return (first rule target, [dependencies of the first rule])."""
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        text = f.read().replace("\\\n", " ")
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^((?:\\ |[^ ])+?):(?: (.*))?$", line)
        if not m:
            continue
        deps = [p.replace("\\ ", " ") for p in re.split(r"(?<!\\) +", (m.group(2) or "").strip()) if p]
        return m.group(1).replace("\\ ", " "), deps
    return None, []


def sibling_worktree_roots():
    """Realpaths of the OTHER checkouts of this repository (git worktrees sharing one
    .git, plus the main checkout). Read from git's own registry, so an unrelated Cargo
    project elsewhere on disk never qualifies. Empty if this is not a git checkout."""
    roots = set()
    gitdir = os.path.join(ROOT, ".git")
    common = None
    if os.path.isdir(gitdir):
        common = gitdir
    elif os.path.isfile(gitdir):
        with open(gitdir, encoding="utf-8", errors="surrogateescape") as f:
            line = f.read().strip()
        if line.startswith("gitdir:"):
            gd = line[len("gitdir:"):].strip()
            gd = gd if os.path.isabs(gd) else os.path.join(ROOT, gd)
            # <main>/.git/worktrees/<name>
            parent = os.path.dirname(os.path.realpath(gd))
            if os.path.basename(parent) == "worktrees":
                common = os.path.dirname(parent)
    if common is None:
        return roots
    roots.add(os.path.realpath(os.path.dirname(common)))
    wt = os.path.join(common, "worktrees")
    if os.path.isdir(wt):
        for name in os.listdir(wt):
            f = os.path.join(wt, name, "gitdir")
            if os.path.isfile(f):
                with open(f, encoding="utf-8", errors="surrogateescape") as fh:
                    p = fh.read().strip()
                if p:
                    roots.add(os.path.realpath(os.path.dirname(p)))
    roots.discard(ROOT)
    return roots


def check_depinfo():
    m = metadata(no_deps=True)
    build_dir = os.path.realpath(m.get("build_directory") or m["target_directory"])
    want = member_dirs()
    roots = {}  # realpath(src_path) -> (package dir, label)
    needed = {}
    for p in m["packages"]:
        pdir = os.path.realpath(os.path.dirname(p["manifest_path"]))
        if pdir not in want:
            continue
        for t in p["targets"]:
            if not TARGET_KINDS.intersection(t["kind"]):
                continue
            src = os.path.realpath(t["src_path"])
            roots[src] = (pdir, f"{p['name']}:{t['name']}")
            needed[src] = 0
    shared = {os.path.join(ROOT, f) for f in DEPINFO_SHARED}
    for g in DEPINFO_SHARED_GLOBS:
        shared.update(os.path.realpath(x) for x in glob.glob(os.path.join(ROOT, g)))
    checked = skipped = foreign = 0
    siblings = sibling_worktree_roots()
    for d in glob.glob(os.path.join(build_dir, "**", "*.d"), recursive=True):
        rule, deps = parse_depfile(d)
        if rule is None:
            continue
        # Only dep-info written for this build dir by rustc itself: its first rule names
        # the .d file. (Cargo's own artifact .d files and files copied from another target
        # dir name something else.)
        if os.path.realpath(rule) != os.path.realpath(d):
            skipped += 1
            continue
        resolved = [os.path.realpath(x if os.path.isabs(x) else os.path.join(ROOT, x)) for x in deps]
        # Written by a build of another checkout of this repo sharing the target dir (git
        # worktrees reuse one CARGO_TARGET_DIR): rustc records the workspace-root shared
        # files (clippy.toml, ...) of *that* checkout by absolute path. Drop only those
        # entries; every other file of that dep-info is still checked (relative source
        # paths resolve to the same crates/ layout here). Only exact shared file names
        # (DEPINFO_SHARED) at the root of another registered git worktree of this
        # repository qualify (sibling_worktree_roots), so an out-of-crate include from
        # anywhere else, even one named Cargo.toml or clippy.toml, is still flagged.
        keep = [
            (x, raw)
            for x, raw in zip(resolved, deps)
            if not (
                os.path.isabs(raw)
                and os.path.basename(x) in DEPINFO_SHARED
                and os.path.dirname(x) in siblings
            )
        ]
        if len(keep) != len(resolved):
            foreign += 1
            resolved = [x for x, _ in keep]
            deps = [raw for _, raw in keep]
        root = next((r for r in resolved if r.endswith(".rs")), None)
        if root not in roots:
            continue  # not a workspace target (registry crate, other workspace)
        pdir, label = roots[root]
        needed[root] += 1
        checked += 1
        for x, raw in zip(resolved, deps):
            if inside(x, pdir) or x in shared:
                continue
            fail(f"{label}: rustc read {raw} outside {os.path.relpath(pdir, ROOT)} ({os.path.relpath(d, build_dir)})")
    for src, n in sorted(needed.items()):
        if n == 0:
            fail(f"no dep-info for {roots[src][1]} ({os.path.relpath(src, ROOT)}) in {build_dir}: build first")
    print(
        f"check-build-inputs depinfo: {checked} dep-info files checked, {skipped} foreign skipped, "
        f"{foreign} with a sibling worktree's shared files ignored"
    )


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("metadata", "depinfo"):
        print(__doc__)
        return 2
    {"metadata": check_metadata, "depinfo": check_depinfo}[sys.argv[1]]()
    if failed:
        return 1
    print(f"check-build-inputs {sys.argv[1]}: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
