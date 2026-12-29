#!/usr/bin/env python3
"""Build-input policy checks that follow cargo and rustc rather than scanning text
(HoS re-check 2843932: R4-M1, R4-M2, R4-L1). Run by scripts/ci.sh.

  check-build-inputs.py metadata
      `cargo metadata --offline --locked` (no --filter-platform): the workspace members
      are exactly the crates/*/Cargo.toml packages plus the two exact AGENT_TESTS paths;
      every target's src_path is inside its
      package; every path dependency is a workspace member under crates/; no git+ source
      anywhere; and in the full resolve every package without a registry source is a
      workspace member (so no path crate can come in through [patch], a Cargo config or
      anything else). Because this resolve covers every lockfile platform, the crate
      cache must already contain every locked crate: run `cargo fetch --locked` first
      (scripts/ci.sh does this). The check itself stays --offline/--locked.

  check-build-inputs.py depinfo
      After the build: every file rustc read for a workspace target (its dep-info `.d`
      file) lies inside that target's crate directory (or is an allowlisted shared input,
      DEPINFO_SHARED) AND is tracked by git in THIS checkout (`git ls-files`) AND exists
      (PB-03). This follows the compiler, so #[path] built by macros, hidden behind strings,
      include!, symlinks, etc. are all seen; the git check rejects untracked files,
      gitignored files, and absolute paths into a sibling worktree. Which `.d` files count
      comes from this build's own artifacts (`cargo build` / `cargo test --no-run
      --message-format=json`), not from scanning the target directory, so a stale or copied
      `.d` (or one written by another checkout sharing the target dir) is never counted.
      Every lib/bin/test/example target must have a dep-info file from this build, so a
      missing build fails closed.

  check-build-inputs.py selftest
      Builds a throwaway git repo and proves the depinfo policy rejects each bypass found by
      the pre-beta audit (untracked, gitignored, sibling-worktree, stale copy, outside file)
      and accepts a clean tracked input. Needs only git and python; run by scripts/ci.sh.

Exit status 0 = OK, 1 = policy failure, 2 = could not run.
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
CRATES = os.path.join(ROOT, "crates")
# Only these two test crates may be workspace members outside crates/. Exact paths only.
AGENT_TESTS = ("tests/agent-vm", "tests/agent-regtest")
# The only build script (#8): embeds the source commit for --version. Pinned to the same
# reviewed content as scripts/check-unsafe.sh.
VERSION_BUILD = os.path.join(ROOT, "crates", "bbc-types", "build.rs")
VERSION_BUILD_SHA256 = "db1fa55ea553f2926379d260bcbf1c90951bf9e2bed027fba53d9ac97682e0a4"
# Binary wasm fixtures that only the two agent test crates may embed.
AGENT_FIXTURES = (
    "contracts/agents/fixtures/job_board.wasm",
    "contracts/agents/fixtures/reputation.wasm",
    "contracts/agents/fixtures/pay_request.wasm",
    "contracts/agents/fixtures/keeper.wasm",
    "contracts/agents/fixtures/policy_account.wasm",
    "contracts/agents/fixtures/metadata.wasm",
    "contracts/agents/fixtures/mailbox.wasm",
    "contracts/agents/fixtures/memory_store.wasm",
    "contracts/agents/fixtures/multicall.wasm",
)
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


def pinned_version_build(pdir, src):
    expected_dir = os.path.join(ROOT, "crates", "bbc-types")
    if pdir != expected_dir or os.path.normpath(src) != VERSION_BUILD:
        return False
    if os.path.islink(VERSION_BUILD) or not os.path.isfile(VERSION_BUILD):
        return False
    with open(VERSION_BUILD, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest() == VERSION_BUILD_SHA256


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
    members = crate_dirs()
    # Minimal scratch workspaces used by the adversarial tests contain only crates/.
    for t in AGENT_TESTS:
        d = os.path.join(ROOT, t)
        if os.path.isfile(os.path.join(d, "Cargo.toml")) and os.path.realpath(d) == d:
            members.add(d)
    return members


def crate_dirs():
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
    crate_members = crate_dirs()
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
        allowed_test = pdir in {os.path.join(ROOT, t) for t in AGENT_TESTS}
        if not inside(pdir, CRATES) and not allowed_test:
            fail(f"package {p['name']} manifest outside crates/: {p['manifest_path']}")
        for t in p["targets"]:
            if "custom-build" in t["kind"] and not pinned_version_build(pdir, t["src_path"]):
                fail(f"{p['name']}: build script {t['src_path']} (not allowed)")
            if not inside(os.path.realpath(t["src_path"]), pdir):
                fail(f"{p['name']}: target {t['name']} src_path {t['src_path']} leaves the crate")
        for dep in p["dependencies"]:
            src = dep.get("source") or ""
            if src.startswith("git+"):
                fail(f"{p['name']}: git dependency {dep['name']} ({src})")
            if dep.get("path"):
                if os.path.realpath(dep["path"]) not in crate_members:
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


def git_tracked(root):
    """Realpaths of the files git tracks in checkout `root` (`git ls-files`, so untracked and
    gitignored files are not in it). Exits 2 when `root` is not a usable git checkout:
    the policy cannot be evaluated without git, and it must not pass silently."""
    r = subprocess.run(["git", "ls-files", "-z", "--cached"], cwd=root, capture_output=True)
    if r.returncode != 0:
        print(f"check-build-inputs: git ls-files failed in {root}: {r.stderr.decode(errors='replace')}")
        sys.exit(2)
    names = [n for n in r.stdout.decode("utf-8", errors="surrogateescape").split("\0") if n]
    if not names:
        print(f"check-build-inputs: git ls-files lists nothing in {root}")
        sys.exit(2)
    # Not realpath'd (PB2-05): a tracked symlink must not make its (untracked) target count
    # as tracked. Callers compare un-resolved paths and reject symlinked inputs.
    return {os.path.normpath(os.path.join(root, n)) for n in names}


def workspace_targets(m, want):
    """realpath(src_path) -> (package dir, label) for every lib/bin/test/example/bench target
    of a workspace member."""
    roots = {}
    for p in m["packages"]:
        pdir = os.path.realpath(os.path.dirname(p["manifest_path"]))
        if pdir not in want:
            continue
        for t in p["targets"]:
            if not TARGET_KINDS.intersection(t["kind"]):
                continue
            roots[os.path.realpath(t["src_path"])] = (pdir, f"{p['name']}:{t['name']}")
    return roots


def dep_file_for(filename):
    """The rustc dep-info file written next to one build output, or None."""
    d, base = os.path.split(filename)
    stem = os.path.splitext(base)[0] if base.endswith((".rlib", ".rmeta", ".so", ".exe", ".dll", ".dylib")) else base
    for cand in (stem, stem[3:] if stem.startswith("lib") else None):
        if cand and os.path.isfile(os.path.join(d, cand + ".d")):
            return os.path.join(d, cand + ".d")
    return None


def build_artifact_depfiles(roots):
    """Dep-info files of THIS build: the outputs cargo reports for the workspace targets in
    `cargo build` and `cargo test --no-run` (cached by the earlier ci steps; same flags).
    Returns {src_path: set(depfile)}."""
    found = {}
    for args in (
        ["build", "--workspace", "--all-features"],
        ["test", "--workspace", "--all-features", "--no-run"],
    ):
        r = subprocess.run(
            ["cargo", *args, "--offline", "--locked", "--message-format=json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            print(f"check-build-inputs: cargo {' '.join(args)} failed:\n{r.stderr}")
            sys.exit(2)
        for line in r.stdout.splitlines():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("reason") != "compiler-artifact":
                continue
            src = os.path.realpath(msg.get("target", {}).get("src_path", ""))
            if src not in roots:
                continue
            for fn in msg.get("filenames", []):
                d = dep_file_for(fn)
                if d:
                    found.setdefault(src, set()).add(d)
    return found


def evaluate_depinfo(root, tracked, roots, depfiles, shared):
    """Policy core (pure; used by the real check and by selftest). `depfiles` maps a target's
    src_path to the dep-info files this build wrote for it. Returns failure strings."""
    errs = []
    for src, (pdir, label) in sorted(roots.items()):
        good = 0
        for d in sorted(depfiles.get(src, ())):
            rule, deps = parse_depfile(d)
            # A dep-info file names itself in its first rule; a copy or rename does not.
            if rule is None or os.path.realpath(rule) != os.path.realpath(d):
                continue
            plain = [os.path.normpath(x if os.path.isabs(x) else os.path.join(root, x)) for x in deps]
            resolved = [os.path.realpath(x) for x in plain]
            if next((x for x in resolved if x.endswith(".rs")), None) != src:
                continue
            good += 1
            for x, xp, raw in zip(resolved, plain, deps):
                agent_fixture = any(pdir == os.path.join(root, t) for t in AGENT_TESTS) and x in {
                    os.path.join(root, f) for f in AGENT_FIXTURES
                }
                if not (inside(x, pdir) or x in shared or agent_fixture):
                    errs.append(f"{label}: rustc read {raw} outside {os.path.relpath(pdir, root)}")
                elif x != xp:
                    errs.append(f"{label}: rustc read {raw} through a symlink (not allowed, PB2-05)")
                elif x not in tracked:
                    errs.append(f"{label}: rustc read {raw}, which git does not track in this checkout (untracked, gitignored or another checkout's file)")
                elif not os.path.exists(x):
                    errs.append(f"{label}: rustc read {raw}, which does not exist")
        if good == 0:
            errs.append(f"no dep-info written by this build for {label} ({os.path.relpath(src, root)}): build first")
    return sorted(set(errs))


def shared_inputs():
    shared = {os.path.join(ROOT, f) for f in DEPINFO_SHARED}
    for g in DEPINFO_SHARED_GLOBS:
        shared.update(os.path.realpath(x) for x in glob.glob(os.path.join(ROOT, g)))
    return shared


def check_depinfo():
    m = metadata(no_deps=True)
    want = member_dirs()
    roots = workspace_targets(m, want)
    tracked = git_tracked(ROOT)
    depfiles = build_artifact_depfiles(roots)
    for e in evaluate_depinfo(ROOT, tracked, roots, depfiles, shared_inputs()):
        fail(e)
    print(
        f"check-build-inputs depinfo: {sum(len(v) for v in depfiles.values())} dep-info files from this build "
        f"checked for {len(roots)} targets against {len(tracked)} git-tracked files"
    )


def selftest():
    """Every audited bypass must fail; the clean case must pass."""
    import shutil
    import tempfile

    tmp = os.path.realpath(tempfile.mkdtemp(prefix="bbc-bi-selftest-"))
    try:
        repo = os.path.join(tmp, "repo")
        crate = os.path.join(repo, "crates", "demo")
        os.makedirs(os.path.join(crate, "src"))
        for f, body in {
            "Cargo.toml": "[workspace]\n",
            "clippy.toml": "",
            ".gitignore": "target/\n",
            "crates/demo/Cargo.toml": "[package]\n",
            "crates/demo/src/lib.rs": "",
            "crates/demo/src/helper.rs": "",
        }.items():
            with open(os.path.join(repo, f), "w") as fh:
                fh.write(body)
        git = lambda *a: subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)  # noqa: E731
        with open(os.path.join(crate, "src", "hidden.rs"), "w") as fh:
            fh.write("")
        os.symlink("hidden.rs", os.path.join(crate, "src", "link.rs"))
        git("init", "-q")
        git("add", "-A")
        git("rm", "-q", "--cached", "crates/demo/src/hidden.rs")  # target untracked, link tracked
        os.makedirs(os.path.join(crate, "target"))  # gitignored, inside the crate
        for f in ("crates/demo/src/untracked.rs", "crates/demo/target/stale.rs"):
            with open(os.path.join(repo, f), "w") as fh:
                fh.write("")
        sibling = os.path.join(tmp, "sibling-worktree")
        os.makedirs(sibling)
        for f in ("Cargo.toml", "clippy.toml"):
            with open(os.path.join(sibling, f), "w") as fh:
                fh.write("")
        elsewhere = os.path.join(tmp, "evil.rs")
        with open(elsewhere, "w") as fh:
            fh.write("")

        tracked = git_tracked(repo)
        src = os.path.join(crate, "src", "lib.rs")
        roots = {src: (crate, "demo:demo")}
        shared = {os.path.join(repo, f) for f in DEPINFO_SHARED}
        out = os.path.join(tmp, "target", "out")
        os.makedirs(out)
        base = ["crates/demo/src/lib.rs", "crates/demo/src/helper.rs", "Cargo.toml", "clippy.toml"]

        def dfile(name, deps, rule=None):
            path = os.path.join(out, name)
            with open(path, "w") as fh:
                fh.write(f"{rule or path}: {' '.join(deps)}\n")
            return path

        def run(deps=None, depfiles=None, rule=None):
            d = depfiles if depfiles is not None else {src: {dfile("demo-1.d", deps, rule)}}
            return evaluate_depinfo(repo, tracked, roots, d, shared)

        cases = [
            ("clean tracked inputs", run(base), False),
            ("untracked file inside the crate", run(base + ["crates/demo/src/untracked.rs"]), True),
            ("gitignored file inside the crate", run(base + ["crates/demo/target/stale.rs"]), True),
            ("missing (deleted) file", run(base + ["crates/demo/src/gone.rs"]), True),
            ("file outside every crate", run(base + [elsewhere]), True),
            ("another checkout's Cargo.toml (sibling worktree)", run(base + [os.path.join(sibling, "Cargo.toml")]), True),
            ("another checkout's clippy.toml replacing ours", run(base[:3] + [os.path.join(sibling, "clippy.toml")]), True),
            ("no dep-info from this build (stale copy left behind)", run(depfiles={}), True),
            ("renamed copy of a dep-info file (rule names another file)", run(base, rule=os.path.join(out, "other.d")), True),
            ("tracked symlink to an untracked file in the crate", run(base + ["crates/demo/src/link.rs"]), True),
        ]
        bad = 0
        for name, errs, expect_fail in cases:
            ok = bool(errs) == expect_fail
            bad += not ok
            print(f"  [{'ok' if ok else 'WRONG'}] {name}: {'rejected' if errs else 'accepted'}")
        if bad:
            fail(f"selftest: {bad} case(s) behaved wrongly")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("metadata", "depinfo", "selftest"):
        print(__doc__)
        return 2
    {"metadata": check_metadata, "depinfo": check_depinfo, "selftest": selftest}[sys.argv[1]]()
    if failed:
        return 1
    print(f"check-build-inputs {sys.argv[1]}: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
