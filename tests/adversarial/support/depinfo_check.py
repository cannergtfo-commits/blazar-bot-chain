#!/usr/bin/env python3
"""Prototype: every source file rustc actually read for a workspace crate must live inside
that crate's directory (catches #[path], include!, macro-forwarded attributes, symlinks)."""
import glob, os, re, sys
root = os.path.realpath(sys.argv[1]); tdir = sys.argv[2]
crates = {d.replace('-', '_'): os.path.join(root, 'crates', d)
          for d in os.listdir(os.path.join(root, 'crates'))}
bad = 0
for d in glob.glob(os.path.join(tdir, '**', '*.d'), recursive=True):
    name = os.path.basename(d).rsplit('-', 1)[0]
    if name not in crates: continue
    text = open(d).read().replace('\\\n', ' ')
    for line in text.splitlines():
        if ': ' not in line: continue
        _, deps = line.split(': ', 1)
        for p in re.split(r'(?<!\\) ', deps.strip()):
            p = p.replace('\\ ', ' ')
            if not p: continue
            a = os.path.realpath(os.path.join(root, p) if not os.path.isabs(p) else p)
            if os.path.commonpath([a, crates[name]]) != crates[name]:
                print(f"FAIL: {name}: reads {p} outside {os.path.relpath(crates[name], root)}"); bad = 1
sys.exit(bad)
