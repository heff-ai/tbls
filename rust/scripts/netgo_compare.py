#!/usr/bin/env python3
"""Recording differences caused by changing the reference build (ADR-021, D4).

Builds tbls exactly like the released Linux binaries (.goreleaser/linux.yml: -a, tags
netgo,timetzdata,sqlite_fts5,minicore_disabled, -installsuffix netgo, CGO_ENABLED=1,
-linkmode external -extldflags '-static'; ldflags -X as the recording reference), replays
every recorded case (rust/app-cases) against it and against the recording reference ./tbls
(go build -tags timetzdata,sqlite_fts5,sqlite_json1,minicore_disabled), each in its own
scratch copy of the cases, and prints:

  - the cases whose output differs from the recording, per build, by kind;
  - the cases where the two Go builds differ from each other (the build change itself).

Usage (from the repository root, databases up as for `rust-anything app replay`):

  python3 rust/scripts/netgo_compare.py [--scratch DIR] [--netgo PATH] [--reference PATH] [--keep]

--netgo PATH reuses a built binary instead of building one. --reference PATH is the old
(cgo, no netgo) reference build, default ./tbls; once ./tbls has been replaced by the netgo
build (HANDOFF, re-recording), pass the saved old reference here: the script refuses to
compare a build with itself. Nothing is written under the
repository: the source is exported with `git archive` of the reference commit, and the
replay reports go to the scratch directory.
"""

import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TAGS = "netgo,timetzdata,sqlite_fts5,minicore_disabled"


def reference_commit(binary):
    """The commit the reference was built from (its -X github.com/k1LoW/tbls.commit)."""
    out = subprocess.run(["go", "version", "-m", binary],
                         capture_output=True, text=True, check=True).stdout
    m = re.search(r"tbls\.commit=([0-9a-f]+)", out)
    if not m:
        # A reference built without -X (plain `go build`): fine with --netgo (no build).
        return None, out
    return m.group(1), out


def build_netgo(scratch, commit):
    src = os.path.join(scratch, "src")
    os.makedirs(src, exist_ok=True)
    arch = subprocess.run(
        ["git", "archive", commit, "--", ".", ":(exclude)rust", ":(exclude)testdata",
         ":(exclude)sample"], cwd=REPO, capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", src], input=arch, check=True)
    out = os.path.join(scratch, "tbls.netgo")
    env = dict(os.environ, CGO_ENABLED="1", GOCACHE=os.path.join(scratch, "gocache"))
    ldflags = (f"-s -w -X github.com/k1LoW/tbls.commit={commit} "
               "-X github.com/k1LoW/tbls.date=reference "
               "-linkmode external -extldflags '-static'")
    subprocess.run(["go", "build", "-a", "-buildvcs=false", "-tags", TAGS,
                    "-installsuffix", "netgo", "-ldflags", ldflags, "-o", out, "."],
                   cwd=src, env=env, check=True)
    shutil.rmtree(os.path.join(scratch, "gocache"), ignore_errors=True)
    shutil.rmtree(src, ignore_errors=True)
    return out


def replay(scratch, name, binary):
    tree = os.path.join(scratch, name)
    os.makedirs(os.path.join(tree, "rust"), exist_ok=True)
    shutil.copytree(os.path.join(REPO, "rust", "app-cases"),
                    os.path.join(tree, "rust", "app-cases"), dirs_exist_ok=True)
    r = subprocess.run(["rust-anything", "app", "replay", tree, "--build", binary, "--json"],
                       capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        sys.exit(f"replay {name} failed: {r.stderr[-2000:]}")


def kinds(report):
    c = collections.Counter()
    for f in report["failures"]:
        for p in f["problems"]:
            m = re.match(r"file .*\.(svg|png|jpg)$", p["field"])
            c["ER image file (" + m.group(1) + ")" if m else p["field"]] += 1
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch")
    ap.add_argument("--netgo")
    ap.add_argument("--reference", default=os.path.join(REPO, "tbls"))
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    scratch = a.scratch or tempfile.mkdtemp(prefix="netgo-compare-")
    os.makedirs(scratch, exist_ok=True)
    reference = os.path.abspath(a.reference)
    commit, info = reference_commit(reference)
    tags = re.search(r"-tags=(\S+)", info)
    if tags and "netgo" in tags.group(1).split(","):
        sys.exit(f"{reference} is a netgo build: pass the old (cgo) reference with --reference")
    print(f"reference {reference}: commit {commit}; "
          + " ".join(l.strip() for l in info.splitlines() if "-tags=" in l))
    if not a.netgo and commit is None:
        sys.exit(f"cannot read the reference commit from {reference} (go version -m); "
                 "pass a built --netgo")
    netgo = a.netgo or build_netgo(scratch, commit)
    print("netgo build:", " ".join(
        l.strip() for l in subprocess.run(["go", "version", "-m", netgo], capture_output=True,
                                          text=True).stdout.splitlines() if "-tags=" in l))
    ntags = re.search(r"-tags=(\S+)", subprocess.run(["go", "version", "-m", netgo],
                                                     capture_output=True, text=True).stdout)
    if not ntags or "netgo" not in ntags.group(1).split(","):
        sys.exit(f"{netgo} is not a netgo build")
    if os.path.samefile(netgo, reference):
        sys.exit("--netgo and --reference are the same file")
    reports = {"netgo": replay(scratch, "netgo", netgo),
               "reference": replay(scratch, "reference", reference)}
    for name, rep in reports.items():
        print(f"\n{name}: {rep['passed']}/{rep['total']} identical to the recording; "
              f"{len(rep['failures'])} differ")
        for k, n in sorted(kinds(rep).items()):
            print(f"  {n:5d} x {k}")
    fa = {f["case"]: f["problems"] for f in reports["netgo"]["failures"]}
    fb = {f["case"]: f["problems"] for f in reports["reference"]["failures"]}
    changed = sorted(c for c in set(fa) | set(fb) if fa.get(c) != fb.get(c))
    print(f"\ncases where the netgo build and the reference build differ: {len(changed)}")
    for c in changed:
        print(" ", c)
    print("cases that differ from the recording under netgo:")
    for c in sorted(fa):
        print(" ", c)
    if not a.keep and not a.scratch:
        shutil.rmtree(scratch, ignore_errors=True)
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
