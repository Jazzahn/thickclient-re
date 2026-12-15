"""Metadata-level triage over dump_meta.py output (*.us.txt / *.names.txt). Patterns live in patterns.json ("meta").

Use it BEFORE decompiling to decide which assemblies to decompile first. Counts hits per class per assembly and
shows a few examples. Secret-shaped values are MASKED.

Usage: python -I sink_grep.py <dump dir> [--class NAME] [--top N] [--patterns FILE]
"""
import argparse
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common.masking import mask, mask_text  # noqa: E402

MASK_CLASSES = {"cred-key", "secret-shaped"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--class", dest="cls")
    ap.add_argument("--top", type=int, default=12, help="assemblies shown per class")
    ap.add_argument("--patterns", default=os.path.join(HERE, "patterns.json"))
    a = ap.parse_args()
    pats = [(p["class"], p["heap"], re.compile(p["regex"])) for p in json.load(open(a.patterns, encoding="utf-8"))["meta"]
            if a.cls is None or p["class"] == a.cls]
    hits = collections.defaultdict(lambda: collections.defaultdict(list))
    for fn in sorted(os.listdir(a.dir)):
        heap = "us" if fn.endswith(".us.txt") else "names" if fn.endswith(".names.txt") else None
        if not heap:
            continue
        asm = fn.rsplit("." + heap, 1)[0]
        lines = open(os.path.join(a.dir, fn), encoding="utf-8", errors="replace").read().splitlines()
        for cls, h, rx in pats:
            if h != heap:
                continue
            for line in lines:
                if rx.search(line):
                    hits[cls][asm].append(mask(line.strip(), 6) if cls in MASK_CLASSES else mask_text(line.strip())[:140])
    for cls, _, _ in pats:
        if cls not in hits:
            continue
        per = hits[cls]
        print(f"\n=== {cls}: {sum(len(v) for v in per.values())} hits in {len(per)} assemblies")
        for asm, v in sorted(per.items(), key=lambda x: -len(x[1]))[:a.top]:
            uniq = list(dict.fromkeys(v))
            print(f"  {asm:55} {len(v):4}  e.g. {' | '.join(uniq[:3])}")


if __name__ == "__main__":
    main()
