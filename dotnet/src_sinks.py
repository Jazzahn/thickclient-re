"""Source-level sink scanner for decompiled C# (ILSpy output). Patterns live in patterns.json ("src").

Prints hits grouped by tier and class with file:line and the trimmed source line. Secret-shaped literals in the
output are MASKED. Read-only. Every hit is a question, not a finding: read the guarding condition, then find who sets it.

Usage:
  python -I src_sinks.py <decomp dir> [--tier 1|2|3] [--class NAME] [--max N] [--exclude SUBSTR ...] [--patterns FILE]
  python -I src_sinks.py ~/eng/decomp --tier 1 --max 0      # counts first
  python -I src_sinks.py ~/eng/decomp --tier 1              # then read
  python -I src_sinks.py ~/eng/decomp --class host-match --max 50
  python -I src_sinks.py ~/eng/decomp --exclude NONE        # include third-party libraries too
"""
import argparse
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common.masking import mask_text  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--tier", type=int)
    ap.add_argument("--class", dest="cls")
    ap.add_argument("--max", type=int, default=15, help="hits shown per class (counts are always complete)")
    ap.add_argument("--exclude", nargs="*", default=[], help="extra path substrings to skip; NONE disables the defaults")
    ap.add_argument("--patterns", default=os.path.join(HERE, "patterns.json"))
    a = ap.parse_args()
    cfg = json.load(open(a.patterns, encoding="utf-8"))
    excl = [] if "NONE" in a.exclude else cfg.get("default_exclude", []) + a.exclude
    pats = [(p["tier"], p["class"], re.compile(p["regex"]), p["check"]) for p in cfg["src"]
            if (a.tier is None or p["tier"] == a.tier) and (a.cls is None or p["class"] == a.cls)]
    if not pats:
        sys.exit("no patterns selected")
    hits = collections.defaultdict(list)
    files = 0
    for dp, _, fs in os.walk(a.root):
        dpn = dp.replace("\\", "/") + "/"
        if any(e in dpn for e in excl):
            continue
        for f in fs:
            if not f.endswith(".cs"):
                continue
            files += 1
            p = os.path.join(dp, f)
            try:
                lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            rel = os.path.relpath(p, a.root).replace("\\", "/")
            for i, line in enumerate(lines, 1):
                for t, c, rx, w in pats:
                    if rx.search(line):
                        hits[(t, c, w)].append(f"{rel}:{i}  {mask_text(line.strip())[:180]}")
    print(f"scanned {files} .cs files under {a.root} (excluded: {len(excl)} path patterns)")
    for (t, c, w) in sorted(hits, key=lambda k: (k[0], k[1])):
        v = hits[(t, c, w)]
        mods = collections.Counter(x.split("/", 1)[0] for x in v)
        print(f"\n=== [T{t}] {c}: {len(v)} hits in {len(mods)} modules  -- check: {w}")
        print("    top modules: " + ", ".join(f"{m}({n})" for m, n in mods.most_common(6)))
        for x in v[:a.max]:
            print("    " + x)
        if a.max and len(v) > a.max:
            print(f"    ... {len(v) - a.max} more (use --class {c} --max N)")


if __name__ == "__main__":
    main()
