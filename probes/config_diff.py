"""Compare a runtime configuration dump against the configuration extracted statically from the app.

Answers "what does the live (remote/merged) config contain that the shipped binary doesn't?" -- remote-only keys,
overridden values, and secret-shaped entries -- with VALUES MASKED (key names in full).

Inputs:
  dump      a runtime dump in "key,value" lines (Microsoft.Extensions.Configuration AsEnumerable() style, ':' separators)
            or a JSON file (flattened with ':' separators)
  baseline  one or more JSON config files extracted from the app (embedded appsettings etc.)

Usage: python -I config_diff.py --dump ConfigDump.txt --baseline appsettings.json [more.json ...] [--show-new N]
Environment-variable entries in the dump (names that match the current process environment) are counted, not listed.
Read-only; writes nothing.

Lesson baked in: packaged apps (MSIX) redirect AppData writes to %LOCALAPPDATA%\\Packages\\<family>\\LocalCache\\...,
so look there when a dump "doesn't appear".
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common.masking import flatten, looks_secret, mask  # noqa: E402


def load_dump(path):
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "cp1252"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text.lstrip().startswith(("{", "[")):
        return flatten(json.loads(text))
    out = {}
    for line in text.splitlines():
        if "," in line:
            k, v = line.split(",", 1)
            out[k] = v
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--baseline", nargs="+", required=True)
    ap.add_argument("--show-new", type=int, default=200, help="max remote-only keys listed")
    a = ap.parse_args()
    cfg = load_dump(a.dump)
    known = {}
    for p in a.baseline:
        known.update({k.lower(): v for k, v in flatten(json.load(open(p, encoding="utf-8-sig"))).items()})
    envnames = {k.lower() for k in os.environ}
    env = [k for k in cfg if k.lower() in envnames]
    sections = [k for k, v in cfg.items() if v == "" and any(o.startswith(k + ":") for o in cfg)]
    leaf = {k: v for k, v in cfg.items() if k not in env and k not in sections}
    new = sorted(k for k in leaf if k.lower() not in known)
    changed = sorted(k for k in leaf if k.lower() in known and known[k.lower()].lower() != leaf[k].lower())
    secret = sorted((k, looks_secret(k.split(":")[-1], v)) for k, v in leaf.items() if looks_secret(k.split(":")[-1], v))

    print(f"dump: {a.dump}  ({len(cfg)} entries: {len(leaf)} values, {len(sections)} sections, {len(env)} env vars not listed)")
    print(f"baseline: {len(known)} values from {len(a.baseline)} files")
    print(f"\nNOT in the baseline ({len(new)}) -- only visible at runtime:")
    for k in new[:a.show_new]:
        print(f"  {k} = {mask(leaf[k])}")
    if len(new) > a.show_new:
        print(f"  ... {len(new) - a.show_new} more")
    print(f"\nValue differs from the baseline ({len(changed)}) -- remote or local override:")
    for k in changed:
        print(f"  {k} = {mask(leaf[k])}   (baseline: {mask(known[k.lower()])})")
    print(f"\nSecret-shaped entries ({len(secret)}):")
    for k, why in secret:
        tag = "NEW" if k in new else ("CHANGED" if k in changed else "in baseline")
        print(f"  [{tag:11}] {k} = {mask(leaf[k])}   ({why})")
    print("\nAlso review by eye: security toggles that differ (integrity checks, devtools/inspectable, pinning), "
          "and remote-only endpoints that receive cookies or tokens.")


if __name__ == "__main__":
    main()
