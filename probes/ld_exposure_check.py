"""LaunchDarkly client-side flag exposure check.

Client-side LaunchDarkly keys (mobile keys "mob-...", and client-side IDs) are PUBLIC by design: they ship in every
app. Anything their flags serve is therefore public too. This tool proves that by sending ONE unauthenticated
request with a fabricated anonymous context, the same way the client SDK does, and listing every flag value that
looks like a credential. Values are MASKED unless --unmasked.

What it sends (and nothing else):
  GET https://clientstream.launchdarkly.com/meval/<base64url(context JSON)>     (mobile key; SDK streaming endpoint)
  Authorization: <key>   User-Agent: <ua>   Accept: text/event-stream
It reads the first 'put' event, then closes. Nothing is written to disk unless --save is given.

Context: by default an anonymous "user" with a random GUID. Real apps often add their own context kinds
(e.g. an "application" kind with appid/version) that targeting rules depend on; recover them from the client code
and pass them with --kind. If flags differ by context, test the contexts the real client sends.

Usage:
  python -I ld_exposure_check.py --key mob-xxxxxxxx-... [--kind 'app-kind={"key":"app-1","appid":"X1","appversion":"1.2.3"}']
                                 [--ua XamarinClient/4.0.0] [--timeout 10] [--unmasked] [--save out.json] [--dry-run]
  --dry-run prints the decoded context and the request line without sending anything.

AUTHORIZATION: only run against keys belonging to an in-scope target. Each run creates one anonymous context in the
target's LaunchDarkly project (visible in their contexts dashboard) -- record the time in your oplog.
"""
import argparse
import base64
import datetime
import json
import os
import shutil
import subprocess
import sys
import uuid
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common.masking import looks_secret, mask, mask_tree, flatten  # noqa: E402

STREAM = "https://clientstream.launchdarkly.com/meval/"


def ld_b64(s):
    # LaunchDarkly client SDKs: standard base64 with '+' -> '-', '/' -> '_' (padding kept)
    return base64.b64encode(s.encode("utf-8")).decode("ascii").replace("+", "-").replace("/", "_")


def build_context(kinds):
    user = OrderedDict([("key", str(uuid.uuid4())), ("anonymous", True)])
    if not kinds:
        ctx = OrderedDict([("kind", "user")])
        ctx.update(user)
        return ctx
    ctx = OrderedDict([("kind", "multi")])
    allk = dict(kinds)
    allk.setdefault("user", user)
    for k in sorted(allk):  # SDKs serialize multi-context kinds in ordinal order
        ctx[k] = allk[k]
    return ctx


def find_curl():
    win = r"C:\Windows\System32\curl.exe"
    return win if os.path.exists(win) else shutil.which("curl")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", required=True, help="client-side mobile key (mob-...)")
    ap.add_argument("--kind", action="append", default=[], help='extra context kind: name=JSON (repeatable)')
    ap.add_argument("--ua", default="XamarinClient/4.0.0", help="User-Agent the real SDK sends")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--unmasked", action="store_true")
    ap.add_argument("--save", help="write the raw flag JSON here (contains secrets if any are served)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    kinds = {}
    for kv in a.kind:
        name, _, js = kv.partition("=")
        kinds[name] = json.loads(js, object_pairs_hook=OrderedDict)
    ctx = build_context(kinds)
    body = json.dumps(ctx, separators=(",", ":"))
    url = STREAM + ld_b64(body)
    now = datetime.datetime.now().astimezone()
    print(f"time:    {now:%Y-%m-%d %H:%M:%S %Z} ({now.astimezone(datetime.timezone.utc):%H:%M:%S} UTC)")
    print(f"context: {body}")
    print(f"request: GET {url[:80]}...  Authorization: {mask(a.key, 8)}  User-Agent: {a.ua}")
    if a.dry_run:
        return
    curl = find_curl()
    if not curl:
        sys.exit("curl not found")
    r = subprocess.run([curl, "-sS", "-N", "-i", "--max-time", str(a.timeout), url, "-H", "Authorization: " + a.key,
                        "-H", "User-Agent: " + a.ua, "-H", "Accept: text/event-stream"],
                       capture_output=True, timeout=a.timeout + 15)
    out = r.stdout.decode("utf-8", "replace")
    status = next((l for l in out.splitlines() if l.startswith("HTTP/")), f"no response (curl exit {r.returncode})")
    print(f"status:  {status.strip()}")
    data = None
    lines = out.splitlines()
    for i, l in enumerate(lines):
        if l.strip() == "event: put" and i + 1 < len(lines) and lines[i + 1].startswith("data:"):
            data = json.loads(lines[i + 1][5:].strip())
            break
    if data is None:
        sys.exit("no 'put' event received")
    if isinstance(data.get("data"), dict):
        data = data["data"]
    if a.save:
        json.dump(data, open(a.save, "w", encoding="utf-8"), indent=1)
        print(f"saved raw flags to {a.save}  (treat as sensitive)")
    versions = sorted({f.get("version") for f in data.values() if isinstance(f, dict) and "version" in f})
    print(f"flags:   {len(data)}" + (f" (payload version {versions[-1]})" if versions else ""))
    findings = []
    for name in sorted(data):
        f = data[name]
        val = f.get("value") if isinstance(f, dict) else f
        if isinstance(val, str):
            try:
                val = json.loads(val)
            except ValueError:
                pass
        leaves = flatten(val) if isinstance(val, (dict, list)) else {"": "" if val is None else str(val)}
        for path, leaf in leaves.items():
            why = looks_secret(path or name, leaf)
            if why:
                findings.append((name, path, leaf, why))
    print(f"\nsecret-shaped values: {len(findings)}" + ("" if a.unmasked else "  (masked; --unmasked to show)"))
    for name, path, leaf, why in findings:
        shown = leaf if a.unmasked else mask(leaf)
        print(f"  {name}{('.' + path) if path else ''}: {shown}   [{why}]")
    print("\nNote: key-name/shape heuristics give false positives (IDs, hashes) and miss oddly named secrets "
          "(e.g. a secret stored under a harmless-looking field name). Review every JSON-valued flag by hand:")
    for name in sorted(data):
        f = data[name]
        val = f.get("value") if isinstance(f, dict) else f
        if isinstance(val, (dict, list)) or (isinstance(val, str) and val.strip().startswith(("{", "["))):
            print(f"  {name}: {json.dumps(mask_tree(val, unmasked=a.unmasked))[:160]}")


if __name__ == "__main__":
    main()
