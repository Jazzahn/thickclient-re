"""Splunk HTTP Event Collector (HEC) token liveness check that indexes NOTHING.

Sends two POSTs to the collector with a body that is deliberately not a valid event (a few non-JSON bytes):
  1. Authorization: Splunk <token>   -> 400 {"text":"Invalid data format","code":6}  = token VALID (auth passed, parse failed)
                                     -> 401/403 {"code":3|4,...}                      = token invalid / disabled
  2. Authorization: Splunk           -> 401 {"text":"Invalid authorization","code":3} = control (proves auth is enforced)
The difference between (1) and (2) is the evidence. No event is accepted, so nothing is indexed.

Usage:
  python -I hec_liveness.py --url https://http-inputs-<stack>.splunkcloud.com/services/collector --token <token>
                            [--timeout 15] [--dry-run]
Interpretation of other responses:
  400 code 6/"Invalid data format"  valid token      | 401 code 3 "Invalid authorization" invalid/missing
  403 code 4 "Invalid token"        invalid token    | 403 code 1 "Token disabled"          disabled
  400 code 7 "Incorrect index"      valid, index restricted (only if you sent an index -- this tool does not)

AUTHORIZATION: only test tokens belonging to an in-scope target, and coordinate with the owner if you can.
Two requests per run; record the time in your oplog. Do NOT "improve" this into a test that writes an event.
"""
import argparse
import datetime
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common.masking import mask  # noqa: E402

BODY = b"\x00not-an-event\x00"  # not JSON, not an event: the parser rejects it after authentication


def find_curl():
    win = r"C:\Windows\System32\curl.exe"
    return win if os.path.exists(win) else shutil.which("curl")


def post(curl, url, auth, timeout):
    with tempfile.NamedTemporaryFile(delete=False) as b:
        b.write(BODY)
        body_path = b.name
    # header goes through a file so the token never appears on a process command line
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".hdr") as h:
        h.write(f"Authorization: {auth}\nContent-Type: application/json\n")
        hdr_path = h.name
    try:
        r = subprocess.run([curl, "-sS", "--max-time", str(timeout), "-X", "POST", url, "-H", "@" + hdr_path,
                            "--data-binary", "@" + body_path, "-w", "\nHTTP %{http_code}"],
                           capture_output=True, timeout=timeout + 10)
    finally:
        os.unlink(body_path)
        os.unlink(hdr_path)
    return r.stdout.decode("utf-8", "replace").strip() or r.stderr.decode("utf-8", "replace").strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True, help="HEC collector URL ending in /services/collector (or /event)")
    ap.add_argument("--token", required=True)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    curl = find_curl()
    if not curl:
        sys.exit("curl not found")
    print(f"time:   {datetime.datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}")
    print(f"url:    {a.url}")
    print(f"token:  {mask(a.token, 6)}   body: {len(BODY)} bytes, not an event (nothing can be indexed)")
    if a.dry_run:
        return
    print("\n[1] with token:   " + post(curl, a.url, "Splunk " + a.token, a.timeout).replace("\n", "  "))
    print("[2] empty control: " + post(curl, a.url, "Splunk ", a.timeout).replace("\n", "  "))
    print("\nValid token = [1] is 400 'Invalid data format' while [2] is 401 'Invalid authorization'.")


if __name__ == "__main__":
    main()
