"""Localhost listener that records WHICH cookies a client sends -- names, value lengths and first 4 characters only.

Use it to test cookie-scope decisions in thick clients (e.g. a client that attaches session cookies to any URL that
merely *contains* the company domain). Point one client endpoint at this listener through a config override, once
WITH the marker string in the URL and once WITHOUT it (control run). Different cookie counts between the two runs
prove the scope decision.

Accepts HTTP or websocket-upgrade requests, logs one block per connection, then answers 403 so the client never gets
a working session. Binds to 127.0.0.1 only; makes no outbound connections. Cookie values are never written in full.

TLS: a throwaway self-signed certificate is generated (requires `cryptography`). Only clients that accept untrusted
certificates (itself a finding) will connect over TLS; otherwise use --plain with an http:// or ws:// URL.

Usage:
  python -I cookie_scope_listener.py --port 8443 --logdir C:/RTCookieTest            (TLS, for https:// / wss://)
  python -I cookie_scope_listener.py --port 8080 --plain --logdir C:/RTCookieTest    (no TLS)
Marker example (run A):  wss://127.0.0.1:8443/?x=.example.com&y=www.example.com
Control (run B):         wss://127.0.0.1:8443/
Cleanup: delete the log directory (it holds the throwaway key) and revert the client config override.
"""
import argparse
import datetime
import os
import socket
import ssl
import sys
import threading

lock = threading.Lock()
LOG = None


def make_cert(cert, key):
    if os.path.exists(cert) and os.path.exists(key):
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "red-team-cookie-listener.invalid")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=2)).sign(k, hashes.SHA256()))
    open(key, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    open(cert, "wb").write(c.public_bytes(serialization.Encoding.PEM))


def summarize_cookies(value):
    out = []
    for part in value.split(";"):
        part = part.strip()
        if part:
            n, _, v = part.partition("=")
            out.append(f"{n.strip()}(len={len(v)},starts={v[:4]!r})")
    return out


def log(text):
    with lock:
        print(text, flush=True)
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def handle(conn, peer, tls):
    try:
        conn.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace").split("\r\n")
        hdr = {}
        for h in head[1:]:
            k, _, v = h.partition(":")
            hdr.setdefault(k.strip().lower(), v.strip())
        cookies = summarize_cookies(hdr.get("cookie", ""))
        ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        lines = [f"{ts} | peer={peer[0]}:{peer[1]} | tls={tls} | {head[0] if head else ''}",
                 f"    Host: {hdr.get('host', '')} | Upgrade: {hdr.get('upgrade', '')} | User-Agent: {hdr.get('user-agent', '')[:80]}",
                 f"    Cookie header present: {'cookie' in hdr} | cookie count: {len(cookies)}"]
        lines += [f"      - {c}" for c in cookies]
        log("\n".join(lines))  # one block per connection so parallel sockets don't interleave
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except Exception as e:
        log(f"    error handling {peer}: {type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    global LOG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--plain", action="store_true", help="no TLS")
    ap.add_argument("--logdir", required=True, help="dedicated test folder (holds the log and throwaway key)")
    a = ap.parse_args()
    os.makedirs(a.logdir, exist_ok=True)
    LOG = os.path.join(a.logdir, "cookie-listener.log")
    ctx = None
    if not a.plain:
        cert, key = os.path.join(a.logdir, "listener-cert.pem"), os.path.join(a.logdir, "listener-key.pem")
        make_cert(cert, key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", a.port))
    s.listen(16)
    log(f"=== listener start {datetime.datetime.now().astimezone().isoformat(timespec='seconds')} 127.0.0.1:{a.port} "
        f"tls={not a.plain} (cookie values masked: name, length, first 4 chars only)")
    while True:
        conn, peer = s.accept()
        if ctx:
            try:
                conn = ctx.wrap_socket(conn, server_side=True)
            except Exception as e:
                log(f"    TLS handshake failed from {peer}: {e}")
                conn.close()
                continue
        threading.Thread(target=handle, args=(conn, peer, not a.plain), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("=== listener stopped")
        sys.exit(0)
