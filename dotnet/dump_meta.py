"""Dump .NET metadata strings from assemblies WITHOUT decompiling.

For each managed DLL/EXE writes two files into <outdir>:
  <name>.us.txt     the #US heap: every string literal in the code (URLs, keys, env var names, SQL, messages)
  <name>.names.txt  the #Strings heap: type, method, field and member names (what APIs the assembly uses)
Native binaries are reported and skipped. Read-only on the inputs.

This is the cheapest first pass on a .NET target: grep the output (or run sink_grep.py on it) to decide which
assemblies are worth decompiling.

Usage:
  python -I dump_meta.py <outdir> <file-or-dir> [more files/dirs ...]
  python -I dump_meta.py out/ "C:/Program Files/SomeApp"        (all *.dll / *.exe in the folder, not recursive)
Requires: pefile  (pip install pefile)
"""
import os
import struct
import sys

import pefile


def heaps(path):
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    if d.VirtualAddress == 0:
        return None  # native
    cli = pe.get_data(d.VirtualAddress, 72)
    mrva, msz = struct.unpack_from("<II", cli, 8)
    md = pe.get_data(mrva, msz)
    vlen = struct.unpack_from("<I", md, 12)[0]
    off = 16 + vlen
    nstreams = struct.unpack_from("<H", md, off + 2)[0]
    off += 4
    out = {}
    for _ in range(nstreams):
        so, ss = struct.unpack_from("<II", md, off)
        off += 8
        e = md.index(b"\0", off)
        name = md[off:e].decode()
        off = (e + 4) & ~3
        out[name] = md[so:so + ss]
    return out


def us_strings(h):
    i, res = 1, []
    while i < len(h):
        b = h[i]
        if b & 0x80 == 0:
            n, i = b, i + 1
        elif b & 0xC0 == 0x80:
            n, i = ((b & 0x3F) << 8) | h[i + 1], i + 2
        else:
            n, i = ((b & 0x1F) << 24) | (h[i + 1] << 16) | (h[i + 2] << 8) | h[i + 3], i + 4
        if n == 0:
            continue
        res.append(h[i:i + n - 1].decode("utf-16le", "replace"))
        i += n
    return res


def str_heap(h):
    return [s.decode("utf-8", "replace") for s in h.split(b"\0") if s]


def targets(args):
    for a in args:
        if os.path.isdir(a):
            for f in sorted(os.listdir(a)):
                if f.lower().endswith((".dll", ".exe")):
                    yield os.path.join(a, f)
        else:
            yield a


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    managed = native = errors = 0
    for p in targets(sys.argv[2:]):
        n = os.path.basename(p)
        try:
            hs = heaps(p)
        except Exception as e:
            print("ERR", n, e)
            errors += 1
            continue
        if not hs:
            native += 1
            continue
        managed += 1
        with open(os.path.join(outdir, n + ".us.txt"), "w", encoding="utf-8") as f:
            for s in us_strings(hs.get("#US", b"")):
                f.write(s.replace("\r", " ") + "\n")
        with open(os.path.join(outdir, n + ".names.txt"), "w", encoding="utf-8") as f:
            for s in str_heap(hs.get("#Strings", b"")):
                f.write(s + "\n")
    print(f"managed: {managed}  native (skipped): {native}  errors: {errors}  -> {outdir}")


if __name__ == "__main__":
    main()
