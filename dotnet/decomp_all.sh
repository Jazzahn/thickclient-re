#!/bin/bash
# Bulk-decompile .NET assemblies into one C# project per assembly, with skip/resume.
#
# Usage: decomp_all.sh <app dir> <out dir> [assembly-name-regex]
#   decomp_all.sh "C:/Program Files/SomeApp" ~/eng/decomp            # every managed *.dll / *.exe
#   decomp_all.sh "C:/Program Files/SomeApp" ~/eng/decomp '^Vendor\.' # only names matching the regex
#
# Requires ilspycmd (dotnet tool install -g ilspycmd). Native binaries fail fast and are logged.
# Re-running skips assemblies that already have .cs output. Per-assembly log: <out>/<name>.log
set -u
APP="${1:?app dir}"; OUT="${2:?out dir}"; FILTER="${3:-.}"
ILSPY="${ILSPYCMD:-$HOME/.dotnet/tools/ilspycmd}"
TIMEOUT="${DECOMP_TIMEOUT:-900}"
mkdir -p "$OUT"
ok=0; skip=0; fail=0
for f in "$APP"/*.dll "$APP"/*.exe; do
  [ -e "$f" ] || continue
  b=$(basename "$f"); d="${b%.*}"
  echo "$d" | grep -Eq "$FILTER" || continue
  if [ -d "$OUT/$d" ] && [ -n "$(find "$OUT/$d" -name '*.cs' -print -quit 2>/dev/null)" ]; then skip=$((skip+1)); continue; fi
  timeout "$TIMEOUT" "$ILSPY" -p -o "$OUT/$d" -r "$APP" "$f" > "$OUT/$d.log" 2>&1
  rc=$?; n=$(find "$OUT/$d" -name '*.cs' 2>/dev/null | wc -l)
  if [ "$rc" -eq 0 ] && [ "$n" -gt 0 ]; then ok=$((ok+1)); echo "ok   $d ($n files)"; else fail=$((fail+1)); echo "fail $d rc=$rc"; fi
done
echo "done: ok=$ok skipped=$skip failed=$fail -> $OUT"
