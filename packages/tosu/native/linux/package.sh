#!/usr/bin/env bash
set -euo pipefail
base=${TOSU_PKG_NODE_BASE:?set TOSU_PKG_NODE_BASE to the patched Node executable}
base=$(realpath -- "$base")
if [[ ! -x "$base" ]] || ! LC_ALL=C grep -aqF TOSU_SEC_PKG_BASE_V1 "$base"; then
  echo 'Build the tosu-sec Node base first; refusing to package with stock Node.' >&2
  exit 1
fi
stock=../tsprocess/dist/lib/tsprocess.node
secure=../tsprocess/native-sec/build/Release/tsprocess_sec.node
if [[ ! -f "$stock" || ! -f "$secure" ]] ||
   LC_ALL=C grep -aqF TOSU_SEC_IPC_FD "$stock" ||
   ! LC_ALL=C grep -aqF TOSU_SEC_IPC_FD "$secure"; then
  echo 'Build both the stock and the separate IPC addon first.' >&2
  exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/tosu-sec-pkg.XXXXXX")
out=$(mktemp dist/.tosu-sec.XXXXXX)
out=$(realpath -- "$out")
trap 'rm -rf -- "$stage"; rm -f -- "$out"' EXIT
cp package.json pkg.linux.json "$stage/"
cp -R dist "$stage/"
matches=()
while IFS= read -r -d '' file; do
  if cmp -s "$stock" "$file" && grep -aFq -- "${file##*/}" dist/index.js; then
    matches+=("$file")
  else
    rm -f -- "$file"
  fi
done < <(find "$stage/dist" -maxdepth 1 -name 'tsprocess*.node' -type f -print0)
if (( ${#matches[@]} != 1 )); then
  echo 'Expected exactly one stock native addon referenced by the JS bundle.' >&2
  exit 1
fi
install -m 755 "$secure" "${matches[0]}"
find "$stage/dist" -maxdepth 1 -type f \( -name tosu -o -name tosu-sec -o -name 'tosu.exe' -o -name '.tosu-sec.*' \) -delete
pkg=$(command -v pkg)
pkg=$(realpath -- "$pkg")
(
  cd "$stage"
  PKG_NODE_PATH="$base" "$pkg" --output "$out" --config pkg.linux.json --compress Zstd dist/index.js
)
LC_ALL=C grep -aqF TOSU_SEC_PKG_BASE_V1 "$out"
mv -f -- "$out" dist/tosu-sec
