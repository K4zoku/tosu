#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
cache=$repo/.cache/build
node_src=$(realpath -- "${1:?usage: build-local.sh /path/to/configured/pkg-node-source}")
base=$node_src/out/Release/node
export CCACHE_DIR="$cache/ccache"
mkdir -p "$cache/logs"
exec 8>"$cache/build.lock"
flock -n 8 || { echo "Another local build holds $cache/build.lock" >&2; exit 1; }
trap 'r=$?; if (( r != 0 )); then echo "failed:$r" > "$cache/status"; fi' EXIT
echo native-node > "$cache/status"
bash "$here/install-node-hook.sh" "$node_src"
nice -n 10 ninja -C "$node_src/out/Release" -j"${TOSU_NODE_JOBS:-8}" node > "$cache/logs/native-node.log" 2>&1
LC_ALL=C grep -aqF TOSU_SEC_PKG_BASE_V1 "$base"
echo native-addon > "$cache/status"
cd "$repo/packages/tsprocess"
pnpm exec node-gyp rebuild --nodedir="$node_src" --devdir "$cache/node-gyp"
pnpm exec node-gyp rebuild --directory native-sec --nodedir="$node_src" --devdir "$cache/node-gyp"
pnpm run build
cd "$repo"
pnpm --filter @tosu/server run prepare
echo packaging > "$cache/status"
export TOSU_PKG_NODE_BASE="$base"
pnpm run build:linux:sec
file "$repo/packages/tosu/dist/tosu-sec"
LC_ALL=C grep -aqF TOSU_SEC_PKG_BASE_V1 "$repo/packages/tosu/dist/tosu-sec"
echo packaged > "$cache/status"
