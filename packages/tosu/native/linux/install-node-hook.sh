#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
node=${1:?pass source tree with the matching pkg-fetch patch applied}
m=$here/../../../tsprocess/lib
new=$node/src/tosu-sec/memory
mkdir -p "$new"
cp "$here/"{bootstrap,reader}.h "$new/"
cp "$m/logger.h" "$new/../"
cp "$m/memory/"{memory.h,memory_sec_linux.h,reader_ipc_linux.h} "$new/"
cp "$m/memory/memory_sec_linux.cc" "$new/memory_linux.cc"
python3 - "$node/src/node_main.cc" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = 'int main(int argc, char* argv[]) {\n  return reorder(argc, argv);\n}'
hook = '''#ifdef __linux__
#include "tosu-sec/memory/reader.h"
#include "tosu-sec/memory/memory_linux.cc"
[[gnu::used, gnu::retain]] static const char tosu_sec_pkg_marker[] = "TOSU_SEC_PKG_BASE_V1";
#endif

int main(int argc, char* argv[]) {
#ifdef __linux__
  return tosu_sec::split(argc, argv, reorder, tosu_sec::run_reader);
#else
  return reorder(argc, argv);
#endif
}'''
marker = '[[gnu::used, gnu::retain]] static const char tosu_sec_pkg_marker[] = "TOSU_SEC_PKG_BASE_V1";'
legacy = hook.replace('\n' + marker, '').replace(
    '  return tosu_sec::split',
    '  if (setenv("TOSU_SEC_PKG_BASE_V1", "1", 1)) return 126;\n  return tosu_sec::split',
)
if hook not in s:
    target = legacy if s.count(legacy) == 1 else needle
    if s.count(target) != 1:
        sys.exit('expected pkg-fetch UNIX main or the previous hook exactly once')
    p.write_text(s.replace(target, hook))
PY

manifest="$node/out/Release/obj/node.ninja"
if [[ -f "$manifest" ]]; then
  python3 - "$manifest" <<'PY_NINJA'
from pathlib import Path
import re
import sys
p = Path(sys.argv[1])
s = p.read_text()
out, n = re.subn(r'(?m)^(cflags_cc = [^\n]*)-std=gnu\+\+17(?= |$)',
                 r'\g<1>-std=gnu++20', s)
if n:
    p.write_text(out)
elif not re.search(r'(?m)^cflags_cc = [^\n]*-std=(?:gnu|c)\+\+20(?= |$)', s):
    sys.exit('unsupported Node main target C++ flags')
PY_NINJA
fi
