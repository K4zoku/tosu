# tosu-sec (Linux x86-64)

The stock Linux and Windows release commands are unchanged. The opt-in
build emits a single executable at `packages/tosu/dist/tosu-sec` and does
not overwrite the stock output.

Use the Node and pnpm versions specified in the root package.json. Install
the workspace dependencies, then pass a pkg-fetch Node 24 source tree with
the matching pkg patches applied and a Ninja Release build configured:

```sh
bash packages/tosu/native/linux/build-local.sh /path/to/pkg-node-source
```

If the patched Node base and both native modules are already built,
package with `TOSU_PKG_NODE_BASE=/absolute/path/to/node pnpm build:linux:sec`.
An absent or stock Node base is rejected.

The upstream updater is unchanged. Installing a stock update may replace
the sec executable and its file capability.

## Privilege boundary

Native startup forks before Node starts. Only the reader retains the file
capability; the application and dashboard run without capabilities. The
reader serves a private socketpair and runs under a syscall filter. It
discovers same-UID targets itself and accepts reads by session ID rather
than client-supplied PID. The stock addon is compiled from the original backend and ignores IPC
settings entirely. The sec addon has no direct-read or direct-scan fallback:
without a reader channel, dashboard startup still works but reads and
discovery are unavailable. Do not run it as root.

Process names are compatibility filters, not proof of executable identity.
Session IDs and pidfds track target lifetime; the syscall filter does not
authorize individual read addresses. This experimental build is not a
security boundary between apps owned by the same user.
