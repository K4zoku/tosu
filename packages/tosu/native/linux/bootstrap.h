#ifndef TOSU_SEC_BOOTSTRAP_LINUX_H
#define TOSU_SEC_BOOTSTRAP_LINUX_H

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

namespace tosu_sec {

using Role = int (*)(int, char **);
using Reader = int (*)(int);

[[noreturn]] inline void fail(const char *message) {
  std::fprintf(stderr, "tosu-sec: %s\n", message);
  std::_Exit(126);
}

inline bool caps(__user_cap_data_struct (&data)[2]) {
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  return syscall(SYS_capget, &header, data) == 0;
}

inline bool empty(const __user_cap_data_struct (&d)[2]) {
  return !(d[0].permitted | d[0].effective | d[0].inheritable |
           d[1].permitted | d[1].effective | d[1].inheritable);
}

inline bool reader_only(const __user_cap_data_struct (&d)[2]) {
  constexpr unsigned mask = 1u << CAP_SYS_PTRACE;
  return d[0].permitted == mask && d[0].effective == mask &&
         !(d[0].inheritable | d[1].permitted | d[1].effective | d[1].inheritable);
}

inline bool drop_caps() {
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct zero[2]{};
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L) ||
      syscall(SYS_capset, &header, zero) ||
      prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L)) return false;
  return caps(zero) && empty(zero) && prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) == 1;
}

inline int split(int argc, char **argv, Role app, Reader reader) {
  if (geteuid() == 0 || getuid() != geteuid() || getgid() != getegid())
    fail("refusing root or set-ID execution");
  if (unsetenv("TOSU_SEC_IPC_FD") != 0) fail("cannot clear inherited IPC setting");
  __user_cap_data_struct state[2]{};
  if (!caps(state)) fail("cannot inspect capabilities");
  if (!(state[0].effective | state[1].effective | state[0].permitted | state[1].permitted)) {
    if (!empty(state) && !drop_caps()) fail("cannot clear inherited capability bits");
    return app(argc, argv);
  }
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  state[0].inheritable = state[1].inheritable = 0;
  if (!reader_only(state) || prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L) ||
      syscall(SYS_capset, &header, state) || !caps(state) || !reader_only(state))
    fail("unexpected capabilities");

  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    fail("cannot create reader socketpair");
  const pid_t owner = getpid();
  const pid_t child = fork();
  if (child < 0) fail("cannot fork reader");
  if (!child) {
    close(pair[0]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0L, 0L, 0L) || getppid() != owner ||
        prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L))
      std::_Exit(126);
    std::_Exit(reader(pair[1]));
  }

  close(pair[1]);
  if (!drop_caps() || prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L))
    fail("cannot drop or verify application privileges");
  char fd[24];
  std::snprintf(fd, sizeof(fd), "%d", pair[0]);
  if (setenv("TOSU_SEC_IPC_FD", fd, 1)) fail("cannot set internal reader channel");
  const int result = app(argc, argv);
  (void)child;
  return result;
}

}
#endif
