#ifndef TOSU_SEC_READER_H
#define TOSU_SEC_READER_H
#include "bootstrap.h"
#include "reader_ipc_linux.h"
#include "memory_sec_linux.h"
#include <array>
#include <chrono>
#include <cstddef>
#include <fstream>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sstream>
#include <vector>

namespace tosu_sec {

#if !defined(__x86_64__) || defined(__ILP32__)
#error This pkg recipe targets x86_64 Linux.
#endif

inline bool restrict_reader() {
  constexpr uint32_t deny = SECCOMP_RET_ERRNO | EPERM;
  constexpr uint32_t calls[] = {
      SYS_read, SYS_write, SYS_close, SYS_newfstatat, SYS_fstat, SYS_statx,
      SYS_getdents64, SYS_lseek, SYS_fcntl, SYS_brk, SYS_mmap, SYS_munmap,
      SYS_madvise, SYS_mremap, SYS_futex, SYS_clock_gettime, SYS_getrandom,
      SYS_poll, SYS_ppoll, SYS_pidfd_open, SYS_recvfrom, SYS_sendmsg,
      SYS_exit, SYS_exit_group, SYS_rt_sigreturn,
  };
  std::vector<sock_filter> code{
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 4),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[2])),
      BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND | (O_TMPFILE & ~O_DIRECTORY), 0, 1),
      BPF_STMT(BPF_RET | BPF_K, deny),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_process_vm_readv, 0, 19));
  for (uint32_t arg : {2u, 4u, 5u}) {
    const uint32_t offset = offsetof(seccomp_data, args) + arg * 8;
    code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset));
    code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arg == 5 ? 0u : 1u, 1, 0));
    code.push_back(BPF_STMT(BPF_RET | BPF_K, deny));
    code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset + 4));
    code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    code.push_back(BPF_STMT(BPF_RET | BPF_K, deny));
  }
  code.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  for (auto nr : calls) {
    code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
    code.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  }
  code.push_back(BPF_STMT(BPF_RET | BPF_K, deny));
  const sock_fprog p{static_cast<unsigned short>(code.size()), code.data()};
  return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) == 0;
}

struct Session { reader_ipc::TargetInfo info; int pidfd; };

inline bool live(int fd) {
  if (fd < 0) return false;
  pollfd p{fd, POLLIN, 0};
  return poll(&p, 1, 0) == 0;
}

inline bool same_uid(uint32_t pid, uid_t uid) {
  std::ifstream status("/proc/" + std::to_string(pid) + "/status");
  for (std::string s; std::getline(status, s);) {
    if (s.compare(0, 4, "Uid:") != 0) continue;
    std::istringstream fields(s.substr(4));
    uid_t a, b, c, d;
    return (fields >> a >> b >> c >> d) && a == uid && b == uid && c == uid && d == uid;
  }
  return false;
}

inline int run_reader(int fd) {
  using namespace reader_ipc;
  using Clock = std::chrono::steady_clock;
  const auto uid = getuid();
  if (!restrict_reader()) return 126;
  std::vector<Session> targets;
  auto last_scan = Clock::time_point::min();
  uint64_t generation = 0;
  std::array<uint8_t, chunk_size> data{};
  for (;;) {
    Request req{};
    ssize_t got;
    do { got = recv(fd, &req, sizeof(req), MSG_TRUNC); } while (got < 0 && errno == EINTR);
    if (got == 0) return 0;
    if (got != sizeof(req) || req.tag != magic) return 1;
    Response out{0, magic, unavailable};
    size_t bytes = 0;
    Snapshot snapshot{};
    uint8_t *reply_data = data.data();
    if (req.operation == list && !req.session && !req.address && !req.size && !req.reserved) {
      const auto now = Clock::now();
      if (last_scan == Clock::time_point::min() || now - last_scan >= std::chrono::milliseconds(250)) {
        last_scan = now;
        auto old = std::move(targets);
        targets.clear();
        for (const auto &p : memory::scan_processes()) {
          if (targets.size() == max_targets) break;
          if (p.name.find("osu!") == std::string::npos &&
              p.name.find("osulazer.exe") == std::string::npos) continue;
          auto previous = std::find_if(old.begin(), old.end(), [&](const Session &s) {
            return s.info.pid == p.pid && live(s.pidfd);
          });
          if (!same_uid(p.pid, uid)) continue;
          const int fd = previous == old.end()
              ? static_cast<int>(syscall(SYS_pidfd_open, p.pid, 0u))
              : previous->pidfd;
          if (fd < 0) continue;
          if (previous != old.end()) previous->pidfd = -1;
          if (!live(fd)) { close(fd); continue; }
          if (previous == old.end() && generation >= max_session) return 1;
          TargetInfo info{};
          info.session = previous == old.end() ? ++generation : previous->info.session;
          info.pid = p.pid;
          info.name_length = static_cast<uint32_t>(std::min(p.name.size(), name_size));
          std::copy_n(p.name.data(), info.name_length, info.name);
          targets.push_back({info, fd});
        }
        for (const auto &s : old) if (s.pidfd >= 0) close(s.pidfd);
      }
      for (const auto &s : targets)
        if (live(s.pidfd)) snapshot.targets[snapshot.count++] = s.info;
      out = {0, magic, ok};
      reply_data = reinterpret_cast<uint8_t *>(&snapshot);
      bytes = sizeof(snapshot);
    } else if (req.operation == reader_ipc::read && !req.reserved && req.size &&
               req.size <= chunk_size && req.address <= UINTPTR_MAX - (req.size - 1)) {
      for (const auto &s : targets) {
        if (s.info.session != req.session) continue;
        if (!live(s.pidfd) || !same_uid(s.info.pid, uid)) break;
        auto process = memory::open_process(s.info.pid);
        bool success = memory::read_buffer(process, req.address, req.size, data.data());
        memory::close_handle(process);
        if (success && live(s.pidfd) && same_uid(s.info.pid, uid)) {
          out = {s.info.session, magic, ok};
          bytes = req.size;
        }
        break;
      }
    }
    iovec iov[] = {{&out, sizeof(out)}, {reply_data, bytes}};
    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = bytes ? 2 : 1;
    ssize_t sent;
    do { sent = sendmsg(fd, &msg, MSG_NOSIGNAL); } while (sent < 0 && errno == EINTR);
    if (sent != static_cast<ssize_t>(sizeof(out) + bytes)) return 1;
  }
}
}
#endif
