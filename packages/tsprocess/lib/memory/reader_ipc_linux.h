#ifndef TSPROCESS_READER_IPC_LINUX_H
#define TSPROCESS_READER_IPC_LINUX_H

#include <algorithm>
#include <array>
#include <vector>
#include <string>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <mutex>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace reader_ipc {

constexpr uint32_t magic = 0x32525354;
constexpr uint32_t chunk_size = 32768;
constexpr size_t max_targets = 64;
constexpr uint64_t max_session = (UINT64_C(1) << 21) - 1;
constexpr size_t name_size = 32;
constexpr char fd_env[] = "TOSU_SEC_IPC_FD";
enum : uint32_t { list = 1, read = 2 };
enum : uint32_t { ok = 0, unavailable = 1 };

struct Request {
  uint64_t session;
  uint64_t address;
  uint32_t tag;
  uint32_t operation;
  uint32_t size;
  uint32_t reserved;
};
struct Response {
  uint64_t session;
  uint32_t tag;
  uint32_t status;
};
struct TargetInfo {
  uint64_t session;
  uint32_t pid;
  uint32_t name_length;
  char name[name_size];
};
struct Snapshot {
  uint32_t count;
  uint32_t reserved;
  std::array<TargetInfo, max_targets> targets;
};
static_assert(sizeof(TargetInfo) == 48 && sizeof(Snapshot) == 3080);
static_assert(sizeof(Request) == 32 && sizeof(Response) == 16);

class Client {
  int fd_ = -1;
  std::mutex lock_;
  Snapshot snapshot_{};

  bool fatal() {
    snapshot_ = {};
    if (fd_ >= 0) {
      close(fd_);
      fd_ = -1;
    }
    return false;
  }

  bool exchange(const Request &request, Response &reply, uint8_t *out, uint32_t size) {
    ssize_t sent;
    do {
      sent = send(fd_, &request, sizeof(request), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent != sizeof(request)) return fatal();

    iovec vec[] = {{&reply, sizeof(reply)}, {out, size}};
    msghdr msg{};
    msg.msg_iov = vec;
    msg.msg_iovlen = size ? 2 : 1;
    ssize_t got;
    do {
      got = recvmsg(fd_, &msg, 0);
    } while (got < 0 && errno == EINTR);
    if (got < static_cast<ssize_t>(sizeof(reply)) || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        reply.tag != magic || reply.status > unavailable)
      return fatal();
    if (reply.status != ok) {
      if (got != sizeof(reply) || reply.session != 0) return fatal();
      return false;
    }
    if (got != static_cast<ssize_t>(sizeof(reply) + size)) return fatal();
    return true;
  }

 public:
  Client() {
    const char *value = std::getenv(fd_env);
    if (!value) return;
    const std::string_view s(value);
    int candidate = -1;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), candidate);
    if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || candidate < 3) return;
    int domain, type;
    sockaddr_storage peer{};
    socklen_t n = sizeof(type);
    if (getsockopt(candidate, SOL_SOCKET, SO_TYPE, &type, &n) || type != SOCK_SEQPACKET) return;
    n = sizeof(domain);
    if (getsockopt(candidate, SOL_SOCKET, SO_DOMAIN, &domain, &n) || domain != AF_UNIX) return;
    n = sizeof(peer);
    if (getpeername(candidate, reinterpret_cast<sockaddr *>(&peer), &n)) return;
    const timeval timeout{1, 0};
    if (fcntl(candidate, F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return;
    fd_ = candidate;
  }
  ~Client() { if (fd_ >= 0) close(fd_); }

  std::vector<uint32_t> find(const std::vector<std::string> &names) {
    std::lock_guard<std::mutex> guard(lock_);
    if (fd_ < 0) return {};
    Snapshot next{};
    Response reply{};
    if (!exchange({0, 0, magic, list, 0, 0}, reply,
                  reinterpret_cast<uint8_t *>(&next), sizeof(next))) {
      snapshot_ = {};
      return {};
    }
    if (reply.session || next.reserved || next.count > max_targets) {
      fatal();
      return {};
    }
    std::vector<uint32_t> ids;
    for (uint32_t i = 0; i < next.count; ++i) {
      const auto &t = next.targets[i];
      if (!t.pid || !t.session || t.session > max_session ||
          !t.name_length || t.name_length > name_size) {
        fatal();
        return {};
      }
      for (const auto &name : names)
        if (std::string_view(t.name, t.name_length).find(name) != std::string_view::npos)
          ids.push_back(t.pid);
    }
    snapshot_ = next;
    return ids;
  }

  uint64_t session_for(uint32_t pid) {
    std::lock_guard<std::mutex> guard(lock_);
    for (uint32_t i = 0; i < snapshot_.count; ++i) {
      if (snapshot_.targets[i].pid == pid) return snapshot_.targets[i].session;
    }
    return 0;
  }

  bool read_buffer(uint64_t session, uintptr_t address, size_t size, uint8_t *out) {
    std::lock_guard<std::mutex> guard(lock_);
    if (fd_ < 0 || !session || session > max_session ||
        (size && (!out || size - 1 > UINTPTR_MAX - address))) return false;
    Response reply{};
    for (size_t off = 0; off < size;) {
      const auto n = static_cast<uint32_t>(std::min<size_t>(size - off, chunk_size));
      if (!exchange({session, address + off, magic, read, n, 0}, reply, out + off, n)) return false;
      if (reply.session != session) return fatal();
      off += n;
    }
    return true;
  }
};

}
#endif
