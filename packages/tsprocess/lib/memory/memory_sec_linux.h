#pragma once
#include "memory.h"

namespace memory {
struct NamedProcess { uint32_t pid; std::string name; };
std::vector<NamedProcess> scan_processes();
}
