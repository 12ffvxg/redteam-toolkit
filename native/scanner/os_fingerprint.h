#pragma once

#include "scanner.h"
#include <string>
#include <atomic>

namespace redteam::scanner {

std::string os_fingerprint(
    const std::string& ip,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
);

} // namespace redteam::scanner