#pragma once

#include "scanner.h"
#include <vector>
#include <string>
#include <atomic>

namespace redteam::scanner {

void banner_grab(
    const std::string& ip,
    std::vector<PortResult>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
);

} // namespace redteam::scanner