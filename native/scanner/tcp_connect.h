#pragma once

#include "scanner.h"
#include <vector>
#include <string>
#include <atomic>

namespace redteam::scanner {

std::vector<PortResult> tcp_connect_scan(
    const std::string& ip,
    const std::vector<uint16_t>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
);

} // namespace redteam::scanner