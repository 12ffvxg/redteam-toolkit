#pragma once

#include "mitm.h"
#include <atomic>

namespace redteam::mitm {

void packet_forward_loop(const MitmConfig& config, const std::atomic<bool>& stopped);

} // namespace redteam::mitm