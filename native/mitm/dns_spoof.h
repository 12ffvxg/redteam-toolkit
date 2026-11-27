#pragma once

#include "mitm.h"
#include <atomic>

namespace redteam::mitm {

void dns_spoof_loop(const MitmConfig& config, const std::atomic<bool>& stopped);

} // namespace redteam::mitm