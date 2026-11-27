#pragma once

#include "mitm.h"
#include <atomic>

namespace redteam::mitm {

void cert_pinning_bypass_loop(const MitmConfig& config, const std::atomic<bool>& stopped);

} // namespace redteam::mitm