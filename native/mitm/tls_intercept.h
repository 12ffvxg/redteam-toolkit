#pragma once

#include "mitm.h"
#include <atomic>

namespace redteam::mitm {

void tls_intercept_loop(const MitmConfig& config, const std::atomic<bool>& stopped);

} // namespace redteam::mitm