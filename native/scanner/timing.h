#pragma once

#include <chrono>
#include <string>

namespace redteam::scanner {

uint32_t measure_rtt(const std::string& ip);
std::string expand_cidr(const std::string& cidr, std::vector<std::string>& out);
std::string resolve_hostname(const std::string& ip);
bool is_host_up(const std::string& ip);
bool has_raw_socket_capability();
uint32_t get_local_ip();

} // namespace redteam::scanner