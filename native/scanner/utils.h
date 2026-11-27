#pragma once

#include <cstdint>
#include <string>

namespace redteam::scanner {

uint16_t checksum(uint16_t* buf, int len);
uint16_t tcp_checksum(const struct iphdr* ip, const struct tcphdr* tcp, int tcp_len);
std::string get_service_name(uint16_t port);

} // namespace redteam::scanner