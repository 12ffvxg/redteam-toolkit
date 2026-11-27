#pragma once

#include <cstdint>
#include <vector>
#include <string>
#include <functional>
#include <atomic>
#include <mutex>

namespace redteam::mitm {

struct MitmConfig {
    std::string interface;
    std::string target_ip;
    std::string gateway_ip;
    bool arp_spoof = true;
    bool dns_spoof = false;
    bool ssl_strip = false;
    bool cert_pinning_bypass = false;
    std::vector<std::string> dns_hosts;
    std::string dns_redirect_ip;
    uint32_t kill_date = 0;
};

struct PacketInfo {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    std::vector<uint8_t> payload;
    uint64_t timestamp;
};

using PacketCallback = std::function<void(const PacketInfo&)>;
using StatusCallback = std::function<void(const std::string&)>;
using CompleteCallback = std::function<void(bool)>;

class Mitm {
public:
    Mitm() = default;
    ~Mitm() = default;

    Mitm(const Mitm&) = delete;
    Mitm& operator=(const Mitm&) = delete;

    bool initialize(const MitmConfig& config);
    void start(PacketCallback packet_cb, StatusCallback status_cb, CompleteCallback complete);
    void stop();
    bool is_running() const;

private:
    MitmConfig config_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopped_{false};
    std::mutex mutex_;

    void arp_spoof_loop();
    void dns_spoof_loop();
    void ssl_strip_loop();
    void packet_forward_loop();
    void cert_pinning_bypass_loop();
    bool check_kill_date() const;
    uint32_t get_mac(const std::string& ip);
    void send_arp(const std::string& target_ip, uint32_t target_mac, const std::string& sender_ip, uint32_t sender_mac, bool is_request);
};

} // namespace redteam::mitm