#pragma once

#include <cstdint>
#include <vector>
#include <string>
#include <functional>
#include <atomic>
#include <mutex>

namespace redteam::scanner {

struct PortResult {
    uint16_t port;
    bool open;
    std::string service;
    std::string banner;
    std::string version;
};

struct HostResult {
    std::string ip;
    std::string hostname;
    bool up;
    std::vector<PortResult> ports;
    std::string os_guess;
    uint32_t rtt_ms;
};

struct ScanConfig {
    std::string target_cidr;
    std::vector<uint16_t> ports;
    uint32_t timeout_ms = 2000;
    uint32_t max_concurrent = 100;
    bool syn_scan = false;
    bool udp_scan = false;
    bool service_detect = true;
    bool os_fingerprint = false;
    bool banner_grab = true;
    uint32_t kill_date = 0;
};

using ProgressCallback = std::function<void(float, const std::string&)>;
using HostCallback = std::function<void(const HostResult&)>;
using CompleteCallback = std::function<void(const std::vector<HostResult>&)>;

class Scanner {
public:
    Scanner() = default;
    ~Scanner() = default;

    Scanner(const Scanner&) = delete;
    Scanner& operator=(const Scanner&) = delete;

    bool initialize(const ScanConfig& config);
    void scan(ProgressCallback progress, HostCallback host_found, CompleteCallback complete);
    void cancel();
    bool is_running() const;

private:
    ScanConfig config_;
    std::atomic<bool> running_{false};
    std::atomic<bool> cancelled_{false};
    std::mutex results_mutex_;
    std::vector<HostResult> results_;

    void scan_host(const std::string& ip, ProgressCallback progress, HostCallback host_found);
    std::vector<PortResult> tcp_connect_scan(const std::string& ip);
    std::vector<PortResult> syn_scan(const std::string& ip);
    std::vector<PortResult> udp_scan(const std::string& ip);
    void service_detect(const std::string& ip, std::vector<PortResult>& ports);
    void banner_grab(const std::string& ip, std::vector<PortResult>& ports);
    std::string os_fingerprint(const std::string& ip);
    bool check_kill_date() const;
};

} // namespace redteam::scanner