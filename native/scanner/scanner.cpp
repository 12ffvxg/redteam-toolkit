#include "scanner.h"
#include "tcp_connect.h"
#include "syn_scan.h"
#include "udp_scan.h"
#include "service_detect.h"
#include "banner_grab.h"
#include "os_fingerprint.h"
#include "timing.h"
#include "utils.h"

#include <thread>
#include <vector>
#include <algorithm>
#include <sstream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

namespace redteam::scanner {

bool Scanner::initialize(const ScanConfig& config) {
    if (running_.load()) return false;
    if (config.target_cidr.empty()) return false;
    if (config.ports.empty()) return false;
    if (check_kill_date()) return false;

    config_ = config;
    running_.store(true);
    cancelled_.store(false);
    results_.clear();
    return true;
}

void Scanner::scan(ProgressCallback progress, HostCallback host_found, CompleteCallback complete) {
    if (!running_.load() || cancelled_.load()) {
        if (complete) complete(results_);
        return;
    }

    std::vector<std::string> targets = expand_cidr(config_.target_cidr);
    if (targets.empty()) {
        running_.store(false);
        if (complete) complete(results_);
        return;
    }

    size_t total = targets.size();
    size_t completed = 0;

    std::vector<std::thread> workers;
    std::mutex progress_mutex;

    auto worker = [&](size_t start_idx, size_t end_idx) {
        for (size_t i = start_idx; i < end_idx && !cancelled_.load(); ++i) {
            scan_host(targets[i], progress, host_found);
            {
                std::lock_guard<std::mutex> lock(progress_mutex);
                ++completed;
                if (progress) {
                    float pct = static_cast<float>(completed) / static_cast<float>(total) * 100.0f;
                    progress(pct, targets[i]);
                }
            }
        }
    };

    size_t num_threads = std::min<size_t>(config_.max_concurrent, std::thread::hardware_concurrency());
    if (num_threads == 0) num_threads = 4;
    size_t per_thread = (total + num_threads - 1) / num_threads;

    for (size_t t = 0; t < num_threads; ++t) {
        size_t start = t * per_thread;
        size_t end = std::min(start + per_thread, total);
        if (start < end) {
            workers.emplace_back(worker, start, end);
        }
    }

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    running_.store(false);
    if (complete) complete(results_);
}

void Scanner::cancel() {
    cancelled_.store(true);
}

bool Scanner::is_running() const {
    return running_.load();
}

void Scanner::scan_host(const std::string& ip, ProgressCallback progress, HostCallback host_found) {
    if (cancelled_.load()) return;

    HostResult result;
    result.ip = ip;
    result.hostname = resolve_hostname(ip);
    result.up = is_host_up(ip);

    if (!result.up) {
        std::lock_guard<std::mutex> lock(results_mutex_);
        results_.push_back(result);
        if (host_found) host_found(result);
        return;
    }

    if (config_.syn_scan && has_raw_socket_capability()) {
        result.ports = syn_scan(ip);
    } else {
        result.ports = tcp_connect_scan(ip);
    }

    if (config_.udp_scan) {
        auto udp_ports = udp_scan(ip);
        result.ports.insert(result.ports.end(), udp_ports.begin(), udp_ports.end());
    }

    if (config_.service_detect) {
        service_detect(ip, result.ports);
    }

    if (config_.banner_grab) {
        banner_grab(ip, result.ports);
    }

    if (config_.os_fingerprint) {
        result.os_guess = os_fingerprint(ip);
    }

    result.rtt_ms = measure_rtt(ip);

    {
        std::lock_guard<std::mutex> lock(results_mutex_);
        results_.push_back(result);
    }

    if (host_found) host_found(result);
}

std::vector<PortResult> Scanner::tcp_connect_scan(const std::string& ip) {
    return redteam::scanner::tcp_connect_scan(ip, config_.ports, config_.timeout_ms, cancelled_);
}

std::vector<PortResult> Scanner::syn_scan(const std::string& ip) {
    return redteam::scanner::syn_scan(ip, config_.ports, config_.timeout_ms, cancelled_);
}

std::vector<PortResult> Scanner::udp_scan(const std::string& ip) {
    return redteam::scanner::udp_scan(ip, config_.ports, config_.timeout_ms, cancelled_);
}

void Scanner::service_detect(const std::string& ip, std::vector<PortResult>& ports) {
    redteam::scanner::service_detect(ip, ports, config_.timeout_ms, cancelled_);
}

void Scanner::banner_grab(const std::string& ip, std::vector<PortResult>& ports) {
    redteam::scanner::banner_grab(ip, ports, config_.timeout_ms, cancelled_);
}

std::string Scanner::os_fingerprint(const std::string& ip) {
    return redteam::scanner::os_fingerprint(ip, config_.timeout_ms, cancelled_);
}

bool Scanner::check_kill_date() const {
    if (config_.kill_date == 0) return false;
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    return now > static_cast<int64_t>(config_.kill_date);
}

} // namespace redteam::scanner