#include "mitm.h"
#include "arp_spoof.h"
#include "dns_spoof.h"
#include "ssl_strip.h"
#include "cert_pinning_bypass.h"
#include "packet_forward.h"
#include "tls_intercept.h"
#include "utils.h"

#include <thread>
#include <chrono>

namespace redteam::mitm {

bool Mitm::initialize(const MitmConfig& config) {
    if (running_.load()) return false;
    if (config.interface.empty()) return false;
    if (config.target_ip.empty()) return false;
    if (config.gateway_ip.empty()) return false;
    if (check_kill_date()) return false;

    config_ = config;
    running_.store(true);
    stopped_.store(false);
    return true;
}

void Mitm::start(PacketCallback packet_cb, StatusCallback status_cb, CompleteCallback complete) {
    if (!running_.load() || stopped_.load()) {
        if (complete) complete(false);
        return;
    }

    if (status_cb) status_cb("MITM starting...");

    std::vector<std::thread> workers;

    if (config_.arp_spoof) {
        workers.emplace_back([this, status_cb]() { arp_spoof_loop(); });
        if (status_cb) status_cb("ARP spoof started");
    }

    if (config_.dns_spoof) {
        workers.emplace_back([this, status_cb]() { dns_spoof_loop(); });
        if (status_cb) status_cb("DNS spoof started");
    }

    if (config_.ssl_strip) {
        workers.emplace_back([this, status_cb]() { ssl_strip_loop(); });
        if (status_cb) status_cb("SSL strip started");
    }

    if (config_.cert_pinning_bypass) {
        workers.emplace_back([this, status_cb]() { cert_pinning_bypass_loop(); });
        if (status_cb) status_cb("Cert pinning bypass started");
    }

    workers.emplace_back([this, packet_cb, status_cb]() { packet_forward_loop(); });
    if (status_cb) status_cb("Packet forward started");

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    running_.store(false);
    if (complete) complete(true);
}

void Mitm::stop() {
    stopped_.store(true);
}

bool Mitm::is_running() const {
    return running_.load();
}

void Mitm::arp_spoof_loop() {
    redteam::mitm::arp_spoof_loop(config_, stopped_);
}

void Mitm::dns_spoof_loop() {
    redteam::mitm::dns_spoof_loop(config_, stopped_);
}

void Mitm::ssl_strip_loop() {
    redteam::mitm::ssl_strip_loop(config_, stopped_);
}

void Mitm::cert_pinning_bypass_loop() {
    redteam::mitm::cert_pinning_bypass_loop(config_, stopped_);
}

void Mitm::packet_forward_loop() {
    redteam::mitm::packet_forward_loop(config_, stopped_);
}

bool Mitm::check_kill_date() const {
    if (config_.kill_date == 0) return false;
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    return now > static_cast<int64_t>(config_.kill_date);
}

uint32_t Mitm::get_mac(const std::string& ip) {
    return redteam::mitm::get_mac(ip, config_.interface);
}

void Mitm::send_arp(const std::string& target_ip, uint32_t target_mac,
                    const std::string& sender_ip, uint32_t sender_mac, bool is_request) {
    redteam::mitm::send_arp(target_ip, target_mac, sender_ip, sender_mac, is_request, config_.interface);
}

} // namespace redteam::mitm