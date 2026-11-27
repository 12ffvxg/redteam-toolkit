#include "timing.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <vector>
#include <chrono>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>

namespace redteam::scanner {

uint32_t measure_rtt(const std::string& ip) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) return 0;

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    sockaddr_in dst_addr{};
    dst_addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &dst_addr.sin_addr);

    struct icmphdr icmp{};
    icmp.type = ICMP_ECHO;
    icmp.code = 0;
    icmp.un.echo.id = getpid() & 0xFFFF;
    icmp.un.echo.sequence = 1;
    icmp.checksum = 0;
    icmp.checksum = checksum(reinterpret_cast<uint16_t*>(&icmp), sizeof(icmp));

    auto start = std::chrono::steady_clock::now();
    sendto(sock, &icmp, sizeof(icmp), 0,
           reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));

    uint8_t buffer[65536];
    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(sock, &read_fds);

    timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
    uint32_t rtt = 0;

    if (sel > 0 && FD_ISSET(sock, &read_fds)) {
        ssize_t recv_len = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);
        if (recv_len > 0) {
            auto end = std::chrono::steady_clock::now();
            rtt = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count()
            );
        }
    }

    close(sock);
    return rtt;
}

std::string expand_cidr(const std::string& cidr, std::vector<std::string>& out) {
    size_t slash = cidr.find('/');
    if (slash == std::string::npos) {
        out.push_back(cidr);
        return cidr;
    }

    std::string base = cidr.substr(0, slash);
    int prefix = std::stoi(cidr.substr(slash + 1));

    in_addr addr{};
    inet_pton(AF_INET, base.c_str(), &addr);

    uint32_t ip = ntohl(addr.s_addr);
    uint32_t mask = (prefix == 32) ? 0xFFFFFFFF : (0xFFFFFFFF << (32 - prefix));
    uint32_t network = ip & mask;
    uint32_t broadcast = network | ~mask;

    for (uint32_t i = network + 1; i < broadcast; ++i) {
        in_addr out_addr{};
        out_addr.s_addr = htonl(i);
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &out_addr, buf, INET_ADDRSTRLEN);
        out.push_back(buf);
    }

    return base;
}

std::vector<std::string> expand_cidr(const std::string& cidr) {
    std::vector<std::string> out;
    expand_cidr(cidr, out);
    return out;
}

std::string resolve_hostname(const std::string& ip) {
    in_addr addr{};
    inet_pton(AF_INET, ip.c_str(), &addr);

    char hostname[NI_MAXHOST];
    if (getnameinfo(reinterpret_cast<sockaddr*>(&addr), sizeof(addr),
                    hostname, NI_MAXHOST, nullptr, 0, NI_NAMEREQD) == 0) {
        return hostname;
    }
    return "";
}

bool is_host_up(const std::string& ip) {
    return measure_rtt(ip) > 0;
}

bool has_raw_socket_capability() {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock >= 0) {
        close(sock);
        return true;
    }
    return false;
}

uint32_t get_local_ip() {
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == -1) return 0;

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, "lo") == 0) continue;

        struct sockaddr_in* sa = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
        freeifaddrs(ifaddr);
        return sa->sin_addr.s_addr;
    }

    freeifaddrs(ifaddr);
    return 0;
}

} // namespace redteam::scanner