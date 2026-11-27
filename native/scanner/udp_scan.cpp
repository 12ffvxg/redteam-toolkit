#include "udp_scan.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <cstring>

namespace redteam::scanner {

std::vector<PortResult> udp_scan(
    const std::string& ip,
    const std::vector<uint16_t>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    std::vector<PortResult> results;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return results;

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    sockaddr_in dst_addr{};
    dst_addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &dst_addr.sin_addr);

    for (uint16_t port : ports) {
        if (cancelled.load()) break;

        dst_addr.sin_port = htons(port);

        const char* probe = get_udp_probe(port);
        size_t probe_len = probe ? strlen(probe) : 0;

        sendto(sock, probe, probe_len, 0,
               reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));

        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);

        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
        if (sel > 0 && FD_ISSET(sock, &read_fds)) {
            uint8_t buffer[65536];
            sockaddr_in from{};
            socklen_t from_len = sizeof(from);
            ssize_t recv_len = recvfrom(sock, buffer, sizeof(buffer), 0,
                                        reinterpret_cast<sockaddr*>(&from), &from_len);
            if (recv_len > 0) {
                PortResult pr;
                pr.port = port;
                pr.open = true;
                pr.service = get_service_name(port);
                if (recv_len > 0) {
                    pr.banner = std::string(reinterpret_cast<char*>(buffer), std::min<size_t>(recv_len, 256));
                }
                results.push_back(pr);
            }
        } else {
            PortResult pr;
            pr.port = port;
            pr.open = false;
            pr.service = get_service_name(port);
            results.push_back(pr);
        }
    }

    close(sock);
    return results;
}

const char* get_udp_probe(uint16_t port) {
    switch (port) {
        case 53: return "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07\x65\x78\x61\x6d\x70\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01";
        case 67: case 68: return "\x01\x01\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x63\x82\x53\x63";
        case 123: return "\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        case 161: return "\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00";
        case 500: case 4500: return "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        default: return "";
    }
}

} // namespace redteam::scanner