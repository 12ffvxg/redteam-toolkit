#include "os_fingerprint.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <vector>
#include <algorithm>

namespace redteam::scanner {

struct TcpOption {
    uint8_t kind;
    uint8_t length;
    uint8_t data[40];
};

std::string os_fingerprint(
    const std::string& ip,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    std::vector<int> scores = {0, 0, 0, 0, 0}; // Linux, Windows, BSD, macOS, Other

    for (int test = 0; test < 5 && !cancelled.load(); ++test) {
        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
        if (sock < 0) continue;

        int on = 1;
        setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));

        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        sockaddr_in dst_addr{};
        dst_addr.sin_family = AF_INET;
        inet_pton(AF_INET, ip.c_str(), &dst_addr.sin_addr);
        dst_addr.sin_port = htons(80);

        // Test 1: TTL analysis
        {
            struct TestPacket {
                struct iphdr ip;
                struct tcphdr tcp;
            } __attribute__((packed)) pkt{};

            pkt.ip.version = 4;
            pkt.ip.ihl = 5;
            pkt.ip.tos = 0;
            pkt.ip.tot_len = htons(sizeof(pkt));
            pkt.ip.id = htons(rand() & 0xFFFF);
            pkt.ip.frag_off = 0;
            pkt.ip.ttl = 64;
            pkt.ip.protocol = IPPROTO_TCP;
            pkt.ip.check = 0;
            pkt.ip.saddr = get_local_ip();
            pkt.ip.daddr = dst_addr.sin_addr.s_addr;

            pkt.tcp.source = htons(rand() % 16384 + 32768);
            pkt.tcp.dest = htons(80);
            pkt.tcp.seq = htonl(rand());
            pkt.tcp.ack_seq = 0;
            pkt.tcp.doff = 5;
            pkt.tcp.syn = 1;
            pkt.tcp.window = htons(65535);
            pkt.tcp.check = 0;
            pkt.tcp.urg_ptr = 0;

            pkt.ip.check = checksum(reinterpret_cast<uint16_t*>(&pkt.ip), sizeof(struct iphdr));
            pkt.tcp.check = tcp_checksum(&pkt.ip, &pkt.tcp, sizeof(struct tcphdr));

            sendto(sock, &pkt, sizeof(pkt), 0,
                   reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));

            uint8_t buffer[65536];
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(sock, &read_fds);

            timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;

            int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
            if (sel > 0 && FD_ISSET(sock, &read_fds)) {
                ssize_t recv_len = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);
                if (recv_len >= static_cast<ssize_t>(sizeof(struct iphdr))) {
                    struct iphdr* ip_hdr = reinterpret_cast<struct iphdr*>(buffer);
                    uint8_t ttl = ip_hdr->ttl;

                    if (ttl <= 64) scores[0] += 10;      // Linux
                    if (ttl >= 128) scores[1] += 10;     // Windows
                    if (ttl == 64 || ttl == 128) scores[2] += 5; // BSD
                    if (ttl == 64) scores[3] += 5;       // macOS
                }
            }
        }

        close(sock);
    }

    int max_idx = 0;
    for (int i = 1; i < 5; ++i) {
        if (scores[i] > scores[max_idx]) max_idx = i;
    }

    static const char* os_names[] = {"Linux", "Windows", "BSD", "macOS", "Unknown"};
    return os_names[max_idx];
}

} // namespace redteam::scanner