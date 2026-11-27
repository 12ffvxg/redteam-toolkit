#include "syn_scan.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <cstring>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>

namespace redteam::scanner {

struct SynPacket {
    struct iphdr ip;
    struct tcphdr tcp;
    uint8_t options[4];
} __attribute__((packed));

uint16_t checksum(uint16_t* buf, int len) {
    uint32_t sum = 0;
    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }
    if (len == 1) sum += *reinterpret_cast<uint8_t*>(buf);
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return ~sum;
}

uint16_t tcp_checksum(const struct iphdr* ip, const struct tcphdr* tcp, int tcp_len) {
    struct pseudo_header {
        uint32_t src_addr;
        uint32_t dst_addr;
        uint8_t zero;
        uint8_t protocol;
        uint16_t tcp_len;
    } psh;

    psh.src_addr = ip->saddr;
    psh.dst_addr = ip->daddr;
    psh.zero = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_len = htons(tcp_len);

    uint32_t sum = 0;
    uint16_t* ptr = reinterpret_cast<uint16_t*>(&psh);
    for (int i = 0; i < sizeof(psh) / 2; ++i) sum += ptr[i];

    ptr = const_cast<uint16_t*>(reinterpret_cast<const uint16_t*>(tcp));
    for (int i = 0; i < tcp_len / 2; ++i) sum += ptr[i];
    if (tcp_len % 2) sum += *reinterpret_cast<const uint8_t*>(ptr + tcp_len / 2);

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return ~sum;
}

std::vector<PortResult> syn_scan(
    const std::string& ip,
    const std::vector<uint16_t>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    std::vector<PortResult> results;

    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) return results;

    int on = 1;
    setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    sockaddr_in src_addr{};
    src_addr.sin_family = AF_INET;
    src_addr.sin_addr.s_addr = get_local_ip();
    src_addr.sin_port = htons(0);

    sockaddr_in dst_addr{};
    dst_addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &dst_addr.sin_addr);

    std::vector<SynPacket> sent_packets;
    sent_packets.reserve(ports.size());

    for (uint16_t port : ports) {
        if (cancelled.load()) break;

        SynPacket pkt{};
        pkt.ip.version = 4;
        pkt.ip.ihl = 5;
        pkt.ip.tos = 0;
        pkt.ip.tot_len = htons(sizeof(SynPacket));
        pkt.ip.id = htons(rand() & 0xFFFF);
        pkt.ip.frag_off = 0;
        pkt.ip.ttl = 64;
        pkt.ip.protocol = IPPROTO_TCP;
        pkt.ip.check = 0;
        pkt.ip.saddr = src_addr.sin_addr.s_addr;
        pkt.ip.daddr = dst_addr.sin_addr.s_addr;

        pkt.tcp.source = htons(rand() % 16384 + 32768);
        pkt.tcp.dest = htons(port);
        pkt.tcp.seq = htonl(rand());
        pkt.tcp.ack_seq = 0;
        pkt.tcp.doff = 6;
        pkt.tcp.syn = 1;
        pkt.tcp.window = htons(65535);
        pkt.tcp.check = 0;
        pkt.tcp.urg_ptr = 0;
        pkt.options[0] = 2;
        pkt.options[1] = 4;
        pkt.options[2] = 0x05;
        pkt.options[3] = 0xB4;

        pkt.ip.check = checksum(reinterpret_cast<uint16_t*>(&pkt.ip), sizeof(struct iphdr));
        pkt.tcp.check = tcp_checksum(&pkt.ip, &pkt.tcp, sizeof(struct tcphdr) + 4);

        sendto(sock, &pkt, sizeof(pkt), 0,
               reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));

        sent_packets.push_back(pkt);
    }

    uint8_t buffer[65536];
    auto start = std::chrono::steady_clock::now();

    while (true) {
        if (cancelled.load()) break;
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start
        ).count();
        if (elapsed >= static_cast<int64_t>(timeout_ms)) break;

        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);

        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 10000;

        int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        ssize_t recv_len = recvfrom(sock, buffer, sizeof(buffer), 0,
                                    reinterpret_cast<sockaddr*>(&from), &from_len);
        if (recv_len < static_cast<ssize_t>(sizeof(struct iphdr) + sizeof(struct tcphdr))) continue;

        struct iphdr* ip_hdr = reinterpret_cast<struct iphdr*>(buffer);
        if (ip_hdr->protocol != IPPROTO_TCP) continue;

        struct tcphdr* tcp_hdr = reinterpret_cast<struct tcphdr*>(buffer + ip_hdr->ihl * 4);
        if (!(tcp_hdr->syn && tcp_hdr->ack) && !(tcp_hdr->rst)) continue;

        uint16_t sport = ntohs(tcp_hdr->source);
        uint16_t dport = ntohs(tcp_hdr->dest);

        for (auto& sent : sent_packets) {
            if (ntohs(sent.tcp.source) == dport && ntohs(sent.tcp.dest) == sport) {
                PortResult pr;
                pr.port = sport;
                pr.open = (tcp_hdr->syn && tcp_hdr->ack);
                pr.service = get_service_name(sport);
                results.push_back(pr);
                break;
            }
        }
    }

    close(sock);
    return results;
}

} // namespace redteam::scanner