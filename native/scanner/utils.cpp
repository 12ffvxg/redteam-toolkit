#include "utils.h"
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <unordered_map>

namespace redteam::scanner {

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

std::string get_service_name(uint16_t port) {
    static const std::unordered_map<uint16_t, std::string> services = {
        {20, "ftp-data"}, {21, "ftp"}, {22, "ssh"}, {23, "telnet"},
        {25, "smtp"}, {53, "dns"}, {67, "dhcp"}, {68, "dhcp"},
        {69, "tftp"}, {80, "http"}, {110, "pop3"}, {123, "ntp"},
        {137, "netbios-ns"}, {138, "netbios-dgm"}, {139, "netbios-ssn"},
        {143, "imap"}, {161, "snmp"}, {162, "snmptrap"}, {389, "ldap"},
        {443, "https"}, {445, "smb"}, {465, "smtps"}, {514, "syslog"},
        {587, "smtp-submission"}, {636, "ldaps"}, {993, "imaps"},
        {995, "pop3s"}, {1433, "mssql"}, {1521, "oracle"},
        {3306, "mysql"}, {3389, "rdp"}, {5432, "postgresql"},
        {5900, "vnc"}, {6379, "redis"}, {8080, "http-proxy"},
        {8443, "https-alt"}, {9200, "elasticsearch"}, {27017, "mongodb"}
    };

    auto it = services.find(port);
    if (it != services.end()) return it->second;
    return "unknown";
}

} // namespace redteam::scanner