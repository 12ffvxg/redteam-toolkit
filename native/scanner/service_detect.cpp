#include "service_detect.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <unordered_map>

namespace redteam::scanner {

static const std::unordered_map<uint16_t, std::pair<std::string, const char*>> service_probes = {
    {21, {"ftp", "USER anonymous\r\n"}},
    {22, {"ssh", "\x00"}},
    {23, {"telnet", "\r\n"}},
    {25, {"smtp", "EHLO scanner\r\n"}},
    {53, {"dns", "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07\x65\x78\x61\x6d\x70\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01"}},
    {80, {"http", "GET / HTTP/1.0\r\n\r\n"}},
    {110, {"pop3", "USER test\r\n"}},
    {139, {"netbios", "\x00"}},
    {143, {"imap", "A001 CAPABILITY\r\n"}},
    {443, {"https", "\x16\x03\x01\x00\x00\x00\x00"}},
    {445, {"smb", "\x00"}},
    {993, {"imaps", "\x16\x03\x01\x00\x00\x00\x00"}},
    {995, {"pop3s", "\x16\x03\x01\x00\x00\x00\x00"}},
    {1433, {"mssql", "\x00"}},
    {3306, {"mysql", "\x00"}},
    {3389, {"rdp", "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"}},
    {5432, {"postgresql", "\x00"}},
    {5900, {"vnc", "\x00"}},
    {6379, {"redis", "INFO\r\n"}},
    {8080, {"http-proxy", "GET / HTTP/1.0\r\n\r\n"}},
    {8443, {"https-alt", "\x16\x03\x01\x00\x00\x00\x00"}},
    {9200, {"elasticsearch", "GET / HTTP/1.0\r\n\r\n"}},
    {27017, {"mongodb", "\x00"}},
};

void service_detect(
    const std::string& ip,
    std::vector<PortResult>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    for (auto& port : ports) {
        if (cancelled.load()) break;
        if (!port.open) continue;

        auto it = service_probes.find(port.port);
        if (it == service_probes.end()) continue;

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port.port);
        inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

        int connect_result = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        bool connected = false;

        if (connect_result == 0) {
            connected = true;
        } else if (errno == EINPROGRESS) {
            fd_set write_fds;
            FD_ZERO(&write_fds);
            FD_SET(sock, &write_fds);

            timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;

            int sel = select(sock + 1, nullptr, &write_fds, nullptr, &tv);
            if (sel > 0 && FD_ISSET(sock, &write_fds)) {
                int error = 0;
                socklen_t len = sizeof(error);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len);
                connected = (error == 0);
            }
        }

        if (!connected) {
            close(sock);
            continue;
        }

        const char* probe = it->second.second;
        size_t probe_len = strlen(probe);
        send(sock, probe, probe_len, 0);

        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);

        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
        if (sel > 0 && FD_ISSET(sock, &read_fds)) {
            char buffer[1024];
            ssize_t recv_len = recv(sock, buffer, sizeof(buffer) - 1, 0);
            if (recv_len > 0) {
                buffer[recv_len] = '\0';
                port.service = it->second.first;
                port.version = parse_version(it->second.first, buffer, recv_len);
            }
        }

        close(sock);
    }
}

std::string parse_version(const std::string& service, const char* buffer, size_t len) {
    std::string response(buffer, len);

    if (service == "ssh" && response.find("SSH-") == 0) {
        size_t end = response.find('\r');
        if (end != std::string::npos) return response.substr(0, end);
    }
    if (service == "http" || service == "http-proxy") {
        size_t server_pos = response.find("Server: ");
        if (server_pos != std::string::npos) {
            size_t end = response.find('\r', server_pos);
            if (end != std::string::npos) return response.substr(server_pos + 8, end - server_pos - 8);
        }
    }
    if (service == "smtp" && response.find("220 ") == 0) {
        size_t end = response.find('\r');
        if (end != std::string::npos) return response.substr(4, end - 4);
    }
    if (service == "ftp" && response.find("220 ") == 0) {
        size_t end = response.find('\r');
        if (end != std::string::npos) return response.substr(4, end - 4);
    }
    if (service == "redis" && response.find("redis_version:") != std::string::npos) {
        size_t start = response.find("redis_version:");
        if (start != std::string::npos) {
            size_t end = response.find('\r', start);
            if (end != std::string::npos) return response.substr(start, end - start);
        }
    }

    return "";
}

} // namespace redteam::scanner