#include "banner_grab.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>

namespace redteam::scanner {

void banner_grab(
    const std::string& ip,
    std::vector<PortResult>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    for (auto& port : ports) {
        if (cancelled.load()) break;
        if (!port.open) continue;
        if (!port.banner.empty()) continue;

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

        char buffer[2048];
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);

        timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
        if (sel > 0 && FD_ISSET(sock, &read_fds)) {
            ssize_t recv_len = recv(sock, buffer, sizeof(buffer) - 1, 0);
            if (recv_len > 0) {
                buffer[recv_len] = '\0';
                port.banner = std::string(buffer, recv_len);
            }
        } else {
            const char* probe = get_banner_probe(port.port);
            if (probe) {
                send(sock, probe, strlen(probe), 0);

                FD_ZERO(&read_fds);
                FD_SET(sock, &read_fds);
                tv.tv_sec = timeout_ms / 1000;
                tv.tv_usec = (timeout_ms % 1000) * 1000;

                sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
                if (sel > 0 && FD_ISSET(sock, &read_fds)) {
                    ssize_t recv_len = recv(sock, buffer, sizeof(buffer) - 1, 0);
                    if (recv_len > 0) {
                        buffer[recv_len] = '\0';
                        port.banner = std::string(buffer, recv_len);
                    }
                }
            }
        }

        close(sock);
    }
}

const char* get_banner_probe(uint16_t port) {
    switch (port) {
        case 21: return "USER anonymous\r\n";
        case 22: return "";
        case 23: return "\r\n";
        case 25: return "EHLO scanner\r\n";
        case 80: return "GET / HTTP/1.0\r\n\r\n";
        case 110: return "USER test\r\n";
        case 143: return "A001 CAPABILITY\r\n";
        case 443: return "";
        case 993: return "";
        case 995: return "";
        case 3306: return "";
        case 5432: return "";
        case 6379: return "INFO\r\n";
        case 8080: return "GET / HTTP/1.0\r\n\r\n";
        case 8443: return "";
        case 9200: return "GET / HTTP/1.0\r\n\r\n";
        default: return nullptr;
    }
}

} // namespace redteam::scanner