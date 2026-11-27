#include "tcp_connect.h"
#include "utils.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <cstring>

namespace redteam::scanner {

std::vector<PortResult> tcp_connect_scan(
    const std::string& ip,
    const std::vector<uint16_t>& ports,
    uint32_t timeout_ms,
    const std::atomic<bool>& cancelled
) {
    std::vector<PortResult> results;
    results.reserve(ports.size());

    for (uint16_t port : ports) {
        if (cancelled.load()) break;

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

        int connect_result = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        bool open = false;

        if (connect_result == 0) {
            open = true;
        } else if (errno == EINPROGRESS) {
            fd_set write_fds;
            FD_ZERO(&write_fds);
            FD_SET(sock, &write_fds);

            timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;

            int select_result = select(sock + 1, nullptr, &write_fds, nullptr, &tv);
            if (select_result > 0 && FD_ISSET(sock, &write_fds)) {
                int error = 0;
                socklen_t len = sizeof(error);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len);
                open = (error == 0);
            }
        }

        if (open) {
            PortResult pr;
            pr.port = port;
            pr.open = true;
            pr.service = get_service_name(port);
            results.push_back(pr);
        }

        close(sock);
    }

    return results;
}

} // namespace redteam::scanner