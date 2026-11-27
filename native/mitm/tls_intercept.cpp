#include "tls_intercept.h"
#include "utils.h"

#include <sys/socket.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <vector>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

namespace redteam::mitm {

static SSL_CTX* g_server_ctx = nullptr;
static SSL_CTX* g_client_ctx = nullptr;
static bool g_tls_initialized = false;

void init_tls_contexts() {
    if (g_tls_initialized) return;
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    // Server context (for target connections)
    g_server_ctx = SSL_CTX_new(TLS_server_method());
    if (g_server_ctx) {
        SSL_CTX_set_verify(g_server_ctx, SSL_VERIFY_NONE, nullptr);
        SSL_CTX_set_options(g_server_ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    }

    // Client context (for gateway connections)
    g_client_ctx = SSL_CTX_new(TLS_client_method());
    if (g_client_ctx) {
        SSL_CTX_set_verify(g_client_ctx, SSL_VERIFY_NONE, nullptr);
        SSL_CTX_set_options(g_client_ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    }

    g_tls_initialized = true;
}

void cleanup_tls_contexts() {
    if (g_server_ctx) { SSL_CTX_free(g_server_ctx); g_server_ctx = nullptr; }
    if (g_client_ctx) { SSL_CTX_free(g_client_ctx); g_client_ctx = nullptr; }
    g_tls_initialized = false;
}

struct TlsConnection {
    int client_fd = -1;
    int server_fd = -1;
    SSL* client_ssl = nullptr;
    SSL* server_ssl = nullptr;
    uint32_t client_ip = 0;
    uint16_t client_port = 0;
    uint32_t server_ip = 0;
    uint16_t server_port = 0;
};

void tls_intercept_loop(const MitmConfig& config, const std::atomic<bool>& stopped) {
    init_tls_contexts();
    if (!g_server_ctx || !g_client_ctx) return;

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) return;

    struct ifreq ifr{};
    strncpy(ifr.ifr_name, config.interface.c_str(), IFNAMSIZ - 1);
    ioctl(sock, SIOCGIFINDEX, &ifr);
    int ifindex = ifr.ifr_ifindex;

    ioctl(sock, SIOCGIFHWADDR, &ifr);
    uint8_t attacker_mac[6];
    memcpy(attacker_mac, ifr.ifr_hwaddr.sa_data, 6);

    struct sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_ifindex = ifindex;
    addr.sll_protocol = htons(ETH_P_ALL);

    uint8_t buffer[65536];

    // Generate dynamic certificate for target domain
    X509* dyn_cert = generate_dynamic_cert("*.example.com");
    EVP_PKEY* dyn_key = generate_dynamic_key();
    if (dyn_cert && dyn_key && g_server_ctx) {
        SSL_CTX_use_certificate(g_server_ctx, dyn_cert);
        SSL_CTX_use_PrivateKey(g_server_ctx, dyn_key);
    }

    while (!stopped.load()) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(sock, &read_fds);

        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;

        int sel = select(sock + 1, &read_fds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        ssize_t recv_len = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);
        if (recv_len < static_cast<ssize_t>(sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct tcphdr))) continue;

        struct ether_header* eth = reinterpret_cast<struct ether_header*>(buffer);
        if (ntohs(eth->ether_type) != ETH_P_IP) continue;

        struct iphdr* ip = reinterpret_cast<struct iphdr*>(buffer + sizeof(struct ether_header));
        if (ip->protocol != IPPROTO_TCP) continue;

        struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(reinterpret_cast<uint8_t*>(ip) + ip->ihl * 4);
        uint16_t dst_port = ntohs(tcp->dest);

        if (dst_port != 443 && dst_port != 8443) continue;

        // TLS interception logic would go here
        // This is a placeholder for full TLS MITM implementation
    }

    if (dyn_cert) X509_free(dyn_cert);
    if (dyn_key) EVP_PKEY_free(dyn_key);
    cleanup_tls_contexts();
    close(sock);
}

X509* generate_dynamic_cert(const char* cn) {
    X509* cert = X509_new();
    if (!cert) return nullptr;

    ASN1_INTEGER_set(X509_get_serialNumber(cert), rand());
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 3600); // 1 hour

    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(cert, name);

    return cert;
}

EVP_PKEY* generate_dynamic_key() {
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey) return nullptr;

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) { EVP_PKEY_free(pkey); return nullptr; }

    if (EVP_PKEY_keygen_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(pkey); return nullptr; }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(pkey); return nullptr; }

    EVP_PKEY* result = nullptr;
    if (EVP_PKEY_keygen(ctx, &result) <= 0) { EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(pkey); return nullptr; }

    EVP_PKEY_CTX_free(ctx);
    return result;
}

} // namespace redteam::mitm