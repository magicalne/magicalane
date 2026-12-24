/* Tiny Android CLI probe (compiled with NDK clang for x86_64-linux-android).
 * Runs as UID shell so traffic flows through Android netd DNS and VpnService TUN.
 *
 * Usage:
 *   mgl-probe dns <hostname>
 *   mgl-probe http <host_or_ip> <port> <path> [host_header]
 *   mgl-probe socks5 <proxy_ip> <proxy_port> <target_host> <target_port> <path>
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void set_timeout(int fd, int secs) {
    struct timeval tv;
    tv.tv_sec = secs;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int tcp_connect(const char* host, const char* port) {
    struct addrinfo hints, *res = NULL, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo(%s:%s): %s\n", host, port, gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        set_timeout(fd, 15);
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        perror("connect");
    }
    return fd;
}

static int read_exact(int fd, unsigned char* buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int do_dns(const char* host) {
    struct addrinfo hints, *res = NULL, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "dns failed: %s\n", gai_strerror(rc));
        return 1;
    }
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        char buf[INET6_ADDRSTRLEN] = {0};
        if (rp->ai_family == AF_INET) {
            struct sockaddr_in* sa = (struct sockaddr_in*)rp->ai_addr;
            inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf));
            printf("%s\n", buf);
        } else if (rp->ai_family == AF_INET6) {
            struct sockaddr_in6* sa = (struct sockaddr_in6*)rp->ai_addr;
            inet_ntop(AF_INET6, &sa->sin6_addr, buf, sizeof(buf));
            printf("%s\n", buf);
        }
    }
    freeaddrinfo(res);
    return 0;
}

static int do_http(int fd, const char* host_hdr, const char* path) {
    char req[1024];
    int n = snprintf(req, sizeof(req),
        "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
        path, host_hdr);
    if (send(fd, req, (size_t)n, 0) != n) {
        perror("send");
        return 1;
    }
    char buf[4096];
    ssize_t r;
    int total = 0;
    while ((r = recv(fd, buf, sizeof(buf) - 1, 0)) > 0) {
        buf[r] = '\0';
        fputs(buf, stdout);
        total += (int)r;
    }
    if (r < 0 && total == 0) {
        perror("recv");
    }
    return total > 0 ? 0 : 1;
}

static int do_socks5(const char* sip, const char* sport, const char* thost, int tport, const char* path) {
    int fd = tcp_connect(sip, sport);
    if (fd < 0) return 1;
    unsigned char greet[3] = {0x05, 0x01, 0x00};
    if (send(fd, greet, 3, 0) != 3) { close(fd); return 1; }
    unsigned char gresp[2];
    if (read_exact(fd, gresp, 2) != 0 || gresp[1] != 0x00) { close(fd); return 1; }

    size_t hlen = strlen(thost);
    unsigned char req[300];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
    req[4] = (unsigned char)hlen;
    memcpy(req + 5, thost, hlen);
    req[5 + hlen] = (unsigned char)((tport >> 8) & 0xff);
    req[6 + hlen] = (unsigned char)(tport & 0xff);
    size_t rlen = 7 + hlen;
    if (send(fd, req, rlen, 0) != (ssize_t)rlen) { close(fd); return 1; }

    unsigned char hdr[4];
    if (read_exact(fd, hdr, 4) != 0 || hdr[1] != 0x00) {
        fprintf(stderr, "socks5 connect failed: rep=%u\n", hdr[1]);
        close(fd);
        return 1;
    }
    if (hdr[3] == 0x01) {
        unsigned char rest[6];
        if (read_exact(fd, rest, 6) != 0) { close(fd); return 1; }
    } else if (hdr[3] == 0x04) {
        unsigned char rest[18];
        if (read_exact(fd, rest, 18) != 0) { close(fd); return 1; }
    } else if (hdr[3] == 0x03) {
        unsigned char l[1];
        if (read_exact(fd, l, 1) != 0) { close(fd); return 1; }
        unsigned char rest[260];
        if (read_exact(fd, rest, (size_t)l[0] + 2) != 0) { close(fd); return 1; }
    }
    int rc = do_http(fd, thost, path);
    close(fd);
    return rc;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: mgl-probe dns|http|socks5 ...\n");
        return 2;
    }
    if (strcmp(argv[1], "dns") == 0) {
        return do_dns(argv[2]);
    }
    if (strcmp(argv[1], "http") == 0 && argc >= 5) {
        const char* hdr = argc >= 6 ? argv[5] : argv[2];
        int fd = tcp_connect(argv[2], argv[3]);
        if (fd < 0) return 1;
        int rc = do_http(fd, hdr, argv[4]);
        close(fd);
        return rc;
    }
    if (strcmp(argv[1], "socks5") == 0 && argc >= 7) {
        return do_socks5(argv[2], argv[3], argv[4], atoi(argv[5]), argv[6]);
    }
    fprintf(stderr, "invalid args\n");
    return 2;
}
