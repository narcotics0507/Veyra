// One-shot Darwin smoke check. No engine, default route, DNS, PF, or persistent configuration.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in_var.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>
#include <unistd.h>

static struct sockaddr_in address(const char *ip, uint16_t port) {
    return (struct sockaddr_in){ .sin_len = sizeof(struct sockaddr_in), .sin_family = AF_INET,
                               .sin_port = htons(port), .sin_addr.s_addr = inet_addr(ip) };
}

static int descriptor(int family, int protocol) {
    int fd = socket(family, SOCK_DGRAM, protocol);
    if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) { close(fd); return -1; }
    return fd;
}

static bool readable(int fd) {
    struct pollfd event = { .fd = fd, .events = POLLIN };
    return poll(&event, 1, 1200) == 1 && (event.revents & POLLIN) != 0;
}

static uint16_t checksum(const void *bytes, size_t length) {
    const uint8_t *p = bytes;
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < length; i += 2) sum += ((uint32_t)p[i] << 8) | p[i + 1];
    if (length & 1) sum += (uint32_t)p[length - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return htons((uint16_t)~sum);
}

static bool addresses_unused(struct sockaddr_in local, struct sockaddr_in peer) {
    struct ifaddrs *entries = NULL;
    if (getifaddrs(&entries) != 0) return false;
    bool unused = true;
    for (struct ifaddrs *p = entries; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        const struct sockaddr_in *ip = (const void *)p->ifa_addr;
        if (ip->sin_addr.s_addr == local.sin_addr.s_addr || ip->sin_addr.s_addr == peer.sin_addr.s_addr) unused = false;
        if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET) {
            const struct sockaddr_in *mask = (const void *)p->ifa_netmask;
            uint32_t m = mask->sin_addr.s_addr;
            if (m && (ip->sin_addr.s_addr & m) == (peer.sin_addr.s_addr & m)) unused = false;
        }
    }
    freeifaddrs(entries);
    return unused;
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "--one-shot") != 0 || getuid() != 0 || geteuid() != 0) {
        fputs("This explicitly selected one-shot check requires administrator approval.\n", stderr);
        return 77;
    }
    alarm(10); // Termination closes the only utun descriptor and removes its connected route.
    const struct sockaddr_in local = address("192.0.2.253", 0), peer = address("192.0.2.254", 61043);
    int tun = -1, udp = -1, result = 1;
    char name[IFNAMSIZ] = {0};
    const char *stage = "reserved-address-conflict";
    if (!addresses_unused(local, peer)) goto cleanup;
    stage = "create-owned-utun";
    if ((tun = descriptor(PF_SYSTEM, SYSPROTO_CONTROL)) < 0) goto cleanup;
    struct ctl_info ctl = {0};
    strlcpy(ctl.ctl_name, UTUN_CONTROL_NAME, sizeof(ctl.ctl_name));
    if (ioctl(tun, CTLIOCGINFO, &ctl) != 0) goto cleanup;
    struct sockaddr_ctl control = { .sc_len = sizeof(control), .sc_family = AF_SYSTEM,
                                    .ss_sysaddr = AF_SYS_CONTROL, .sc_id = ctl.ctl_id };
    if (connect(tun, (const void *)&control, sizeof(control)) != 0) goto cleanup;
    socklen_t name_length = sizeof(name);
    if (getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &name_length) != 0 ||
        !memchr(name, 0, sizeof(name)) || strncmp(name, "utun", 4) != 0 || strspn(name + 4, "0123456789") != strlen(name + 4)) goto cleanup;
    unsigned index = if_nametoindex(name);
    if (index == 0) goto cleanup;
    stage = "configure-only-owned-point-to-point-interface";
    if ((udp = descriptor(AF_INET, 0)) < 0 ||
        setsockopt(udp, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) != 0) goto cleanup;
    struct ifaliasreq point = {0};
    strlcpy(point.ifra_name, name, sizeof(point.ifra_name));
    const struct sockaddr_in mask = address("255.255.255.255", 0), destination = address("192.0.2.254", 0);
    memcpy(&point.ifra_addr, &local, sizeof(local));
    memcpy(&point.ifra_broadaddr, &destination, sizeof(destination));
    memcpy(&point.ifra_mask, &mask, sizeof(mask));
    if (ioctl(udp, SIOCAIFADDR, &point) != 0) goto cleanup;
    struct ifreq flags = {0};
    strlcpy(flags.ifr_name, name, sizeof(flags.ifr_name));
    if (ioctl(udp, SIOCGIFFLAGS, &flags) != 0) goto cleanup;
    flags.ifr_flags |= IFF_UP;
    if (ioctl(udp, SIOCSIFFLAGS, &flags) != 0) goto cleanup;

    stage = "observe-outbound-nonce";
    if (bind(udp, (const void *)&local, sizeof(local)) != 0 ||
        connect(udp, (const void *)&peer, sizeof(peer)) != 0) goto cleanup;
    struct sockaddr_in sender;
    socklen_t sender_length = sizeof(sender);
    if (getsockname(udp, (void *)&sender, &sender_length) != 0) goto cleanup;
    uint8_t nonce[16], packet[2048], returned[sizeof(nonce)];
    arc4random_buf(nonce, sizeof(nonce));
    if (send(udp, nonce, sizeof(nonce), 0) != sizeof(nonce)) goto cleanup;
    // IPv6 control frames may be queued first. Check a bounded number of packets.
    for (unsigned i = 0; i < 8 && readable(tun); ++i) {
        ssize_t count = read(tun, packet, sizeof(packet));
        const size_t offset = sizeof(uint32_t);
        if (count < (ssize_t)(offset + sizeof(struct ip) + sizeof(struct udphdr) + sizeof(nonce))) continue;
        uint32_t family;
        struct ip ip;
        struct udphdr header;
        memcpy(&family, packet, offset);
        memcpy(&ip, packet + offset, sizeof(ip));
        if (ntohl(family) != AF_INET || ip.ip_v != 4 || ip.ip_hl != 5 || ip.ip_p != IPPROTO_UDP ||
            ip.ip_src.s_addr != local.sin_addr.s_addr || ip.ip_dst.s_addr != peer.sin_addr.s_addr) continue;
        memcpy(&header, packet + offset + sizeof(ip), sizeof(header));
        if (header.uh_sport != sender.sin_port || header.uh_dport != peer.sin_port ||
            ntohs(header.uh_ulen) != sizeof(header) + sizeof(nonce) ||
            memcmp(packet + offset + sizeof(ip) + sizeof(header), nonce, sizeof(nonce)) != 0) continue;
        stage = "observe-inbound-nonce";
        ip.ip_src = peer.sin_addr; ip.ip_dst = local.sin_addr; ip.ip_ttl = 64;
        ip.ip_len = htons(sizeof(ip) + sizeof(header) + sizeof(nonce));
        ip.ip_sum = 0; ip.ip_sum = checksum(&ip, sizeof(ip));
        header.uh_sport = peer.sin_port; header.uh_dport = sender.sin_port; header.uh_sum = 0;
        memcpy(packet + offset, &ip, sizeof(ip));
        memcpy(packet + offset + sizeof(ip), &header, sizeof(header));
        size_t bytes = offset + sizeof(ip) + sizeof(header) + sizeof(nonce);
        if (write(tun, packet, bytes) != (ssize_t)bytes || !readable(udp) ||
            recv(udp, returned, sizeof(returned), 0) != sizeof(returned) || memcmp(returned, nonce, sizeof(nonce)) != 0) goto cleanup;
        result = 0;
        break;
    }
cleanup:
    if (udp >= 0) close(udp);
    if (tun >= 0) close(tun);
    if (result == 0) {
        for (unsigned i = 0; i < 15 && if_nametoindex(name) != 0; ++i) usleep(50000);
        if (if_nametoindex(name) != 0) { result = 1; stage = "owned-interface-cleanup-unconfirmed"; }
    }
    if (result == 0) puts("PASS native utun IPv4 UDP round trip and interface cleanup; no PF, default route, DNS, or engine test.");
    else fprintf(stderr, "UNVERIFIED native utun smoke: %s\n", stage);
    return result;
}
