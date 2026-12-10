#include "VeyraSystemTun.h"
#include "CPhysicalHostAuthority.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <limits.h>
#include <libproc.h>
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
#include <os/log.h>

#define AUTHORITY_PATH "/Library/Application Support/VeyraSystemLab/guest-authority.json"
#define AUTHORITY_LAB "VeyraLab-34qbp4i8"

static int saved_close(int fd, int result) { if (fd >= 0) close(fd); return result; }

static bool no_owners(int fd) {
    struct statfs fs;
    return fstatfs(fd, &fs) != 0 || (fs.f_flags & MNT_IGNORE_OWNERSHIP) != 0;
}

/* Walk from / using directory FDs: no symlinks and no writable ancestors.
 * Only private runtime ancestors may belong to the dedicated service UID.
 * Returns an opened FD or -1 with errno. No chmod/chown side effects.
 */
static int secure_open(const char *path, int flags, uid_t runtime_uid) {
    if (!path || path[0] != '/' || strlen(path) >= PATH_MAX) { errno = EINVAL; return -1; }
    char copy[PATH_MAX];
    strlcpy(copy, path + 1, sizeof(copy));
    int dir = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return -1;
    char *cursor = copy;
    for (;;) {
        char *slash = strchr(cursor, '/');
        if (slash) *slash = '\0';
        if (!*cursor || !strcmp(cursor, ".") || !strcmp(cursor, "..")) {
            close(dir); errno = EINVAL; return -1;
        }
        int next = openat(dir, cursor, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (slash ? O_DIRECTORY : 0));
        int e = errno;
        close(dir);
        if (next < 0) { errno = e; return -1; }
        if (!slash) return next;
        struct stat st;
        if (fstat(next, &st) != 0) { e = errno; close(next); errno = e; return -1; }
        bool root_dir = st.st_uid == 0 && !(st.st_mode & 0022);
        bool private_dir = runtime_uid != 0 && st.st_uid == runtime_uid && !(st.st_mode & 0077);
        if (!S_ISDIR(st.st_mode) || (!root_dir && !private_dir) || no_owners(next)) {
            close(next); errno = EPERM; return -1;
        }
        dir = next;
        cursor = slash + 1;
    }
}

static const char *skip_space(const char *s) {
    while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') ++s;
    return s;
}
static bool token(const char **p, const char *expected) {
    *p = skip_space(*p);
    size_t n = strlen(expected);
    if (strncmp(*p, expected, n)) return false;
    *p += n;
    return true;
}
static bool authority_json(const char *s) {
    unsigned seen = 0;
    if (!token(&s, "{")) return false;
    for (int i = 0; i < 3; ++i) {
        unsigned bit;
        if (token(&s, "\"schemaVersion\"")) {
            bit = 1;
            if (!token(&s, ":") || !token(&s, "1")) return false;
        } else if (token(&s, "\"guestOnly\"")) {
            bit = 2;
            if (!token(&s, ":") || !token(&s, "true")) return false;
        } else if (token(&s, "\"labID\"")) {
            bit = 4;
            if (!token(&s, ":") || !token(&s, "\"" AUTHORITY_LAB "\"")) return false;
        } else return false;
        if (seen & bit) return false;
        seen |= bit;
        if (i < 2 && !token(&s, ",")) return false;
    }
    return seen == 7 && token(&s, "}") && !*skip_space(s);
}

/* A physical Mac requires its administrator-installed enrollment. */
int veyratun_require_guest_authority(void) {
    if (getuid() != 0 || geteuid() != 0) return EPERM;
    char model[128] = {0};
    size_t length = sizeof(model) - 1;
    if (sysctlbyname("hw.model", model, &length, NULL, 0) != 0) return errno;
    if (strncmp(model, "VirtualMac", 10)) return veyra_host_authorized();
    int fd = secure_open(AUTHORITY_PATH, O_RDONLY, 0);
    if (fd < 0) return errno;
    struct stat st;
    if (fstat(fd, &st) != 0) return saved_close(fd, errno);
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_gid != 0 ||
        (st.st_mode & 07777) != 0600 || st.st_nlink != 1 ||
        st.st_size <= 0 || st.st_size > 512 || no_owners(fd)) return saved_close(fd, EPERM);
    char data[513] = {0};
    ssize_t n = pread(fd, data, sizeof(data) - 1, 0);
    int result = n == st.st_size && !memchr(data, 0, (size_t)n) && authority_json(data) ? 0 : EPERM;
    return saved_close(fd, result);
}

int veyratun_name(int fd, char *name_out, size_t capacity) {
    if (!name_out || capacity < IFNAMSIZ || fd < 0) return EINVAL;
    char name[IFNAMSIZ] = {0};
    socklen_t n = sizeof(name);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &n) != 0) return errno;
    if (n < 6 || n > sizeof(name) || !memchr(name, 0, sizeof(name)) || strncmp(name, "utun", 4)) return ENODEV;
    for (size_t i = 4; name[i]; ++i) if (name[i] < '0' || name[i] > '9') return ENODEV;
    strlcpy(name_out, name, capacity);
    return 0;
}

int veyratun_create(uint32_t unit, int *fd_out, char *name_out, size_t capacity) {
    if (!fd_out || !name_out || capacity < IFNAMSIZ) return EINVAL;
    *fd_out = -1;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    char model[128] = {0};
    size_t size = sizeof(model) - 1;
    if (sysctlbyname("hw.model", model, &size, NULL, 0) != 0) return errno;
    if (strncmp(model, "VirtualMac", 10) && (e = veyra_host_can_activate()) != 0) return e;
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return errno;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) return saved_close(fd, errno);
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    if (ioctl(fd, CTLIOCGINFO, &info) != 0) return saved_close(fd, errno);
    struct sockaddr_ctl address = {0};
    address.sc_len = sizeof(address);
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    address.sc_id = info.ctl_id;
    address.sc_unit = unit;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) return saved_close(fd, errno);
    e = veyratun_name(fd, name_out, capacity);
    if (e) return saved_close(fd, e);
    *fd_out = fd;
    return 0;
}

static void prefix_mask(unsigned char *bytes, size_t length, unsigned bits) {
    for (size_t i = 0; i < length; ++i) {
        bytes[i] = bits >= 8 ? 255 : bits ? (unsigned char)(255 << (8 - bits)) : 0;
        bits = bits >= 8 ? bits - 8 : 0;
    }
}

int veyratun_configure(int fd, uint32_t mtu, const char *v4, uint8_t p4,
                      const char *v6, uint8_t p6) {
    if (mtu < 1280 || mtu > 9000 || !v4 || p4 < 1 || p4 > 30 || (v6 && (p6 < 1 || p6 > 126))) return EINVAL;
    struct in_addr ip4;
    struct in6_addr ip6 = IN6ADDR_ANY_INIT;
    if (inet_pton(AF_INET, v4, &ip4) != 1 || (v6 && inet_pton(AF_INET6, v6, &ip6) != 1)) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    char name[IFNAMSIZ];
    if ((e = veyratun_name(fd, name, sizeof(name)))) return e;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return errno;
    if (fcntl(s, F_SETFD, FD_CLOEXEC) != 0) return saved_close(s, errno);
    struct ifreq request = {0};
    strlcpy(request.ifr_name, name, sizeof(request.ifr_name));
    request.ifr_mtu = (int)mtu;
    if (ioctl(s, SIOCSIFMTU, &request) != 0) return saved_close(s, errno);
    struct ifaliasreq a4 = {0};
    strlcpy(a4.ifra_name, name, sizeof(a4.ifra_name));
    struct sockaddr_in *a = (struct sockaddr_in *)&a4.ifra_addr;
    struct sockaddr_in *d = (struct sockaddr_in *)&a4.ifra_broadaddr;
    struct sockaddr_in *m = (struct sockaddr_in *)&a4.ifra_mask;
    a->sin_len = d->sin_len = m->sin_len = sizeof(*a);
    a->sin_family = d->sin_family = m->sin_family = AF_INET;
    a->sin_addr = d->sin_addr = ip4;
    prefix_mask((unsigned char *)&m->sin_addr, sizeof(m->sin_addr), p4);
    if (ioctl(s, SIOCAIFADDR, &a4) != 0) return saved_close(s, errno);
    if (ioctl(s, SIOCGIFFLAGS, &request) != 0) return saved_close(s, errno);
    request.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &request) != 0) return saved_close(s, errno);
    close(s);
    if (!v6) return 0;
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s < 0) return errno;
    if (fcntl(s, F_SETFD, FD_CLOEXEC) != 0) return saved_close(s, errno);
    struct in6_aliasreq a6 = {0};
    strlcpy(a6.ifra_name, name, sizeof(a6.ifra_name));
    a6.ifra_addr.sin6_len = a6.ifra_prefixmask.sin6_len = sizeof(struct sockaddr_in6);
    a6.ifra_addr.sin6_family = a6.ifra_prefixmask.sin6_family = AF_INET6;
    a6.ifra_addr.sin6_addr = ip6;
    prefix_mask(a6.ifra_prefixmask.sin6_addr.s6_addr, 16, p6);
    a6.ifra_flags = IN6_IFF_NODAD | IN6_IFF_SECURED;
    a6.ifra_lifetime.ia6t_vltime = a6.ifra_lifetime.ia6t_pltime = UINT32_MAX;
    e = ioctl(s, SIOCAIFADDR_IN6, &a6) == 0 ? 0 : errno;
    return saved_close(s, e);
}

/* Decode compressed getifaddrs masks without reading beyond sa_len. */
static int address_mask(const struct sockaddr *sa, int family, unsigned char *out) {
    size_t size = family == AF_INET ? 4 : 16;
    size_t offset = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr);
    size_t maximum = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    memset(out, 0, size);
    if (!sa || (sa->sa_len && sa->sa_len < 2) || sa->sa_len > maximum ||
        (sa->sa_len && sa->sa_family != AF_UNSPEC && sa->sa_family != family)) return EPROTO;
    if (sa->sa_len > offset) {
        size_t n = sa->sa_len - offset;
        memcpy(out, (const unsigned char *)sa + offset, n < size ? n : size);
    }
    return 0;
}
struct tun_addresses {
    struct in_addr ipv4, mask4;
    struct in6_addr ipv6, mask6;
    bool has_ipv6;
};
static int tun_address_request(const char *v4, uint8_t p4, const char *v6, uint8_t p6,
                               struct tun_addresses *out) {
    if (!out || !v4 || p4 < 1 || p4 > 30 || (v6 ? p6 < 1 || p6 > 126 : p6 != 0)) return EINVAL;
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, v4, &out->ipv4) != 1 || (v6 && inet_pton(AF_INET6, v6, &out->ipv6) != 1)) return EINVAL;
    prefix_mask((unsigned char *)&out->mask4, 4, p4);
    if (v6) { out->has_ipv6 = true; prefix_mask(out->mask6.s6_addr, 16, p6); }
    return 0;
}
static bool absent_ipv6_peer(const struct sockaddr *sa) {
    if (!sa) return true;
    if (!sa->sa_len && sa->sa_family == AF_UNSPEC) return true;
    return sa->sa_family == AF_INET6 && sa->sa_len >= sizeof(struct sockaddr_in6) &&
        IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr);
}
static int check_tun_addresses(const struct ifaddrs *head, const char *name, uint32_t index,
                               const struct tun_addresses *wanted) {
    unsigned count4 = 0, count6 = 0, link_local = 0;
    for (const struct ifaddrs *a = head; a; a = a->ifa_next) {
        if (!a->ifa_name || strcmp(a->ifa_name, name) || !a->ifa_addr) continue;
        int family = a->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) continue;
        if ((a->ifa_flags & (IFF_UP | IFF_POINTOPOINT)) != (IFF_UP | IFF_POINTOPOINT)) return ESTALE;
        unsigned char mask[16];
        int e = address_mask(a->ifa_netmask, family, mask);
        if (e) return e;
        if (family == AF_INET) {
            if (a->ifa_addr->sa_len < sizeof(struct sockaddr_in) || !a->ifa_dstaddr ||
                a->ifa_dstaddr->sa_family != AF_INET || a->ifa_dstaddr->sa_len < sizeof(struct sockaddr_in)) return ESTALE;
            const struct sockaddr_in *ip = (const struct sockaddr_in *)(const void *)a->ifa_addr;
            const struct sockaddr_in *peer = (const struct sockaddr_in *)(const void *)a->ifa_dstaddr;
            if (++count4 != 1 || memcmp(&ip->sin_addr, &wanted->ipv4, 4) ||
                memcmp(mask, &wanted->mask4, 4) || memcmp(&peer->sin_addr, &wanted->ipv4, 4)) return ESTALE;
        } else {
            if (a->ifa_addr->sa_len < sizeof(struct sockaddr_in6) || !absent_ipv6_peer(a->ifa_dstaddr)) return ESTALE;
            const struct sockaddr_in6 *ip = (const struct sockaddr_in6 *)(const void *)a->ifa_addr;
            if (wanted->has_ipv6 && !memcmp(&ip->sin6_addr, &wanted->ipv6, 16)) {
                if (++count6 != 1 || memcmp(mask, &wanted->mask6, 16)) return ESTALE;
            } else {
                unsigned char local_mask[16];
                prefix_mask(local_mask, 16, 64);
                uint32_t embedded_scope = ((uint32_t)ip->sin6_addr.s6_addr[2] << 8) | ip->sin6_addr.s6_addr[3];
                if (!IN6_IS_ADDR_LINKLOCAL(&ip->sin6_addr) || ++link_local != 1 || memcmp(mask, local_mask, 16) ||
                    (ip->sin6_scope_id != index && !(ip->sin6_scope_id == 0 && embedded_scope == index))) return ESTALE;
            }
        }
    }
    return count4 == 1 && count6 == (wanted->has_ipv6 ? 1u : 0u) ? 0 : ESTALE;
}
static int read_tun_addresses(const char *name, uint32_t index, const struct tun_addresses *wanted) {
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses)) return errno;
    int e = check_tun_addresses(addresses, name, index, wanted);
    freeifaddrs(addresses);
    return e;
}
int veyratun_update_mtu(int fd, uint32_t current, uint32_t next,
                        const char *v4, uint8_t p4, const char *v6, uint8_t p6) {
    if (current < 1280 || current > 9000 || next < 1280 || next > 9000) return EINVAL;
    struct tun_addresses wanted;
    int e = tun_address_request(v4, p4, v6, p6, &wanted);
    if (e) return e;
    if ((e = veyratun_require_guest_authority())) return e;
    char name[IFNAMSIZ], after_name[IFNAMSIZ];
    if ((e = veyratun_name(fd, name, sizeof(name)))) return e;
    uint32_t index = if_nametoindex(name);
    if (!index) return ENODEV;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return errno;
    if (fcntl(s, F_SETFD, FD_CLOEXEC)) return saved_close(s, errno);
    struct ifreq request = {0};
    strlcpy(request.ifr_name, name, sizeof(request.ifr_name));
    if (ioctl(s, SIOCGIFMTU, &request)) return saved_close(s, errno);
    if (request.ifr_mtu != (int)current) return saved_close(s, ESTALE);
    if ((e = read_tun_addresses(name, index, &wanted))) return saved_close(s, e);
    if ((e = veyratun_name(fd, after_name, sizeof(after_name)))) return saved_close(s, e);
    if (strcmp(name, after_name)) return saved_close(s, ESTALE);
    if (next != current) {
        request.ifr_mtu = (int)next;
        if (ioctl(s, SIOCSIFMTU, &request)) return saved_close(s, errno);
    }
    if (ioctl(s, SIOCGIFMTU, &request)) return saved_close(s, errno);
    if (request.ifr_mtu != (int)next) return saved_close(s, ESTALE);
    if ((e = read_tun_addresses(name, index, &wanted))) return saved_close(s, e);
    if ((e = veyratun_name(fd, after_name, sizeof(after_name)))) return saved_close(s, e);
    return saved_close(s, strcmp(name, after_name) ? ESTALE : 0);
}

static _Atomic uint32_t route_sequence = 1;
static int64_t monotonic_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static size_t append_address(unsigned char *buffer, size_t offset, const void *address, size_t length) {
    memcpy(buffer + offset, address, length);
    /* Darwin routing messages use 32-bit alignment, including arm64. */
    return offset + ((length + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1));
}

int veyratun_route_change(int fd, int family, const char *network, uint8_t prefix, int add) {
    if (!network || (add != 0 && add != 1) ||
        (family != AF_INET && family != AF_INET6) || prefix > (family == AF_INET ? 32 : 128)) return EINVAL;
    /* Deletion requires the saved installed identity, not just a prefix. */
    if (!add) return ENOTSUP;
    unsigned char ip[16] = {0}, mask[16] = {0};
    size_t ip_size = family == AF_INET ? 4 : 16;
    if (inet_pton(family, network, ip) != 1) return EINVAL;
    prefix_mask(mask, ip_size, prefix);
    for (size_t i = 0; i < ip_size; ++i) if ((ip[i] & mask[i]) != ip[i]) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    char name[IFNAMSIZ];
    if ((e = veyratun_name(fd, name, sizeof(name)))) return e;
    unsigned index = if_nametoindex(name);
    if (!index || index > UINT16_MAX) return ENODEV;
    unsigned char message[512] = {0};
    struct rt_msghdr *h = (struct rt_msghdr *)(void *)message;
    h->rtm_version = RTM_VERSION;
    h->rtm_type = add ? RTM_ADD : RTM_DELETE;
    h->rtm_index = (unsigned short)index;
    h->rtm_flags = RTF_UP | RTF_STATIC;
    h->rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    h->rtm_pid = getpid();
    h->rtm_seq = (int)(atomic_fetch_add(&route_sequence, 1) & INT_MAX);
    size_t length = sizeof(*h);
    struct sockaddr_in dst4 = { .sin_len = sizeof(dst4), .sin_family = AF_INET };
    struct sockaddr_in mask4 = { .sin_len = sizeof(mask4), .sin_family = AF_INET };
    struct sockaddr_in6 dst6 = { .sin6_len = sizeof(dst6), .sin6_family = AF_INET6 };
    struct sockaddr_in6 mask6 = { .sin6_len = sizeof(mask6), .sin6_family = AF_INET6 };
    struct sockaddr_dl gateway = { .sdl_len = sizeof(gateway), .sdl_family = AF_LINK, .sdl_index = (unsigned short)index };
    if (family == AF_INET) {
        memcpy(&dst4.sin_addr, ip, 4); memcpy(&mask4.sin_addr, mask, 4);
        length = append_address(message, length, &dst4, sizeof(dst4));
    } else {
        memcpy(&dst6.sin6_addr, ip, 16); memcpy(&mask6.sin6_addr, mask, 16);
        length = append_address(message, length, &dst6, sizeof(dst6));
    }
    length = append_address(message, length, &gateway, sizeof(gateway));
    length = family == AF_INET ? append_address(message, length, &mask4, sizeof(mask4)) : append_address(message, length, &mask6, sizeof(mask6));
    h->rtm_msglen = (unsigned short)length;
    int s = socket(AF_ROUTE, SOCK_RAW, 0);
    if (s < 0) return errno;
    if (fcntl(s, F_SETFD, FD_CLOEXEC) != 0) return saved_close(s, errno);
    struct timeval timeout = { .tv_sec = 2 };
    if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) return saved_close(s, errno);
    if (write(s, message, length) != (ssize_t)length) return saved_close(s, errno ? errno : EIO);
    int64_t now = monotonic_ms();
    if (now < 0) return saved_close(s, EIO);
    int64_t end = now + 2000;
    for (;;) {
        now = monotonic_ms();
        if (now < 0) return saved_close(s, EIO);
        int64_t remaining = end - now;
        if (remaining <= 0) return saved_close(s, ETIMEDOUT);
        struct pollfd p = { .fd = s, .events = POLLIN };
        int n = poll(&p, 1, (int)remaining);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return saved_close(s, n == 0 ? ETIMEDOUT : errno);
        if (!(p.revents & POLLIN)) return saved_close(s, EIO);
        unsigned char reply[8192];
        ssize_t count = read(s, reply, sizeof(reply));
        if (count < 0 && errno == EINTR) continue;
        if (count < (ssize_t)sizeof(struct rt_msghdr)) return saved_close(s, EIO);
        struct rt_msghdr *r = (struct rt_msghdr *)(void *)reply;
        if (r->rtm_version == RTM_VERSION && r->rtm_pid == h->rtm_pid && r->rtm_seq == h->rtm_seq) {
            if (r->rtm_msglen > count || r->rtm_type != h->rtm_type) return saved_close(s, EIO);
            return saved_close(s, r->rtm_errno);
        }
    }
}

/* Common RTM exchange. An ACK timeout after write is an UNKNOWN outcome. */
static int route_exchange(unsigned char *message, size_t length,
                          unsigned char *reply_out, size_t capacity, size_t *reply_length) {
    struct rt_msghdr *h = (struct rt_msghdr *)(void *)message;
    h->rtm_version = RTM_VERSION;
    h->rtm_msglen = (unsigned short)length;
    h->rtm_pid = getpid();
    h->rtm_seq = (int)(atomic_fetch_add(&route_sequence, 1) & INT_MAX);
    int s = socket(AF_ROUTE, SOCK_RAW, 0);
    if (s < 0) return errno;
    if (fcntl(s, F_SETFD, FD_CLOEXEC) != 0) return saved_close(s, errno);
    struct timeval timeout = { .tv_sec = 2 };
    if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return saved_close(s, errno);
    ssize_t written = write(s, message, length);
    if (written != (ssize_t)length) return saved_close(s, written < 0 ? errno : EIO);
    int64_t now = monotonic_ms();
    if (now < 0) return saved_close(s, EIO);
    int64_t deadline = now + 2000;
    for (;;) {
        now = monotonic_ms();
        if (now < 0) return saved_close(s, EIO);
        if (now >= deadline) return saved_close(s, ETIMEDOUT);
        struct pollfd p = { .fd = s, .events = POLLIN };
        int n = poll(&p, 1, (int)(deadline - now));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return saved_close(s, n == 0 ? ETIMEDOUT : errno);
        if (!(p.revents & POLLIN)) return saved_close(s, EIO);
        ssize_t count = read(s, reply_out, capacity);
        if (count < 0 && errno == EINTR) continue;
        if (count < (ssize_t)sizeof(struct rt_msghdr)) return saved_close(s, EIO);
        struct rt_msghdr r;
        memcpy(&r, reply_out, sizeof(r));
        if (r.rtm_version != RTM_VERSION || r.rtm_pid != h->rtm_pid || r.rtm_seq != h->rtm_seq) continue;
        if (r.rtm_msglen > count || r.rtm_msglen < sizeof(r) || r.rtm_type != h->rtm_type) return saved_close(s, EIO);
        if (reply_length) *reply_length = r.rtm_msglen;
        return saved_close(s, r.rtm_errno);
    }
}

static int route_prefix(const char *text, int family, uint32_t prefix,
                        unsigned char *ip, unsigned char *mask) {
    if (!text || (family != AF_INET && family != AF_INET6) ||
        prefix > (family == AF_INET ? 32u : 128u) || inet_pton(family, text, ip) != 1) return EINVAL;
    size_t size = family == AF_INET ? 4 : 16;
    prefix_mask(mask, size, prefix);
    for (size_t i = 0; i < size; ++i) if ((ip[i] & mask[i]) != ip[i]) return EINVAL;
    return 0;
}

/* Parse compressed Darwin sockaddr masks and AF_LINK/IPv4/IPv6 gateways.
 * No untrusted offsets/lengths are cast or dereferenced before bounds checks.
 */
static int parse_route_reply(const unsigned char *message, size_t length,
                             struct veyratun_route_identity *out) {
    if (!out || length < sizeof(struct rt_msghdr)) return EINVAL;
    struct rt_msghdr h;
    memcpy(&h, message, sizeof(h));
    if (h.rtm_msglen > length || h.rtm_msglen < sizeof(h) || h.rtm_version != RTM_VERSION) return EPROTO;
    struct sockaddr_in dst4 = {0}, mask4 = {0};
    struct sockaddr_in6 dst6 = {0}, mask6 = {0};
    const unsigned char *addresses[RTAX_MAX] = {0};
    size_t lengths[RTAX_MAX] = {0};
    size_t offset = sizeof(h);
    for (int i = 0; i < RTAX_MAX; ++i) {
        if (!(h.rtm_addrs & (1 << i))) continue;
        if (offset + 2 > h.rtm_msglen) return EPROTO;
        size_t size = message[offset];
        size_t aligned = size ? ((size + 3) & ~(size_t)3) : 4;
        if (aligned < size || offset + aligned > h.rtm_msglen) return EPROTO;
        addresses[i] = message + offset;
        lengths[i] = size;
        offset += aligned;
    }
    if (!addresses[RTAX_DST] || lengths[RTAX_DST] < 2 || !addresses[RTAX_GATEWAY] || lengths[RTAX_GATEWAY] < 2) return EPROTO;
    struct veyratun_route_identity r = {0};
    r.family = addresses[RTAX_DST][1];
    r.interface_index = h.rtm_index;
    r.flags = (uint32_t)h.rtm_flags;
    const unsigned char *ip, *mask;
    size_t size;
    if (r.family == AF_INET) {
        if (lengths[RTAX_DST] < sizeof(dst4)) return EPROTO;
        memcpy(&dst4, addresses[RTAX_DST], sizeof(dst4));
        if (lengths[RTAX_NETMASK] > sizeof(mask4)) return EPROTO;
        if (addresses[RTAX_NETMASK]) memcpy(&mask4, addresses[RTAX_NETMASK], lengths[RTAX_NETMASK]);
        ip = (const unsigned char *)&dst4.sin_addr; mask = (const unsigned char *)&mask4.sin_addr; size = 4;
    } else if (r.family == AF_INET6) {
        if (lengths[RTAX_DST] < sizeof(dst6)) return EPROTO;
        memcpy(&dst6, addresses[RTAX_DST], sizeof(dst6));
        if (lengths[RTAX_NETMASK] > sizeof(mask6)) return EPROTO;
        if (addresses[RTAX_NETMASK]) memcpy(&mask6, addresses[RTAX_NETMASK], lengths[RTAX_NETMASK]);
        ip = dst6.sin6_addr.s6_addr; mask = mask6.sin6_addr.s6_addr; size = 16;
    } else return EAFNOSUPPORT;
    if (h.rtm_flags & RTF_HOST) r.prefix_length = (uint32_t)(size * 8);
    else {
        bool zero_seen = false;
        for (size_t i = 0; i < size; ++i) for (int bit = 7; bit >= 0; --bit) {
            bool one = (mask[i] & (1u << bit)) != 0;
            if (one && zero_seen) return EPROTO;
            if (one) ++r.prefix_length; else zero_seen = true;
        }
    }
    if (!inet_ntop(r.family, ip, r.destination, sizeof(r.destination))) return errno;
    r.gateway_family = addresses[RTAX_GATEWAY][1];
    if (r.gateway_family == AF_LINK) {
        struct sockaddr_dl dl = {0};
        if (lengths[RTAX_GATEWAY] < 4) return EPROTO;
        memcpy(&dl, addresses[RTAX_GATEWAY], lengths[RTAX_GATEWAY] < sizeof(dl) ? lengths[RTAX_GATEWAY] : sizeof(dl));
        if (r.interface_index && dl.sdl_index && r.interface_index != dl.sdl_index) return EPROTO;
        if (!r.interface_index) r.interface_index = dl.sdl_index;
    } else if (r.gateway_family == AF_INET) {
        struct sockaddr_in gateway = {0};
        if (lengths[RTAX_GATEWAY] < sizeof(gateway)) return EPROTO;
        memcpy(&gateway, addresses[RTAX_GATEWAY], sizeof(gateway));
        if (!inet_ntop(AF_INET, &gateway.sin_addr, r.gateway, sizeof(r.gateway))) return errno;
    } else if (r.gateway_family == AF_INET6) {
        struct sockaddr_in6 gateway = {0};
        if (lengths[RTAX_GATEWAY] < sizeof(gateway)) return EPROTO;
        memcpy(&gateway, addresses[RTAX_GATEWAY], sizeof(gateway));
        if (IN6_IS_ADDR_LINKLOCAL(&gateway.sin6_addr)) {
            /* Darwin may embed the interface zone in a link-local gateway. */
            gateway.sin6_addr.s6_addr[2] = gateway.sin6_addr.s6_addr[3] = 0;
        }
        if (!inet_ntop(AF_INET6, &gateway.sin6_addr, r.gateway, sizeof(r.gateway))) return errno;
    } else return EAFNOSUPPORT;
    if (!r.interface_index && addresses[RTAX_IFP] && lengths[RTAX_IFP] >= 4 && addresses[RTAX_IFP][1] == AF_LINK) {
        uint16_t index;
        memcpy(&index, addresses[RTAX_IFP] + 2, sizeof(index));
        r.interface_index = index;
    }
    if (!r.interface_index) return ENODEV;
    *out = r;
    return 0;
}

static int route_message(const struct veyratun_route_identity *r, int type,
                          unsigned char *message, size_t *length_out) {
    if (!r || strnlen(r->destination, sizeof(r->destination)) == sizeof(r->destination) ||
        strnlen(r->gateway, sizeof(r->gateway)) == sizeof(r->gateway) || r->interface_index > UINT16_MAX) return EINVAL;
    unsigned char ip[16] = {0}, mask[16] = {0};
    int e = route_prefix(r->destination, r->family, r->prefix_length, ip, mask);
    if (e) return e;
    memset(message, 0, 512);
    struct rt_msghdr *h = (struct rt_msghdr *)(void *)message;
    h->rtm_type = (unsigned char)type;
    h->rtm_index = (unsigned short)r->interface_index;
    h->rtm_flags = (int)r->flags;
    h->rtm_addrs = RTA_DST | RTA_NETMASK;
    struct sockaddr_in dst4 = { .sin_len = sizeof(dst4), .sin_family = AF_INET };
    struct sockaddr_in mask4 = { .sin_len = sizeof(mask4), .sin_family = AF_INET };
    struct sockaddr_in6 dst6 = { .sin6_len = sizeof(dst6), .sin6_family = AF_INET6 };
    struct sockaddr_in6 mask6 = { .sin6_len = sizeof(mask6), .sin6_family = AF_INET6 };
    size_t n = sizeof(*h);
    if (r->family == AF_INET) {
        memcpy(&dst4.sin_addr, ip, 4); memcpy(&mask4.sin_addr, mask, 4);
        n = append_address(message, n, &dst4, sizeof(dst4));
    } else {
        memcpy(&dst6.sin6_addr, ip, 16); memcpy(&mask6.sin6_addr, mask, 16);
        n = append_address(message, n, &dst6, sizeof(dst6));
    }
    if (type != RTM_GET) {
        h->rtm_addrs |= RTA_GATEWAY;
        if (r->gateway_family == AF_LINK) {
            if (!r->interface_index || *r->gateway) return EINVAL;
            struct sockaddr_dl gateway = { .sdl_len = sizeof(gateway), .sdl_family = AF_LINK, .sdl_index = (unsigned short)r->interface_index };
            n = append_address(message, n, &gateway, sizeof(gateway));
        } else if (r->gateway_family == AF_INET && r->family == AF_INET) {
            struct sockaddr_in gateway = { .sin_len = sizeof(gateway), .sin_family = AF_INET };
            if (inet_pton(AF_INET, r->gateway, &gateway.sin_addr) != 1) return EINVAL;
            n = append_address(message, n, &gateway, sizeof(gateway));
        } else if (r->gateway_family == AF_INET6 && r->family == AF_INET6) {
            struct sockaddr_in6 gateway = { .sin6_len = sizeof(gateway), .sin6_family = AF_INET6 };
            if (inet_pton(AF_INET6, r->gateway, &gateway.sin6_addr) != 1) return EINVAL;
            if (IN6_IS_ADDR_LINKLOCAL(&gateway.sin6_addr)) gateway.sin6_scope_id = r->interface_index;
            n = append_address(message, n, &gateway, sizeof(gateway));
        } else return EINVAL;
    }
    n = r->family == AF_INET ? append_address(message, n, &mask4, sizeof(mask4)) : append_address(message, n, &mask6, sizeof(mask6));
    *length_out = n;
    return 0;
}

int veyratun_route_snapshot(int family, const char *network, uint8_t prefix,
                            struct veyratun_route_identity *out) {
    if (!out || !network) return EINVAL;
    memset(out, 0, sizeof(*out));
    unsigned char ip[16] = {0}, mask[16] = {0};
    int e = route_prefix(network, family, prefix, ip, mask);
    if (e) return e;
    if ((e = veyratun_require_guest_authority())) return e;
    struct veyratun_route_identity query = { .family = family, .prefix_length = prefix };
    if (!inet_ntop(family, ip, query.destination, sizeof(query.destination))) return errno;
    union { struct rt_msghdr alignment; unsigned char bytes[8192]; } reply;
    union { struct rt_msghdr alignment; unsigned char bytes[512]; } message;
    size_t n, count;
    if ((e = route_message(&query, RTM_GET, message.bytes, &n))) return e;
    e = route_exchange(message.bytes, n, reply.bytes, sizeof(reply.bytes), &count);
    if (e) return e == ESRCH ? ENOENT : e;
    struct veyratun_route_identity found;
    if ((e = parse_route_reply(reply.bytes, count, &found))) return e;
    if (found.family != family || found.prefix_length != prefix || strcmp(found.destination, query.destination)) return ENOENT;
    *out = found;
    return 0;
}

int veyratun_route_snapshot_exact(int family, const char *network, uint8_t prefix,
                                  uint32_t scope, struct veyratun_route_identity *out) {
    if (!out) return EINVAL;
    memset(out, 0, sizeof(*out));
    unsigned char ip[16] = {0}, mask[16] = {0};
    int e = route_prefix(network, family, prefix, ip, mask);
    if (e || scope > UINT16_MAX) return e ? e : EINVAL;
    if ((e = veyratun_require_guest_authority())) return e;
    char canonical[VEYRATUN_IP_TEXT_SIZE];
    if (!inet_ntop(family, ip, canonical, sizeof(canonical))) return errno;
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    size_t size = 0;
    if (sysctl(mib, 6, NULL, &size, NULL, 0)) return errno;
    if (size == 0) return ENOENT;
    if (size > 4 * 1024 * 1024) return E2BIG;
    unsigned char *table = malloc(size);
    if (!table) return ENOMEM;
    if (sysctl(mib, 6, table, &size, NULL, 0)) {
        e = errno;
        free(table);
        return e;
    }
    e = ENOENT;
    for (size_t offset = 0; offset < size;) {
        struct rt_msghdr header;
        if (size - offset < sizeof(header)) { e = EPROTO; break; }
        memcpy(&header, table + offset, sizeof(header));
        if (header.rtm_msglen < sizeof(header) || header.rtm_msglen > size - offset) { e = EPROTO; break; }
        if ((scope == 0 && !(header.rtm_flags & RTF_IFSCOPE)) ||
            (scope != 0 && (header.rtm_flags & RTF_IFSCOPE) && header.rtm_index == scope)) {
            struct veyratun_route_identity entry;
            int decoded = parse_route_reply(table + offset, header.rtm_msglen, &entry);
            if (decoded == 0 && entry.family == family && entry.prefix_length == prefix &&
                !strcmp(entry.destination, canonical)) {
                if (e == 0) { e = EEXIST; break; }
                *out = entry;
                e = 0;
            }
        }
        offset += header.rtm_msglen;
    }
    free(table);
    return e;
}

static bool physical_interface_name(const char *name) {
    if (!name || strnlen(name, IFNAMSIZ) >= IFNAMSIZ || strncmp(name, "en", 2) || !name[2]) return false;
    for (size_t i = 2; name[i]; ++i) if (name[i] < '0' || name[i] > '9') return false;
    return true;
}
static int physical_interface(uint32_t index) {
    if (!index || index > UINT16_MAX) return EINVAL;
    char name[IFNAMSIZ] = {0};
    if (!if_indextoname(index, name)) return errno ? errno : ENODEV;
    /* macOS/VirtualMac physical Ethernet/Wi-Fi interfaces are en<number>.
     * Refuse tunnels, bridges and ambiguous logical interfaces by default. */
    return physical_interface_name(name) ? 0 : ENODEV;
}
static int validate_egress_interface(const char *name, bool required) {
    if (!name || !*name) return required ? EINVAL : 0;
    if (!physical_interface_name(name)) return EINVAL;
    uint32_t index = if_nametoindex(name);
    if (!index) return ENODEV;
    char actual[IFNAMSIZ];
    if (!if_indextoname(index, actual) || strcmp(actual, name)) return ENODEV;
    if (physical_interface(index)) return ENODEV;
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses)) return errno;
    bool usable = false;
    for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
        if (!a->ifa_name || strcmp(a->ifa_name, name)) continue;
        if ((a->ifa_flags & (IFF_UP | IFF_LOOPBACK)) == IFF_UP) usable = true;
    }
    freeifaddrs(addresses);
    return usable ? 0 : ENETDOWN;
}

int veyratun_physical_default(int family, struct veyratun_route_identity *out) {
    if (!out || (family != AF_INET && family != AF_INET6)) return EINVAL;
    int e = veyratun_route_snapshot(family, family == AF_INET ? "0.0.0.0" : "::", 0, out);
    if (e) return e;
    if (!(out->flags & RTF_UP) || !(out->flags & RTF_GATEWAY) ||
        (out->flags & (RTF_REJECT | RTF_BLACKHOLE)) || out->gateway_family != family || !*out->gateway) return ENETUNREACH;
    return physical_interface(out->interface_index);
}

static bool same_route(const struct veyratun_route_identity *a, const struct veyratun_route_identity *b) {
    return a->family == b->family && a->prefix_length == b->prefix_length &&
        a->interface_index == b->interface_index && a->flags == b->flags &&
        a->gateway_family == b->gateway_family && !strcmp(a->destination, b->destination) && !strcmp(a->gateway, b->gateway);
}

/* Return the physical subnet containing target, based on an address/netmask
 * readback. The caller separately proves this exact parent in the kernel FIB.
 */
static int physical_subnet(const struct ifaddrs *a, int family, const unsigned char *target,
                            char *network, uint8_t *prefix) {
    if (!a || !a->ifa_addr || a->ifa_addr->sa_family != family || !(a->ifa_flags & IFF_UP)) return ENOENT;
    size_t size = family == AF_INET ? 4 : 16;
    size_t needed = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (a->ifa_addr->sa_len < needed) return EPROTO;
    const unsigned char *local = family == AF_INET ?
        (const unsigned char *)&((const struct sockaddr_in *)(const void *)a->ifa_addr)->sin_addr :
        ((const struct sockaddr_in6 *)(const void *)a->ifa_addr)->sin6_addr.s6_addr;
    unsigned char mask[16], net[16] = {0};
    int e = address_mask(a->ifa_netmask, family, mask);
    if (e) return e;
    unsigned bits = 0;
    bool zero_seen = false;
    for (size_t i = 0; i < size; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            bool one = (mask[i] & (1u << bit)) != 0;
            if (one && zero_seen) return EPROTO;
            if (one) ++bits; else zero_seen = true;
        }
        if ((local[i] & mask[i]) != (target[i] & mask[i])) return ENOENT;
        net[i] = local[i] & mask[i];
    }
    if (!bits || bits == size * 8) return ENOENT; /* no connected network parent */
    if (!inet_ntop(family, net, network, VEYRATUN_IP_TEXT_SIZE)) return errno;
    *prefix = (uint8_t)bits;
    return 0;
}
static int connected_physical(int family, const unsigned char *target, uint32_t index, bool *connected) {
    *connected = false;
    char name[IFNAMSIZ];
    if (!if_indextoname(index, name)) return errno ? errno : ENODEV;
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses)) return errno;
    int result = 0;
    for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
        if (!a->ifa_name || strcmp(a->ifa_name, name)) continue;
        char network[VEYRATUN_IP_TEXT_SIZE];
        uint8_t prefix;
        int e = physical_subnet(a, family, target, network, &prefix);
        if (e == ENOENT) continue;
        if (e) { result = e; break; }
        struct veyratun_route_identity parent;
        e = veyratun_route_snapshot(family, network, prefix, &parent);
        if (e == ENOENT) continue;
        if (e) { result = e; break; }
        uint32_t forbidden = RTF_GATEWAY | RTF_HOST | RTF_LLINFO | RTF_WASCLONED |
            RTF_REJECT | RTF_BLACKHOLE | RTF_LOCAL | RTF_BROADCAST | RTF_MULTICAST |
            RTF_CONDEMNED | RTF_DEAD | RTF_PROXY | RTF_PROTO1 | RTF_PROTO2 | RTF_PROTO3;
        if (parent.interface_index != index || parent.gateway_family != AF_LINK ||
            *parent.gateway || !(parent.flags & RTF_UP) || (parent.flags & forbidden)) {
            result = ESTALE; break;
        }
        *connected = true;
        break;
    }
    freeifaddrs(addresses);
    return result;
}
static int make_host_plan(int family, const char *destination, const char *gateway,
                           uint32_t index, bool destination_connected, bool gateway_connected,
                           struct veyratun_route_identity *out) {
    if (!out || !destination || !gateway || (family != AF_INET && family != AF_INET6) || !index || index > UINT16_MAX) return EINVAL;
    unsigned char dest[16], gate[16];
    if (inet_pton(family, destination, dest) != 1 || inet_pton(family, gateway, gate) != 1) return EINVAL;
    if (!destination_connected && (!gateway_connected || !memcmp(dest, gate, family == AF_INET ? 4 : 16))) return ENETUNREACH;
    struct veyratun_route_identity r = { .family = family, .prefix_length = family == AF_INET ? 32u : 128u,
        .interface_index = index, .flags = RTF_UP | RTF_STATIC | RTF_HOST,
        .gateway_family = destination_connected ? AF_LINK : family };
    if (!inet_ntop(family, dest, r.destination, sizeof(r.destination))) return errno;
    if (!destination_connected) {
        r.flags |= RTF_GATEWAY;
        if (!inet_ntop(family, gate, r.gateway, sizeof(r.gateway))) return errno;
    }
    *out = r;
    return 0;
}
int veyratun_physical_host_route_plan(int family, const char *destination, const char *gateway,
                                     uint32_t index, struct veyratun_route_identity *out) {
    if (!out || !destination || !gateway || (family != AF_INET && family != AF_INET6)) return EINVAL;
    memset(out, 0, sizeof(*out));
    unsigned char dest[16], gate[16];
    if (inet_pton(family, destination, dest) != 1 || inet_pton(family, gateway, gate) != 1) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = physical_interface(index))) return e;
    bool dest_connected, gate_connected = false;
    if ((e = connected_physical(family, dest, index, &dest_connected))) return e;
    if (!dest_connected && (e = connected_physical(family, gate, index, &gate_connected))) return e;
    return make_host_plan(family, destination, gateway, index, dest_connected, gate_connected, out);
}
int veyratun_route_matches_plan(const struct veyratun_route_identity *expected,
                                const struct veyratun_route_identity *actual) {
    if (!expected || !actual || strnlen(expected->destination, sizeof(expected->destination)) == sizeof(expected->destination) ||
        strnlen(actual->destination, sizeof(actual->destination)) == sizeof(actual->destination) ||
        strnlen(expected->gateway, sizeof(expected->gateway)) == sizeof(expected->gateway) ||
        strnlen(actual->gateway, sizeof(actual->gateway)) == sizeof(actual->gateway)) return EINVAL;
    if (expected->family != actual->family || expected->prefix_length != actual->prefix_length ||
        expected->interface_index != actual->interface_index || expected->gateway_family != actual->gateway_family ||
        strcmp(expected->destination, actual->destination) || strcmp(expected->gateway, actual->gateway)) return ESTALE;
    uint32_t bookkeeping = RTF_DONE | RTF_IFREF;
    if (expected->gateway_family == AF_LINK) bookkeeping |= RTF_LLINFO | RTF_ROUTER | RTF_NOIFREF;
    if (expected->flags & RTF_IFSCOPE) {
        bookkeeping |= RTF_PRCLONING;
        if (expected->gateway_family == AF_LINK) bookkeeping |= RTF_CLONING;
    }
    // Darwin classifies a scoped gateway route for either half of the Internet as global.
    if (expected->prefix_length == 1 &&
        (expected->flags & (RTF_IFSCOPE | RTF_GATEWAY)) == (RTF_IFSCOPE | RTF_GATEWAY))
        bookkeeping |= RTF_GLOBAL;
    return (actual->flags & ~bookkeeping) == expected->flags ? 0 : ESTALE;
}

int veyratun_scoped_egress_plan(int family, const char *network, uint8_t prefix,
                               uint32_t index, const char *gateway,
                               struct veyratun_route_identity *out) {
    if (!out || !gateway || !prefix) return EINVAL;
    unsigned char ip[16] = {0}, mask[16] = {0};
    int e = route_prefix(network, family, prefix, ip, mask);
    if (e) return e;
    if ((e = veyratun_require_guest_authority()) || (e = physical_interface(index))) return e;
    struct veyratun_route_identity plan = {.family = family, .prefix_length = prefix,
        .interface_index = index, .flags = RTF_UP | RTF_STATIC | RTF_IFSCOPE, .gateway_family = AF_LINK};
    if (!inet_ntop(family, ip, plan.destination, sizeof(plan.destination))) return errno;
    if (*gateway) {
        struct veyratun_route_identity physical;
        if (prefix != 1 || (e = veyratun_physical_default(family, &physical)) ||
            physical.interface_index != index || strcmp(physical.gateway, gateway))
            return e ? e : ESTALE;
        plan.flags |= RTF_GATEWAY;
        plan.gateway_family = family;
        strlcpy(plan.gateway, gateway, sizeof(plan.gateway));
    } else {
        bool connected = false;
        if ((e = connected_physical(family, ip, index, &connected))) return e;
        if (!connected) return ENETUNREACH;
    }
    *out = plan;
    return 0;
}

int veyratun_scoped_egress_add(const struct veyratun_route_identity *expected,
                              struct veyratun_route_identity *out) {
    if (!expected || !out || expected->prefix_length > 128 ||
        !memchr(expected->destination, 0, sizeof(expected->destination)) ||
        !memchr(expected->gateway, 0, sizeof(expected->gateway))) return EINVAL;
    struct veyratun_route_identity wanted;
    int e = veyratun_scoped_egress_plan(expected->family, expected->destination, (uint8_t)expected->prefix_length,
                                       expected->interface_index, expected->gateway, &wanted);
    if (!e && !same_route(expected, &wanted)) e = ESTALE;
    memset(out, 0, sizeof(*out));
    if (e) return e;
    struct veyratun_route_identity existing;
    e = veyratun_route_snapshot_exact(wanted.family, wanted.destination, (uint8_t)wanted.prefix_length,
                                     wanted.interface_index, &existing);
    if (e != ENOENT) return e == 0 ? EEXIST : e;
    union { struct rt_msghdr alignment; unsigned char bytes[8192]; } reply;
    union { struct rt_msghdr alignment; unsigned char bytes[512]; } message;
    size_t n, count;
    if ((e = route_message(&wanted, RTM_ADD, message.bytes, &n))) return e;
    if ((e = route_exchange(message.bytes, n, reply.bytes, sizeof(reply.bytes), &count))) return e;
    e = veyratun_route_snapshot_exact(wanted.family, wanted.destination, (uint8_t)wanted.prefix_length,
                                     wanted.interface_index, out);
    return e ? e : veyratun_route_matches_plan(&wanted, out);
}
static bool replaceable_neighbor_cache(const struct veyratun_route_identity *existing,
                                        const struct veyratun_route_identity *wanted) {
    const uint32_t required = RTF_UP | RTF_HOST | RTF_LLINFO | RTF_WASCLONED;
    const uint32_t allowed = required | RTF_DONE | RTF_IFSCOPE | RTF_IFREF | RTF_NOIFREF | RTF_ROUTER;
    return existing->family == wanted->family && existing->prefix_length == wanted->prefix_length &&
        existing->interface_index == wanted->interface_index && !strcmp(existing->destination, wanted->destination) &&
        existing->gateway_family == AF_LINK && !*existing->gateway &&
        (existing->flags & required) == required && !(existing->flags & ~allowed);
}
int veyratun_physical_host_route_add(int family, const char *destination,
                                    const char *gateway, uint32_t index,
                                    struct veyratun_route_identity *out) {
    if (!out) return EINVAL;
    memset(out, 0, sizeof(*out));
    struct veyratun_route_identity wanted;
    int e = veyratun_physical_host_route_plan(family, destination, gateway, index, &wanted);
    if (e) return e;
    return veyratun_physical_host_route_add_planned(family, destination, gateway, index, &wanted, out);
}
int veyratun_physical_host_route_add_planned(int family, const char *destination,
                                            const char *gateway, uint32_t index,
                                            const struct veyratun_route_identity *expected,
                                            struct veyratun_route_identity *out) {
    if (!out || !expected || strnlen(expected->destination, sizeof(expected->destination)) == sizeof(expected->destination) ||
        strnlen(expected->gateway, sizeof(expected->gateway)) == sizeof(expected->gateway)) return EINVAL;
    memset(out, 0, sizeof(*out));
    struct veyratun_route_identity wanted;
    int e = veyratun_physical_host_route_plan(family, destination, gateway, index, &wanted);
    if (e) return e;
    if (!same_route(expected, &wanted)) return ESTALE;
    struct veyratun_route_identity existing;
    e = veyratun_route_snapshot(family, wanted.destination, (uint8_t)wanted.prefix_length, &existing);
    if (!e && !replaceable_neighbor_cache(&existing, &wanted)) return EEXIST;
    if (e && e != ENOENT) return e;
    /* Pinned XNU xnu-12377.121.6/ac9718fb1af618d5ce8678d0dc6e8a58f252216f,
     * bsd/net/route.c SHA256 0363e6b636592132728365a4f7e8aaf2fe9442cf40be4d1c781722c88334eddc:
     * lines2357-2385 retry insertion only if colliding route has rt_parent;
     * lines2396-2417 otherwise return EEXIST. We permit only a much narrower
     * derived same-interface LLINFO/WASCLONED nonstatic neighbor cache and
     * NEVER issue a manual DELETE for the existing foreign route.
     */
    union { struct rt_msghdr alignment; unsigned char bytes[8192]; } reply;
    union { struct rt_msghdr alignment; unsigned char bytes[512]; } message;
    size_t n, count;
    if ((e = route_message(&wanted, RTM_ADD, message.bytes, &n))) return e;
    if ((e = route_exchange(message.bytes, n, reply.bytes, sizeof(reply.bytes), &count))) return e;
    if ((e = veyratun_route_snapshot(family, wanted.destination, (uint8_t)wanted.prefix_length, out))) return e;
    return veyratun_route_matches_plan(&wanted, out);
}

int veyratun_route_delete_owned(const struct veyratun_route_identity *expected) {
    if (!expected || strnlen(expected->destination, sizeof(expected->destination)) == sizeof(expected->destination) ||
        strnlen(expected->gateway, sizeof(expected->gateway)) == sizeof(expected->gateway) ||
        expected->prefix_length > 128) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    struct veyratun_route_identity actual;
    uint32_t scope = (expected->flags & RTF_IFSCOPE) ? expected->interface_index : 0;
    e = veyratun_route_snapshot_exact(expected->family, expected->destination, (uint8_t)expected->prefix_length, scope, &actual);
    if (e) return e;
    if (!same_route(expected, &actual)) return ESTALE;
    union { struct rt_msghdr alignment; unsigned char bytes[8192]; } reply;
    union { struct rt_msghdr alignment; unsigned char bytes[512]; } message;
    size_t n, count;
    if ((e = route_message(expected, RTM_DELETE, message.bytes, &n))) return e;
    return route_exchange(message.bytes, n, reply.bytes, sizeof(reply.bytes), &count);
}

int veyratun_validate_identity(uid_t uid, gid_t gid) {
    if (uid < 200 || uid >= 500 || gid < 200 || gid >= 500) return EINVAL;
    struct passwd pw, *found = NULL;
    char buffer[16384];
    int e = getpwuid_r(uid, &pw, buffer, sizeof(buffer), &found);
    if (e) return e;
    if (!found || pw.pw_gid != gid || !pw.pw_name || strcmp(pw.pw_name, "_veyra_engine") ||
        !pw.pw_dir || strcmp(pw.pw_dir, "/var/empty") || !pw.pw_shell ||
        (strcmp(pw.pw_shell, "/usr/bin/false") && strcmp(pw.pw_shell, "/sbin/nologin"))) return EPERM;
    struct group gr, *group_found = NULL;
    e = getgrgid_r(gid, &gr, buffer, sizeof(buffer), &group_found);
    if (e) return e;
    return group_found && gr.gr_name && !strcmp(gr.gr_name, "_veyra_engine") ? 0 : EPERM;
}

static const char *engine_path(enum veyratun_engine_role role) {
    return role == VEYRATUN_ROLE_MIHOMO ? VEYRATUN_MIHOMO_PATH : role == VEYRATUN_ROLE_COREDNS ? VEYRATUN_COREDNS_PATH : NULL;
}
static int trusted_executable(const char *path) {
    int fd = secure_open(path, O_RDONLY, 0);
    if (fd < 0) return errno;
    struct stat st;
    if (fstat(fd, &st)) return saved_close(fd, errno);
    int result = S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_gid == 0 &&
        st.st_nlink == 1 && (st.st_mode & 07777) == 0755 && !no_owners(fd) ? 0 : EPERM;
    return saved_close(fd, result);
}
static int open_root_config(const char *config, gid_t engine_gid) {
    int fd = secure_open(config, O_RDONLY, 0);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st)) { int e = errno; close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_gid != engine_gid ||
        (st.st_mode & 07777) != 0640 || st.st_nlink != 1 || st.st_size <= 0 ||
        st.st_size > 4 * 1024 * 1024 || no_owners(fd)) {
        close(fd); errno = EPERM; return -1;
    }
    return fd;
}
static int private_runtime(const char *home, const char *config, uid_t uid, gid_t gid) {
    if (!home || !config) return EINVAL;
    int fd = secure_open(home, O_RDONLY | O_DIRECTORY, uid);
    if (fd < 0) return errno;
    struct stat st;
    if (fstat(fd, &st)) return saved_close(fd, errno);
    bool private_home = st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == 0700;
    if (!private_home || no_owners(fd)) return saved_close(fd, EPERM);
    close(fd);
    fd = open_root_config(config, gid);
    if (fd < 0) return errno;
    return saved_close(fd, 0);
}

static int require_dev_null(int fd) {
    struct stat actual, expected;
    if (fstat(fd, &actual)) return errno;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return errno;
    int reference = open("/dev/null", O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (reference < 0) return errno;
    if (fstat(reference, &expected)) return saved_close(reference, errno);
    bool correct = S_ISCHR(actual.st_mode) && S_ISCHR(expected.st_mode) &&
        expected.st_uid == 0 && actual.st_rdev == expected.st_rdev &&
        (flags & O_ACCMODE) != O_RDONLY;
    return saved_close(reference, correct ? 0 : EPERM);
}

static int capture_launch_receipt(pid_t pid, uid_t uid, gid_t gid, enum veyratun_engine_role role,
                                  struct veyratun_launch_receipt *out);

int veyratun_spawn(const struct veyratun_spawn_options *o, pid_t *pid_out) {
    (void)o;
    if (pid_out) *pid_out = -1;
    return ENOTSUP;
}
int veyratun_prepare_spawn(const struct veyratun_spawn_options *o,
                           struct veyratun_launch_receipt *receipt_out, int *gate_writer_out) {
    if (!o || !receipt_out || !gate_writer_out || !engine_path(o->role)) return EINVAL;
    memset(receipt_out, 0, sizeof(*receipt_out));
    *gate_writer_out = -1;
    pid_t pid = -1;
    pid_t *pid_out = &pid;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = validate_egress_interface(o->egress_interface, o->role == VEYRATUN_ROLE_COREDNS)) ||
        (e = veyratun_validate_identity(o->uid, o->gid)) ||
        (e = trusted_executable(VEYRATUN_LAUNCHER_PATH)) ||
        (e = trusted_executable(engine_path(o->role))) ||
        (e = private_runtime(o->home_path, o->config_path, o->uid, o->gid))) return e;
    if (o->role == VEYRATUN_ROLE_MIHOMO) {
        char name[IFNAMSIZ];
        if ((e = veyratun_name(o->tun_fd, name, sizeof(name)))) return e;
    }
    if ((e = require_dev_null(o->log_fd))) return e;
    /* Duplicate sources above fd5 so adddup2 ordering cannot clobber them. */
    int log = fcntl(o->log_fd, F_DUPFD_CLOEXEC, 6);
    if (log < 0) return errno;
    int tun = -1;
    if (o->role == VEYRATUN_ROLE_MIHOMO) {
        tun = fcntl(o->tun_fd, F_DUPFD_CLOEXEC, 6);
        if (tun < 0) return saved_close(log, errno);
    }
    int gate[2];
    if (pipe(gate)) { e = errno; saved_close(tun, 0); return saved_close(log, e); }
    if (fcntl(gate[0], F_SETFD, FD_CLOEXEC) || fcntl(gate[1], F_SETFD, FD_CLOEXEC) ||
        fcntl(gate[1], F_SETNOSIGPIPE, 1)) {
        e = errno; close(gate[0]); close(gate[1]); saved_close(tun, 0); return saved_close(log, e);
    }
    int gate_read = fcntl(gate[0], F_DUPFD_CLOEXEC, 6);
    e = errno;
    close(gate[0]);
    if (gate_read < 0) { close(gate[1]); saved_close(tun, 0); return saved_close(log, e); }
    char uid[24], gid[24], role[8];
    snprintf(uid, sizeof(uid), "%u", o->uid);
    snprintf(gid, sizeof(gid), "%u", o->gid);
    snprintf(role, sizeof(role), "%d", o->role);
    char *args[] = { VEYRATUN_LAUNCHER_PATH, "--guest-core", role, uid, gid,
                     (char *)o->home_path, (char *)o->config_path,
                     (char *)(o->egress_interface ? o->egress_interface : ""), NULL };
    char *env[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL };
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    e = posix_spawn_file_actions_init(&actions);
    if (e) { close(gate_read); close(gate[1]); saved_close(tun, 0); return saved_close(log, e); }
    e = posix_spawnattr_init(&attributes);
    if (e) { posix_spawn_file_actions_destroy(&actions); close(gate_read); close(gate[1]); saved_close(tun, 0); return saved_close(log, e); }
#define STEP(call) do { if (!e) e = (call); } while (0)
    STEP(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0));
    STEP(posix_spawn_file_actions_adddup2(&actions, log, STDOUT_FILENO));
    STEP(posix_spawn_file_actions_adddup2(&actions, log, STDERR_FILENO));
    if (tun >= 0) STEP(posix_spawn_file_actions_adddup2(&actions, tun, VEYRATUN_CORE_FD));
    STEP(posix_spawn_file_actions_adddup2(&actions, gate_read, 5));
    sigset_t empty, defaults;
    sigemptyset(&empty); sigfillset(&defaults);
    STEP(posix_spawnattr_setsigmask(&attributes, &empty));
    STEP(posix_spawnattr_setsigdefault(&attributes, &defaults));
    STEP(posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF));
    if (!e) e = posix_spawn(pid_out, VEYRATUN_LAUNCHER_PATH, &actions, &attributes, args, env);
#undef STEP
    posix_spawnattr_destroy(&attributes);
    posix_spawn_file_actions_destroy(&actions);
    close(gate_read);
    saved_close(tun, 0); saved_close(log, 0);
    if (e) return saved_close(gate[1], e);
    receipt_out->pid = pid; /* caller can reap even if identity capture fails */
    e = capture_launch_receipt(pid, o->uid, o->gid, o->role, receipt_out);
    if (e) return saved_close(gate[1], e); /* EOF causes root launcher exit, caller may reap pid */
    *gate_writer_out = gate[1];
    return 0;
}
int veyratun_abort_spawn(int writer) {
    return close(writer) == 0 ? 0 : errno;
}
int veyratun_commit_spawn(int writer) {
    int e = veyratun_require_guest_authority();
    if (e) return saved_close(writer, e);
    struct stat st;
    int flags = fcntl(writer, F_GETFL);
    if (fstat(writer, &st) || flags < 0) return saved_close(writer, errno);
    if (!S_ISFIFO(st.st_mode) || st.st_uid != 0 || (flags & O_ACCMODE) != O_WRONLY) return saved_close(writer, EPERM);
    if (fcntl(writer, F_SETNOSIGPIPE, 1)) return saved_close(writer, errno);
    ssize_t count;
    do { count = write(writer, "C", 1); } while (count < 0 && errno == EINTR);
    return saved_close(writer, count == 1 ? 0 : (count < 0 ? errno : EIO));
}

int veyratun_child_matches(pid_t pid, uid_t uid, gid_t gid, enum veyratun_engine_role role) {
    const char *expected = engine_path(role);
    if (!expected || pid <= 1 || uid == 0 || gid == 0) return EINVAL;
    struct proc_bsdinfo info = {0};
    int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
    if (n != sizeof(info)) return errno ? errno : ESRCH;
    if (info.pbi_uid != uid || info.pbi_ruid != uid || info.pbi_svuid != uid ||
        info.pbi_gid != gid || info.pbi_rgid != gid || info.pbi_svgid != gid ||
        info.pbi_ppid != (uint32_t)getpid()) return EPERM;
    char actual[PROC_PIDPATHINFO_MAXSIZE] = {0};
    if (proc_pidpath(pid, actual, sizeof(actual)) <= 0) return errno ? errno : ESRCH;
    return strcmp(actual, expected) ? EPERM : 0;
}

/* Verified Apple XNU ABI, absent from public SDK sys/proc_info.h.
 * https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/proc_info_private.h
 * Observed SHA256 ccc01e88d5bf47bc9c3f5ba3a25c3e6202bbcd7b86aa967af31d714657571c3b
 * Apple marks this exact 56-byte structure API. Refuse any other returned size.
 */
struct veyra_proc_uniqueinfo {
    uint8_t executable_uuid[16];
    uint64_t unique_id;
    uint64_t parent_unique_id;
    int32_t pid_version;
    int32_t original_parent_pid_version;
    uint64_t reserved2;
    uint64_t reserved3;
};
_Static_assert(sizeof(struct veyra_proc_uniqueinfo) == 56, "Unexpected Darwin process identity ABI");
#define VEYRA_PROC_PIDUNIQIDENTIFIERINFO 17

static int read_launch_transition(const struct veyratun_launch_receipt *r, bool initial,
                                   struct veyratun_process_receipt *out) {
    struct veyra_proc_uniqueinfo first = {0}, last = {0};
    if (proc_pidinfo(r->pid, VEYRA_PROC_PIDUNIQIDENTIFIERINFO, 0, &first, sizeof(first)) != sizeof(first)) return errno ? errno : ENOTSUP;
    struct proc_bsdinfo info = {0};
    if (proc_pidinfo(r->pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return errno ? errno : ESRCH;
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    if (proc_pidpath(r->pid, path, sizeof(path)) <= 0) return errno ? errno : ESRCH;
    if (proc_pidinfo(r->pid, VEYRA_PROC_PIDUNIQIDENTIFIERINFO, 0, &last, sizeof(last)) != sizeof(last)) return errno ? errno : ESRCH;
    if (!first.unique_id || memcmp(&first, &last, sizeof(first))) return ESTALE;
    bool launcher = !strcmp(path, VEYRATUN_LAUNCHER_PATH);
    bool engine = !strcmp(path, engine_path((enum veyratun_engine_role)r->role));
    bool root_ids = info.pbi_uid == 0 && info.pbi_ruid == 0 && info.pbi_svuid == 0;
    bool engine_ids = info.pbi_uid == r->engine_uid && info.pbi_ruid == r->engine_uid && info.pbi_svuid == r->engine_uid;
    bool root_group = info.pbi_gid == 0 && info.pbi_rgid == 0 && info.pbi_svgid == 0;
    bool engine_group = info.pbi_gid == r->engine_gid && info.pbi_rgid == r->engine_gid && info.pbi_svgid == r->engine_gid;
    if (initial) {
        if (!launcher || !root_ids || !root_group || info.pbi_ppid != (uint32_t)getpid()) return EPERM;
    } else {
        if (first.unique_id != r->unique_id || info.pbi_start_tvsec != r->start_seconds ||
            info.pbi_start_tvusec != r->start_microseconds) return ESTALE;
        /* Only our one root launcher may be in a partial credential drop.
         * It has no core code/network and shares recorded executable UUID.
         */
        bool allowed_launcher = launcher && first.pid_version == r->launcher_pid_version &&
            !memcmp(first.executable_uuid, r->launcher_executable_uuid, 16) &&
            ((root_ids && (root_group || engine_group)) || (engine_ids && engine_group));
        bool allowed_engine = engine && engine_ids && engine_group;
        if (!allowed_launcher && !allowed_engine) return EPERM;
    }
    memset(out, 0, sizeof(*out));
    out->pid = r->pid; out->uid = info.pbi_uid; out->gid = info.pbi_gid; out->role = r->role;
    out->unique_id = first.unique_id; out->pid_version = first.pid_version;
    memcpy(out->executable_uuid, first.executable_uuid, sizeof(out->executable_uuid));
    out->start_seconds = info.pbi_start_tvsec; out->start_microseconds = info.pbi_start_tvusec;
    return 0;
}
static int capture_launch_receipt(pid_t pid, uid_t uid, gid_t gid, enum veyratun_engine_role role,
                                  struct veyratun_launch_receipt *out) {
    struct veyratun_launch_receipt r = { .pid = pid, .engine_uid = uid, .engine_gid = gid, .role = role };
    struct veyratun_process_receipt actual;
    int e = read_launch_transition(&r, true, &actual);
    if (e) return e;
    r.unique_id = actual.unique_id; r.launcher_pid_version = actual.pid_version;
    memcpy(r.launcher_executable_uuid, actual.executable_uuid, sizeof(r.launcher_executable_uuid));
    r.start_seconds = actual.start_seconds; r.start_microseconds = actual.start_microseconds;
    *out = r;
    return 0;
}

static int read_process_receipt(pid_t pid, uid_t uid, gid_t gid,
                                 enum veyratun_engine_role role, bool direct_child,
                                 struct veyratun_process_receipt *out) {
    if (!out || pid <= 1 || !engine_path(role)) return EINVAL;
    struct veyra_proc_uniqueinfo first = {0}, last = {0};
    if (proc_pidinfo(pid, VEYRA_PROC_PIDUNIQIDENTIFIERINFO, 0, &first, sizeof(first)) != sizeof(first)) return errno ? errno : ENOTSUP;
    struct proc_bsdinfo info = {0};
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return errno ? errno : ESRCH;
    if (info.pbi_uid != uid || info.pbi_ruid != uid || info.pbi_svuid != uid ||
        info.pbi_gid != gid || info.pbi_rgid != gid || info.pbi_svgid != gid ||
        (direct_child && info.pbi_ppid != (uint32_t)getpid())) return EPERM;
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    if (proc_pidpath(pid, path, sizeof(path)) <= 0) return errno ? errno : ESRCH;
    if (strcmp(path, engine_path(role))) return EPERM;
    if (proc_pidinfo(pid, VEYRA_PROC_PIDUNIQIDENTIFIERINFO, 0, &last, sizeof(last)) != sizeof(last)) return errno ? errno : ESRCH;
    if (!first.unique_id || memcmp(&first, &last, sizeof(first))) return ESTALE;
    memset(out, 0, sizeof(*out));
    out->pid = pid; out->uid = uid; out->gid = gid; out->role = role;
    out->unique_id = first.unique_id; out->pid_version = first.pid_version;
    memcpy(out->executable_uuid, first.executable_uuid, sizeof(out->executable_uuid));
    out->start_seconds = info.pbi_start_tvsec; out->start_microseconds = info.pbi_start_tvusec;
    return 0;
}
static bool same_receipt(const struct veyratun_process_receipt *a, const struct veyratun_process_receipt *b) {
    return a->pid == b->pid && a->uid == b->uid && a->gid == b->gid && a->role == b->role &&
        a->unique_id == b->unique_id && a->pid_version == b->pid_version &&
        a->start_seconds == b->start_seconds && a->start_microseconds == b->start_microseconds &&
        !memcmp(a->executable_uuid, b->executable_uuid, sizeof(a->executable_uuid));
}
int veyratun_capture_process_receipt(pid_t pid, uid_t uid, gid_t gid,
                                    enum veyratun_engine_role role,
                                    struct veyratun_process_receipt *out) {
    if (!out) return EINVAL;
    memset(out, 0, sizeof(*out));
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = veyratun_validate_identity(uid, gid))) return e;
    return read_process_receipt(pid, uid, gid, role, true, out);
}
static int task_receipt_matches(mach_port_t task, const struct veyratun_process_receipt *r) {
    audit_token_t token;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t k = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&token, &count);
    if (k != KERN_SUCCESS || count != TASK_AUDIT_TOKEN_COUNT) return EACCES;
    return audit_token_to_pid(token) == r->pid && audit_token_to_pidversion(token) == r->pid_version &&
        audit_token_to_euid(token) == r->uid && audit_token_to_ruid(token) == r->uid &&
        audit_token_to_egid(token) == r->gid && audit_token_to_rgid(token) == r->gid ? 0 : ESTALE;
}
int veyratun_terminate_orphan(const struct veyratun_process_receipt *r) {
    if (!r || r->pid <= 1 || !r->unique_id || !r->start_seconds || !engine_path((enum veyratun_engine_role)r->role)) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = veyratun_validate_identity(r->uid, r->gid))) return e;
    if ((e = trusted_executable(engine_path((enum veyratun_engine_role)r->role)))) return e;
    struct veyratun_process_receipt actual;
    e = read_process_receipt(r->pid, r->uid, r->gid, (enum veyratun_engine_role)r->role, false, &actual);
    if (e) return e;
    if (!same_receipt(r, &actual)) return ESTALE;
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t k = task_for_pid(mach_task_self(), r->pid, &task);
    if (k != KERN_SUCCESS || task == MACH_PORT_NULL) return EACCES;
    e = task_receipt_matches(task, r);
    if (!e) e = read_process_receipt(r->pid, r->uid, r->gid, (enum veyratun_engine_role)r->role, false, &actual);
    if (!e && !same_receipt(r, &actual)) e = ESTALE;
    if (!e) e = task_receipt_matches(task, r);
    if (!e && task_terminate(task) != KERN_SUCCESS) e = EIO;
    mach_port_deallocate(mach_task_self(), task);
    return e;
}

int veyratun_terminate_launch(const struct veyratun_launch_receipt *r) {
    if (!r || r->pid <= 1 || !r->unique_id || !r->start_seconds ||
        !engine_path((enum veyratun_engine_role)r->role)) return EINVAL;
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = veyratun_validate_identity(r->engine_uid, r->engine_gid)) ||
        (e = trusted_executable(VEYRATUN_LAUNCHER_PATH)) ||
        (e = trusted_executable(engine_path((enum veyratun_engine_role)r->role)))) return e;
    struct veyratun_process_receipt before, after;
    if ((e = read_launch_transition(r, false, &before))) return e;
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t k = task_for_pid(mach_task_self(), r->pid, &task);
    if (k != KERN_SUCCESS || task == MACH_PORT_NULL) return EACCES;
    e = task_receipt_matches(task, &before);
    if (!e) e = read_launch_transition(r, false, &after);
    if (!e && !same_receipt(&before, &after)) e = ESTALE;
    if (!e) e = task_receipt_matches(task, &before);
    if (!e && task_terminate(task) != KERN_SUCCESS) e = EIO;
    mach_port_deallocate(mach_task_self(), task);
    return e;
}

int veyratun_launch_presence(const struct veyratun_launch_receipt *r, int *present_out) {
    if (!r || !present_out || r->pid <= 1 || !r->unique_id || !r->start_seconds ||
        !engine_path((enum veyratun_engine_role)r->role)) return EINVAL;
    *present_out = 1; /* unknown/failure must never release the PF barrier */
    int e = veyratun_require_guest_authority();
    if (e) return e;
    if ((e = veyratun_validate_identity(r->engine_uid, r->engine_gid))) return e;
    struct veyra_proc_uniqueinfo unique = {0};
    errno = 0;
    int count = proc_pidinfo(r->pid, VEYRA_PROC_PIDUNIQIDENTIFIERINFO, 0, &unique, sizeof(unique));
    if (count != sizeof(unique)) {
        if (errno == ESRCH) { *present_out = 0; return 0; }
        return errno ? errno : EIO;
    }
    if (unique.unique_id != r->unique_id) { *present_out = 0; return 0; }
    struct veyratun_process_receipt actual;
    if ((e = read_launch_transition(r, false, &actual))) return e;
    return 0;
}

static unsigned parse_unsigned(const char *s) {
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(s, &end, 10);
    if (!*s || *s == '-' || *s == '+' || !end || *end || errno || value > UINT_MAX) _exit(64);
    return (unsigned)value;
}
static int await_launch_commit(int reader) {
    struct stat st;
    if (fstat(reader, &st) || !S_ISFIFO(st.st_mode) || st.st_uid != 0) return EPERM;
    int flags = fcntl(reader, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY) return EPERM;
    int64_t now = monotonic_ms();
    if (now < 0) return EIO;
    int64_t deadline = now + 30000;
    for (;;) {
        now = monotonic_ms();
        if (now < 0) return EIO;
        if (now >= deadline) return ETIMEDOUT;
        struct pollfd p = { .fd = reader, .events = POLLIN };
        int n = poll(&p, 1, (int)(deadline - now));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n == 0 ? ETIMEDOUT : errno;
        if (!(p.revents & (POLLIN | POLLHUP))) return EIO;
        char commit;
        ssize_t count = read(reader, &commit, 1);
        if (count < 0 && errno == EINTR) continue;
        return count == 1 && commit == 'C' ? 0 : ECANCELED;
    }
}
static _Noreturn void launcher_failed(const char *step, int reason, int status) {
    os_log_error(OS_LOG_DEFAULT, "Veyra launcher stopped at %{public}s (errno %{public}d)", step, reason);
    _exit(status);
}

_Noreturn void veyratun_core_launcher_main(int argc, char *argv[]) {
    if (argc != 8 || strcmp(argv[1], "--guest-core") || geteuid() != 0) _exit(77);
    int launch_error = veyratun_require_guest_authority();
    if (launch_error) launcher_failed("machine-authority", launch_error, 77);
    if ((launch_error = require_dev_null(STDOUT_FILENO)) || (launch_error = require_dev_null(STDERR_FILENO)))
        launcher_failed("output-descriptor", launch_error, 77);
    if ((launch_error = await_launch_commit(5))) launcher_failed("durable-start-gate", launch_error, 75);
    close(5);
    /* Revalidate authorization after the durable journal gate, before exec. */
    if ((launch_error = veyratun_require_guest_authority())) launcher_failed("committed-machine-authority", launch_error, 77);
    enum veyratun_engine_role role = (enum veyratun_engine_role)parse_unsigned(argv[2]);
    uid_t uid = (uid_t)parse_unsigned(argv[3]);
    gid_t gid = (gid_t)parse_unsigned(argv[4]);
    const char *engine = engine_path(role);
    if (!engine) launcher_failed("core-role", EINVAL, 77);
    if ((launch_error = validate_egress_interface(argv[7], role == VEYRATUN_ROLE_COREDNS)))
        launcher_failed("physical-interface", launch_error, 77);
    if ((launch_error = veyratun_validate_identity(uid, gid))) launcher_failed("dedicated-account", launch_error, 77);
    if ((launch_error = trusted_executable(engine))) launcher_failed("core-executable", launch_error, 77);
    if ((launch_error = private_runtime(argv[5], argv[6], uid, gid))) launcher_failed("private-runtime", launch_error, 77);
    if (role == VEYRATUN_ROLE_MIHOMO) {
        char name[IFNAMSIZ];
        if ((launch_error = veyratun_name(VEYRATUN_CORE_FD, name, sizeof(name))))
            launcher_failed("tunnel-descriptor", launch_error, 77);
        /* Core must receive fd3 across the second exec. */
        if (fcntl(VEYRATUN_CORE_FD, F_SETFD, 0)) _exit(71);
    } else close(VEYRATUN_CORE_FD);
    /* Keep root-owned generation directories/configs immutable and private.
     * Only this read-only, already-validated regular config FD crosses drop.
     * Generation reload is a restart, not a core file/config reload command.
     */
    int config_fd = open_root_config(argv[6], gid);
    if (config_fd < 0) launcher_failed("configuration-descriptor", errno, 77);
    if (config_fd != 4) {
        if (dup2(config_fd, 4) < 0) _exit(71);
        close(config_fd);
    }
    if (fcntl(4, F_SETFD, 0)) _exit(71);
    /* No core code, plugins, shell, environment, or root sockets before drop. */
    umask(0077);
    /* Change the effective primary GID before replacing the group list:
     * Darwin group APIs can preserve or return the current effective GID. */
    if (setgid(gid) || setgroups(1, &gid) || setuid(uid)) launcher_failed("credential-drop", errno, 77);
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
        launcher_failed("credential-verification", EPERM, 77);
    gid_t groups[32];
    // The _DARWIN_C_SOURCE libc extension queries Directory Services, not
    // the post-drop group vector. Bind explicitly to the POSIX kernel call.
    extern int kernel_getgroups(int, gid_t *) __asm("_getgroups");
    int count = kernel_getgroups(32, groups);
    if (count <= 0 || count > 32) launcher_failed("group-vector", EPERM, 77);
    for (int i = 0; i < count; i++) if (groups[i] != gid) launcher_failed("group-membership", EPERM, 77);
    if (chdir(argv[5])) launcher_failed("private-working-directory", errno, 72);
    char home[PATH_MAX + 6];
    if (snprintf(home, sizeof(home), "HOME=%s", argv[5]) >= (int)sizeof(home)) _exit(64);
    char egress[sizeof("VEYRA_EGRESS_INTERFACE=") + IFNAMSIZ];
    if (role == VEYRATUN_ROLE_COREDNS &&
        snprintf(egress, sizeof(egress), "VEYRA_EGRESS_INTERFACE=%s", argv[7]) >= (int)sizeof(egress)) _exit(64);
    /* Only the dedicated, capability-verified CoreDNS variant receives this
     * one fixed contract entry, constructed AFTER all root credentials drop.
     */
    char *env[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", home, "GOMAXPROCS=2",
                    role == VEYRATUN_ROLE_COREDNS ? egress : NULL, NULL };
    char *mihomo[] = { (char *)engine, "-d", argv[5], "-f", "/dev/fd/4", NULL };
    char *coredns[] = { (char *)engine, "-conf", "/dev/fd/4", NULL };
    execve(engine, role == VEYRATUN_ROLE_MIHOMO ? mihomo : coredns, env);
    launcher_failed("core-exec", errno, 71);
}
