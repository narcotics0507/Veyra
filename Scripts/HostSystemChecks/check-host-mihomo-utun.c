// HOST-TEST-ONLY Darwin one-shot; never install/setuid or use as a product launcher.
#include <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/spawn.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LOCAL "192.0.2.249"
#define PEER "192.0.2.250"
#define PEER_PORT 61043
#define CORE_SIZE 56698738
#define CORE_SHA "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
#define WINDOW_MS 15000
#define NOBODY_UID ((uid_t)-2) // Darwin's built-in nobody, not the operator.
#define NOBODY_GID ((gid_t)-2)

// With _DARWIN_C_SOURCE, libc's getgroups$DARWIN_EXTSN queries the account
// database. Verify the process's actual kernel credential with the POSIX symbol.
extern int host_kernel_getgroups(int, gid_t *) __asm("_getgroups");

static volatile sig_atomic_t stopped, owned_tun = -1, engine_lifeline = -1;
static unsigned char nonce[16];

static void close_owned(volatile sig_atomic_t *fd) {
    int old = *fd;
    *fd = -1;
    if (old >= 0) close(old);
}

// The two closures remove the root reference and revoke the engine's lease.
static void stop(int signo) {
    (void)signo;
    int saved = errno;
    stopped = 1;
    close_owned(&engine_lifeline);
    close_owned(&owned_tun);
    errno = saved;
}

static int64_t now_ms(void) {
    return (int64_t)(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000);
}

static struct sockaddr_in address(const char *ip, uint16_t port) {
    return (struct sockaddr_in){ .sin_len = sizeof(struct sockaddr_in), .sin_family = AF_INET,
                               .sin_port = htons(port), .sin_addr.s_addr = inet_addr(ip) };
}

static size_t transfer_count(int fd, void *data, size_t size, bool sending) {
    unsigned char *p = data;
    size_t done = 0;
    while (done < size) {
        ssize_t n = sending ? write(fd, p + done, size - done) : read(fd, p + done, size - done);
        if (n <= 0) break;
        done += (size_t)n;
    }
    return done;
}

static bool transfer(int fd, void *data, size_t size, bool sending) {
    return transfer_count(fd, data, size, sending) == size;
}

static void hex(const unsigned char *bytes, size_t n, char *text) {
    static const char alphabet[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        text[2*i] = alphabet[bytes[i] >> 4];
        text[2*i+1] = alphabet[bytes[i] & 15];
    }
    text[2*n] = 0;
}

// stdin must be a regular file opened by the operator before privilege elevation.
// Hash the root-owned, O_EXCL copy, not a mutable workspace pathname or inode.
static bool stage_core(const char *file) {
    struct stat st;
    if (fstat(STDIN_FILENO, &st) || !S_ISREG(st.st_mode) || st.st_size != CORE_SIZE ||
        lseek(STDIN_FILENO, 0, SEEK_SET) != 0) return false;
    int fd = open(file, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600);
    if (fd < 0) return false;
    bool ok = false;
    char data[65536];
    for (size_t n = CORE_SIZE; n && !stopped;) {
        size_t size = n < sizeof(data) ? n : sizeof(data);
        if (!transfer(STDIN_FILENO, data, size, false) || !transfer(fd, data, size, true)) goto done;
        n -= size;
    }
    if (stopped) goto done;
    const void *map = mmap(NULL, CORE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) goto done;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char actual[2 * sizeof(digest) + 1];
    CC_SHA256(map, CORE_SIZE, digest);
    munmap((void *)map, CORE_SIZE);
    hex(digest, sizeof(digest), actual);
    ok = !strcmp(actual, CORE_SHA) && !fchmod(fd, 0555);
done:
    return close(fd) == 0 && ok;
}

static bool unused_addresses(void) {
    struct ifaddrs *head;
    if (getifaddrs(&head)) return false;
    bool unused = true;
    for (const struct ifaddrs *a = head; a && unused; a = a->ifa_next) {
        const struct sockaddr *values[] = {a->ifa_addr, (a->ifa_flags & IFF_POINTOPOINT) ? a->ifa_dstaddr : NULL};
        for (unsigned i = 0; i < 2; ++i) {
            const struct sockaddr *s = values[i];
            if (!s || s->sa_family != AF_INET || s->sa_len < sizeof(struct sockaddr_in)) continue;
            uint32_t ip = ((const struct sockaddr_in *)(const void *)s)->sin_addr.s_addr;
            if (ip == inet_addr(LOCAL) || ip == inet_addr(PEER)) unused = false;
        }
    }
    freeifaddrs(head);
    return unused;
}

// Read-only route snapshot. Leave defaults and broader aggregate routes alone;
// refuse /24-or-narrower conflicts and verify the exact owned peer /32.
static bool routes(unsigned owner) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP2, 0};
    size_t size = 0;
    if (sysctl(mib, 6, NULL, &size, NULL, 0) || !size || size > 4 * 1024 * 1024) return false;
    unsigned char *data = malloc(size);
    if (!data) return false;
    bool ok = !sysctl(mib, 6, data, &size, NULL, 0), found = false;
    for (size_t pos = 0; ok && pos < size;) {
        struct rt_msghdr2 h;
        if (size - pos < sizeof(h)) { ok = false; break; }
        memcpy(&h, data + pos, sizeof(h));
        if (h.rtm_msglen < sizeof(h) || h.rtm_msglen > size - pos || h.rtm_version != RTM_VERSION) {
            ok = false; break;
        }
        uint32_t dst = 0, mask = (h.rtm_flags & RTF_HOST) ? UINT32_MAX : 0;
        bool ipv4 = false;
        size_t field = pos + sizeof(h), end = pos + h.rtm_msglen;
        for (unsigned i = 0; i <= RTAX_NETMASK; ++i) {
            if (!(h.rtm_addrs & (1 << i))) continue;
            if (end - field < 4) { ok = false; break; }
            const unsigned char *sa = data + field;
            size_t len = sa[0], padded = len ? (len + 3) & ~(size_t)3 : 4;
            if (padded > end - field) { ok = false; break; }
            if (i == RTAX_DST && len >= 8 && sa[1] == AF_INET) {
                memcpy(&dst, sa + 4, 4);
                ipv4 = true;
            } else if (i == RTAX_NETMASK && len && !(h.rtm_flags & RTF_HOST)) {
                for (size_t j = 4; j < len && j < 8; ++j) ((unsigned char *)&mask)[j - 4] = sa[j];
            }
            field += padded;
        }
        pos = end;
        if (!ipv4 || (ntohl(mask) & UINT32_C(0xffffff00)) != UINT32_C(0xffffff00)) continue;
        if ((inet_addr(PEER) & mask) == (dst & mask)) {
            if (!owner || h.rtm_index != owner || dst != inet_addr(PEER) || mask != UINT32_MAX ||
                !(h.rtm_flags & RTF_UP) || (h.rtm_flags & RTF_GATEWAY)) ok = false;
            else found = true;
        }
        if (!owner && (inet_addr(LOCAL) & mask) == (dst & mask)) ok = false;
    }
    free(data);
    return ok && (!owner || found);
}

static int new_utun(char name[IFNAMSIZ]) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -1;
    struct ctl_info ctl = {0};
    strlcpy(ctl.ctl_name, UTUN_CONTROL_NAME, sizeof(ctl.ctl_name));
    struct sockaddr_ctl sa = { .sc_len = sizeof(sa), .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL };
    socklen_t len = IFNAMSIZ;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && ioctl(fd, CTLIOCGINFO, &ctl) == 0) {
        sa.sc_id = ctl.ctl_id;
        if (connect(fd, (const void *)&sa, sizeof(sa)) == 0 &&
            getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len) == 0 &&
            len >= 6 && len <= IFNAMSIZ && memchr(name, 0, len) && !strncmp(name, "utun", 4) &&
            name[4] && strspn(name + 4, "0123456789") == strlen(name + 4)) return fd;
    }
    close(fd);
    name[0] = 0;
    return -1;
}

static bool configure_utun(const char *name) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifaliasreq a = {0};
    struct ifreq r = {0};
    strlcpy(a.ifra_name, name, sizeof(a.ifra_name));
    strlcpy(r.ifr_name, name, sizeof(r.ifr_name));
    struct sockaddr_in local = address(LOCAL, 0), peer = address(PEER, 0), mask = address("255.255.255.255", 0);
    memcpy(&a.ifra_addr, &local, sizeof(local));
    memcpy(&a.ifra_broadaddr, &peer, sizeof(peer));
    memcpy(&a.ifra_mask, &mask, sizeof(mask));
    r.ifr_mtu = 1500;
    bool ok = !stopped && !ioctl(fd, SIOCSIFMTU, &r) && !ioctl(fd, SIOCAIFADDR, &a) &&
        !ioctl(fd, SIOCGIFFLAGS, &r) && (r.ifr_flags & IFF_POINTOPOINT);
    if (ok) {
        r.ifr_flags |= IFF_UP;
        ok = !stopped && !ioctl(fd, SIOCSIFFLAGS, &r);
    }
    close(fd);
    return ok;
}

static bool write_config(const char *file, const char *name, uint16_t port) {
    int fd = open(file, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_WRONLY, 0600);
    if (fd < 0) return false;
    bool ok = dprintf(fd,
        "mode: rule\nlog-level: info\nipv6: false\nfind-process-mode: off\n"
        "geo-auto-update: false\ndns: {enable: false, use-system-hosts: false}\n"
        "profile: {store-selected: false, store-fake-ip: false}\n"
        "tun:\n  enable: true\n  device: %s\n  file-descriptor: 3\n  stack: gvisor\n"
        "  inet4-address: [" LOCAL "/30]\n  inet6-address: []\n  mtu: 1500\n"
        "  auto-route: false\n  auto-redirect: false\n  auto-detect-interface: false\n"
        "  dns-mode: disabled\n  dns-hijack: []\n  recvmsgx: false\n  sendmsgx: false\n"
        "proxies:\n  - {name: host-fixture, type: socks5, server: 127.0.0.1, port: %u}\n"
        "rules: [\"IP-CIDR," PEER "/32,host-fixture,no-resolve\", \"MATCH,REJECT\"]\n",
        name, (unsigned)port) > 0 && !fchmod(fd, 0444);
    return close(fd) == 0 && ok;
}

static void child_error(const char *stage, int code, int status) {
    dprintf(STDERR_FILENO, "HOST-TEST-ONLY child failure: %s (errno=%d)\n", stage, code);
    _exit(status);
}

static void drop(void) {
    const gid_t sole_group = NOBODY_GID;
    // Establish the target effective GID before replacing the group list.
    // Darwin group APIs can preserve or return the current effective GID.
    if (setgid(NOBODY_GID)) child_error("setgid", errno, 77);
    if (setgroups(1, &sole_group)) child_error("setgroups", errno, 77);
    if (setuid(NOBODY_UID)) child_error("setuid", errno, 77);
    if (getuid() != NOBODY_UID || geteuid() != NOBODY_UID ||
        getgid() != NOBODY_GID || getegid() != NOBODY_GID) child_error("user/group verification", 0, 77);
    gid_t groups[32];
    int n = host_kernel_getgroups(32, groups);
    if (n <= 0 || n > 32) child_error("getgroups", n < 0 ? errno : 0, 77);
    for (int i = 0; i < n; i++) {
        if (groups[i] != sole_group) child_error("unexpected supplementary group", 0, 77);
    }
}

static void worker(void) {
    signal(SIGALRM, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    alarm(15);
    drop();
}

static void reply_bytes(unsigned char reply[sizeof(nonce)]) {
    for (size_t i = 0; i < sizeof(nonce); ++i) reply[i] = nonce[i] ^ 0xa5;
}

static bool socks_session(int fd) {
    unsigned char greet[2], methods[16], choice[] = {5, 0}, request[10];
    unsigned char success[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0}, received[sizeof(nonce)], reply[sizeof(nonce)];
    struct sockaddr_in peer = address(PEER, PEER_PORT);
    reply_bytes(reply);
    if (!transfer(fd, greet, sizeof(greet), false) || greet[0] != 5 || !greet[1] || greet[1] > sizeof(methods) ||
        !transfer(fd, methods, greet[1], false) || !memchr(methods, 0, greet[1]) ||
        !transfer(fd, choice, sizeof(choice), true) || !transfer(fd, request, sizeof(request), false) ||
        memcmp(request, "\x05\x01\x00\x01", 4) || memcmp(request + 4, &peer.sin_addr, 4) ||
        memcmp(request + 8, &peer.sin_port, 2) || !transfer(fd, success, sizeof(success), true)) return false;
    size_t rx = transfer_count(fd, received, sizeof(received), false);
    if (rx != sizeof(received) || memcmp(received, nonce, sizeof(nonce))) return false;
    size_t tx = transfer_count(fd, reply, sizeof(reply), true);
    return tx == sizeof(reply) && dprintf(STDOUT_FILENO,
        "SOCKS5 CONNECT " PEER ":%u observed=1; proxy payload RX/TX=%zu/%zu\n", PEER_PORT, rx, tx) > 0;
}

static void run_proxy(int report) {
    worker();
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = address("127.0.0.1", 0);
    socklen_t len = sizeof(here);
    if (fd < 0) child_error("SOCKS5 socket", errno, 1);
    if (bind(fd, (const void *)&here, sizeof(here))) child_error("SOCKS5 bind", errno, 1);
    if (listen(fd, 1)) child_error("SOCKS5 listen", errno, 1);
    if (getsockname(fd, (void *)&here, &len)) child_error("SOCKS5 getsockname", errno, 1);
    if (!transfer(report, &here.sin_port, sizeof(here.sin_port), true)) child_error("SOCKS5 readiness pipe", errno, 1);
    close(report);
    int stream = accept(fd, NULL, NULL);
    close(fd);
    if (stream < 0 || !socks_session(stream)) _exit(1);
    close(stream);
    _exit(0);
}

static bool app_exchange(int fd) {
    unsigned char received[sizeof(nonce)], expected[sizeof(nonce)];
    reply_bytes(expected);
    size_t tx = transfer_count(fd, nonce, sizeof(nonce), true);
    if (tx != sizeof(nonce)) return false;
    size_t rx = transfer_count(fd, received, sizeof(received), false);
    return rx == sizeof(received) && !memcmp(received, expected, sizeof(expected)) &&
        dprintf(STDOUT_FILENO, "TCP application payload TX/RX=%zu/%zu\n", tx, rx) > 0;
}

static void run_app(unsigned index, int64_t deadline) {
    worker();
    struct sockaddr_in local = address(LOCAL, 0), peer = address(PEER, PEER_PORT);
    while (now_ms() + 650 < deadline) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) ||
            bind(fd, (const void *)&local, sizeof(local)) || fcntl(fd, F_SETFL, O_NONBLOCK)) _exit(1);
        bool ready = !connect(fd, (const void *)&peer, sizeof(peer));
        if (!ready && errno == EINPROGRESS) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            int error = 0;
            socklen_t len = sizeof(error);
            ready = poll(&p, 1, 600) == 1 && !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error;
        }
        if (ready) _exit(!(!fcntl(fd, F_SETFL, 0) && app_exchange(fd)));
        close(fd);
        usleep(50000);
    }
    _exit(1);
}

// Only this already-dropped child spawns/reaps Mihomo. The lifeline is not
// inherited by Mihomo; losing the root process (even SIGKILL) closes the lease.
static void supervise(int life, int tun, const char *dir, const char *engine, const char *config, int64_t deadline) {
    // Root's alarm is not inherited. Ignore the root's cleanup signals here
    // so the root handler can revoke the lease without orphaning the engine.
    signal(SIGALRM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    drop();
    if (chdir(dir)) _exit(72);
    struct pollfd p = { .fd = life, .events = POLLIN };
    if (poll(&p, 1, 0) != 0 || now_ms() >= deadline) _exit(75);
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&actions) || posix_spawnattr_init(&attr) ||
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_addinherit_np(&actions, STDOUT_FILENO) ||
        posix_spawn_file_actions_addinherit_np(&actions, STDERR_FILENO) ||
        posix_spawn_file_actions_adddup2(&actions, tun, 3)) _exit(71);
    char home[128];
    if (snprintf(home, sizeof(home), "HOME=%s", dir) >= (int)sizeof(home)) _exit(71);
    char *env[] = { "PATH=/usr/bin:/bin", "LANG=C", home, "GOMAXPROCS=2", NULL };
    char *args[] = { (char *)engine, "-d", (char *)dir, "-f", (char *)config, NULL };
    pid_t engine_pid;
    int error = posix_spawn(&engine_pid, engine, &actions, &attr, args, env);
    close(tun);
    if (error) {
        dprintf(STDERR_FILENO, "Mihomo spawn failed: %s\n", strerror(error));
        _exit(71);
    }
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) break;
        if (poll(&p, 1, (int)left) >= 0 || errno != EINTR) break;
    }
    // No earlier wait/reap: even an exited child's PID cannot be recycled here.
    kill(engine_pid, SIGKILL);
    int status;
    pid_t reaped;
    do { reaped = waitpid(engine_pid, &status, 0); } while (reaped < 0 && errno == EINTR);
    _exit(reaped == engine_pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? 0 : 1);
}

static int outcome(pid_t pid) {
    siginfo_t info = {0};
    if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT)) return -1;
    if (!info.si_pid) return 0;
    return info.si_code == CLD_EXITED && info.si_status == 0 ? 1 : -1;
}

static bool finish(pid_t pid, bool kill_first, bool require_success) {
    if (pid <= 0) return true;
    if (kill_first) kill(pid, SIGKILL);
    int64_t deadline = now_ms() + 650;
    do {
        int status;
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid) return !require_success || (WIFEXITED(status) && WEXITSTATUS(status) == 0);
        if (result < 0 && errno != EINTR) return false;
        usleep(10000);
    } while (now_ms() < deadline);
    return false;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--check-route-baseline") && getuid() && geteuid()) {
        bool ok = unused_addresses() && routes(0);
        puts(ok ? "PASS read-only TEST-NET baseline: no reserved addresses or /24-or-narrower conflicts."
                : "UNVERIFIED read-only TEST-NET baseline: address/route conflict or snapshot failure.");
        return !ok;
    }
    bool manual = argc == 2 && !strcmp(argv[1], "--one-shot");
#ifdef VEYRA_HOST_APPROVAL_CORE
    bool native = argc == 2 && !strcmp(argv[1], "--approved-operator");
    // Authorization Services can deliver effective root with the caller's real UID.
    // Normalize only that already-authorized path; a non-root process cannot enter it.
    if (native && geteuid() == 0 && getuid() != 0 && setuid(0) != 0) {
        dprintf(STDOUT_FILENO, "Native administrator identity could not be established (errno=%d).\n", errno);
        return 77;
    }
#else
    bool native = false;
#endif
    if ((!manual && !native) || getuid() || geteuid()) {
        fputs("HOST-TEST-ONLY: explicit --one-shot as administrator, with the pinned Mihomo binary on stdin.\n", stderr);
        return 77;
    }
#ifdef VEYRA_HOST_APPROVAL_CORE
    if (native) {
        // Only the locally compiled, fixed input is opened here. stage_core
        // still validates exact size and bytes before any networking begins.
        if (dup2(STDOUT_FILENO, STDERR_FILENO) < 0) return 1;
        int fd = open(VEYRA_HOST_APPROVAL_CORE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0 || (fd != STDIN_FILENO && dup2(fd, STDIN_FILENO) < 0)) {
            fputs("UNVERIFIED host Mihomo utun: fixed engine input unavailable; no network changes.\n", stderr);
            return 1;
        }
        if (fd != STDIN_FILENO) close(fd);
    }
#endif
    // Explicitly retain child statuses even if the calling environment ignored SIGCHLD.
    signal(SIGCHLD, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);
    if (fcntl(STDOUT_FILENO, F_GETFD) < 0 || fcntl(STDERR_FILENO, F_GETFD) < 0) return 1;
    struct sigaction action = { .sa_handler = stop };
    const int signals[] = {SIGALRM, SIGINT, SIGTERM, SIGHUP, SIGTSTP};
    sigset_t unblocked;
    sigemptyset(&unblocked);
    sigfillset(&action.sa_mask);
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); ++i) {
        sigaddset(&unblocked, signals[i]);
        if (sigaction(signals[i], &action, NULL)) return 1;
    }
    if (sigprocmask(SIG_UNBLOCK, &unblocked, NULL)) return 1;
    alarm(WINDOW_MS / 1000);
    int64_t deadline = now_ms() + WINDOW_MS;
    umask(0077);
    char dir[] = "/private/tmp/veyra-mihomo-host.XXXXXXXX", core[128], config[128], name[IFNAMSIZ] = {0};
    if (!mkdtemp(dir)) { perror("private staging directory"); return 1; }
    snprintf(core, sizeof(core), "%s/mihomo", dir);
    snprintf(config, sizeof(config), "%s/config.yaml", dir);
    bool pass = false, clean = true;
    pid_t proxy = -1, supervisor = -1, app = -1;
    int report[2] = {-1, -1}, life[2] = {-1, -1};
    const char *stage = "pinned-engine-staging";
    if (!stage_core(core) || chmod(dir, 0755) || stopped) goto cleanup;
    stage = "loopback-SOCKS5-listener";
    arc4random_buf(nonce, sizeof(nonce));
    if (pipe(report)) goto cleanup;
    proxy = fork();
    if (proxy == 0) { close(report[0]); run_proxy(report[1]); }
    if (proxy < 0) goto cleanup;
    close(report[1]); report[1] = -1;
    uint16_t port = 0;
    struct pollfd listener = { .fd = report[0], .events = POLLIN };
    if (stopped || poll(&listener, 1, 2000) != 1 || !transfer(report[0], &port, sizeof(port), false) || !port) goto cleanup;
    close(report[0]); report[0] = -1;
    stage = "reserved-IPv4-route-conflict-or-snapshot-failure";
    if (stopped || !unused_addresses() || !routes(0)) goto cleanup;
    stage = "create-and-configure-owned-utun-/32";
    owned_tun = new_utun(name);
    if (owned_tun < 0 || stopped || !configure_utun(name)) goto cleanup;
    unsigned index = if_nametoindex(name);
    stage = "verify-peer-/32-via-owned-utun";
    if (!index || stopped || !routes(index)) goto cleanup;
    stage = "trusted-config-and-credential-dropped-engine-launch";
    if (!write_config(config, name, ntohs(port)) || pipe(life)) goto cleanup;
    engine_lifeline = life[1];
    int tun = owned_tun;
    if (stopped || tun < 0) goto cleanup;
    // The supervisor needs separate FDs for its lease and spawn source FD 3.
    int inherited = fcntl(tun, F_DUPFD_CLOEXEC, 4);
    if (inherited < 0) goto cleanup;
    supervisor = fork();
    if (supervisor == 0) {
        close(life[1]); close(tun);
        supervise(life[0], inherited, dir, core, config, deadline);
    }
    close(inherited);
    close(life[0]); life[0] = -1;
    if (supervisor < 0 || stopped) goto cleanup;
    // From here the engine lease (and no root data-plane I/O) owns the handoff.
    close_owned(&owned_tun);
    stage = "TCP-via-utun-and-SOCKS5-nonce-round-trip";
    app = fork();
    if (app == 0) { close(life[1]); run_app(index, deadline); }
    if (app < 0) goto cleanup;
    while (!stopped && now_ms() < deadline) {
        int a = outcome(app), p = outcome(proxy);
        if (a < 0 || p < 0 || outcome(supervisor) != 0) break;
        if (a == 1 && p == 1) { pass = true; break; }
        usleep(20000);
    }
cleanup:
    close_owned(&engine_lifeline);
    close_owned(&owned_tun);
    for (unsigned i = 0; i < 2; ++i) if (report[i] >= 0) close(report[i]);
    if (life[0] >= 0) close(life[0]);
    clean = finish(supervisor, false, pass) && clean;
    clean = finish(app, !pass, pass) && clean;
    clean = finish(proxy, !pass, pass) && clean;
    if (name[0]) {
        for (unsigned i = 0; i < 15 && if_nametoindex(name); ++i) usleep(20000);
        clean = !if_nametoindex(name) && routes(0) && clean;
    }
    if (unlink(config) && errno != ENOENT) clean = false;
    if (unlink(core) && errno != ENOENT) clean = false;
    if (rmdir(dir)) clean = false;
    alarm(0);
    if (!pass || !clean || stopped) {
        fprintf(stderr, "UNVERIFIED host Mihomo utun: %s; timeout/interruption=%s; cleanup=%s\n",
                stage, stopped ? "yes" : "no", clean ? "confirmed" : "unconfirmed");
        return 1;
    }
    char observed[2 * sizeof(nonce) + 1];
    hex(nonce, sizeof(nonce), observed);
    printf("PASS HOST-TEST-ONLY Mihomo v1.19.34 fd=3 %s /32; SOCKS5 via 127.0.0.1:%u; "
           "verified nonce=%s; children reaped and route/interface removed.\n",
           name, (unsigned)ntohs(port), observed);
    return 0;
}
