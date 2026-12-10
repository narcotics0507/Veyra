// Local physical-Mac packet proof only. No product helper, installer or general root launcher.
#include <Security/Authorization.h>
#include <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet/in_var.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../../Sources/CNetworkPF/darwin_pf_state_abi.h"

#ifndef VEYRA_PF_ACTIVE_HELPER
#error Define the exact absolute local approval executable path at build time
#endif
#define LOCAL "192.0.2.253"
#define PEER "192.0.2.254"
#define TEST_PORT 61043
#define ANCHOR_PREFIX "com.veyra.host-active."
#define PASS_LINE "PASS HOST-TEST-ONLY PF active: permit, counted drop, owner EOF rollback, restored traffic and foreign rule audits verified.\n"
#define MAX_RULES 2048U
#define MAX_STATES 8192

// Companion XNU 12377 private ABI, limited to read-only operations here.
struct pf_status_read {
    uint64_t counters[17], lcounters[7], fcounters[3], scounters[3];
    uint64_t pcounters[2][2][3], bcounters[2][2], stateid;
    uint32_t running, states, src_nodes;
    uint64_t since;
    uint32_t debug, hostid;
    char ifname[IFNAMSIZ];
    uint8_t checksum[16];
};
struct pf_iface_read { char name[IFNAMSIZ]; uint64_t counters[17]; int flags, states, rules; };
struct pf_ifaces_read { char name[IFNAMSIZ]; void *buffer; int esize, size, nzero, flags; };
#define DIOCGETSTATUS _IOWR('D', 21, struct pf_status_read)
#define DIOCGETRULESET _IOWR('D', 59, struct pfioc_ruleset)
#define DIOCGETADDR _IOWR('D', 54, struct pfioc_pooladdr)
#define DIOCIGETIFACES _IOWR('D', 87, struct pf_ifaces_read)
_Static_assert(DIOCCHANGERULE == 0xcc20441aUL && DIOCGETRULE == 0xcc204407UL, "Darwin rule ABI");
_Static_assert(sizeof(struct pfsync_state) == 297 && DIOCGETSTATES == 0xc0104419UL, "Darwin state ABI");
_Static_assert(sizeof(struct pf_iface_read) == 168 && sizeof(struct pf_ifaces_read) == 40, "Darwin interface ABI");
_Static_assert(sizeof(struct pf_status_read) == 440, "Darwin status ABI");

static const uint8_t actions[] = { PF_SCRUB, PF_PASS, PF_NAT, PF_BINAT, PF_RDR, PF_DUMMYNET };
struct fixture {
    char name[IFNAMSIZ], anchor[PF_ANCHOR_NAME_SIZE];
    unsigned index;
    uint16_t test_sport; // network byte order, exactly the blocked probe's source port
};
struct head { uint32_t count, ticket; };
struct rule_view { struct pfioc_rule entry; uint32_t pool; };
struct audit { struct pf_status_read status; uint8_t rules[CC_SHA256_DIGEST_LENGTH]; };
struct state_id { uint32_t creator, id[2]; };
struct states { size_t count; struct state_id id[MAX_STATES]; };

static uint64_t now_ms(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000; }
static int event_until(int fd, uint64_t deadline) {
    for (;;) {
        uint64_t now = now_ms();
        if (now >= deadline) return 0;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int n = poll(&p, 1, (int)(deadline - now));
        if (n < 0 && errno == EINTR) continue;
        return n <= 0 ? n : p.revents;
    }
}
static bool receive_byte(int fd, uint64_t deadline, char expected) {
    char b;
    int event = event_until(fd, deadline);
    return event > 0 && (event & POLLIN) && read(fd, &b, 1) == 1 && b == expected;
}
static int open_pf(bool writeable) {
    int fd = open("/dev/pf", (writeable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || !S_ISCHR(st.st_mode) || st.st_uid != 0)) { close(fd); fd = -1; }
    return fd;
}
static bool physical_build(void) {
    char os[32] = {0}, model[32] = {0};
    size_t oslen = sizeof(os), model_len = sizeof(model);
    return !sysctlbyname("kern.osversion", os, &oslen, NULL, 0) && oslen == sizeof("25G241") && !strcmp(os, "25G241") &&
           !sysctlbyname("hw.model", model, &model_len, NULL, 0) && model_len >= 7 && model_len < sizeof(model) &&
           !strncmp(model, "Mac", 3) && model[3] >= '0' && model[3] <= '9';
}
static bool head_read(int fd, const char *path, uint8_t action, struct head *h) {
    struct pfioc_rule q = {0};
    strlcpy(q.anchor, path, sizeof(q.anchor)); q.rule.action = action;
    if (ioctl(fd, DIOCGETRULES, &q) || q.nr > MAX_RULES) return false;
    *h = (struct head){q.nr, q.ticket};
    return true;
}
static bool stable(int fd, const char *path, uint8_t action, struct head h) {
    struct head again;
    return head_read(fd, path, action, &again) && again.count == h.count && again.ticket == h.ticket;
}
static bool rule_read(int fd, const char *path, uint8_t action, struct head h, uint32_t i, struct rule_view *v) {
    memset(v, 0, sizeof(*v));
    struct pfioc_rule *q = &v->entry;
    strlcpy(q->anchor, path, sizeof(q->anchor)); q->rule.action = action; q->ticket = h.ticket; q->nr = i;
    if (ioctl(fd, DIOCGETRULE, q) || q->rule.nr != i ||
        !memchr(q->anchor_call, 0, sizeof(q->anchor_call)) || !memchr(q->rule.owner, 0, sizeof(q->rule.owner)) ||
        !memchr(q->rule.label, 0, sizeof(q->rule.label))) return false;
    struct pfioc_pooladdr p = {0};
    strlcpy(p.anchor, path, sizeof(p.anchor)); p.r_action = action; p.ticket = h.ticket; p.r_num = i;
    if (ioctl(fd, DIOCGETADDRS, &p) || p.nr > MAX_RULES) return false;
    v->pool = p.nr;
    return true;
}
static void normalize(struct pf_rule *r) {
    // Ignore volatile counters, linkage, skip targets and indices; preserve policy and creator.
    memset(r->skip, 0, sizeof(r->skip));
    memset(&r->entries, 0, sizeof(r->entries));
    memset(&r->rpool.list, 0, sizeof(r->rpool.list)); r->rpool.cur = NULL;
    memset(&r->src.addr.p, 0, sizeof(r->src.addr.p)); memset(&r->dst.addr.p, 0, sizeof(r->dst.addr.p));
    memset(r->bytes, 0, sizeof(r->bytes)); memset(r->packets, 0, sizeof(r->packets));
    r->evaluations = 0; r->states = 0; r->src_nodes = 0; r->nr = 0;
    r->kif = NULL; r->anchor = NULL; r->overload_tbl = NULL;
}
static void build_rule(const struct fixture *f, bool hook, struct pf_rule *r) {
    memset(r, 0, sizeof(*r));
    r->action = hook ? PF_PASS : PF_DROP; r->quick = 1;
    r->direction = PF_OUT; r->af = AF_INET; r->proto = IPPROTO_UDP; r->rtableid = UINT_MAX;
    r->src.addr.v.a.addr.v4addr.s_addr = inet_addr(LOCAL); r->src.addr.v.a.mask.v4addr.s_addr = UINT32_MAX;
    r->dst.addr.v.a.addr.v4addr.s_addr = inet_addr(PEER); r->dst.addr.v.a.mask.v4addr.s_addr = UINT32_MAX;
    r->src.xport.range.op = PF_OP_EQ; r->src.xport.range.port[0] = f->test_sport;
    r->dst.xport.range.op = PF_OP_EQ; r->dst.xport.range.port[0] = htons(TEST_PORT);
    r->anchor_relative = hook;
    strlcpy(r->ifname, f->name, sizeof(r->ifname));
    strlcpy(r->owner, f->anchor, sizeof(r->owner)); strlcpy(r->label, f->anchor, sizeof(r->label));
}
static bool exact(const struct fixture *f, const struct rule_view *v, bool hook, pid_t creator) {
    if (v->pool || v->entry.rule.states || strcmp(v->entry.anchor_call, hook ? f->anchor : "")) return false;
    struct pf_rule got = v->entry.rule, want;
    build_rule(f, hook, &want); want.cpid = creator;
    normalize(&got);
    return memcmp(&got, &want, sizeof(got)) == 0;
}
static bool related(const struct fixture *f, const struct rule_view *v) {
    const char *call = v->entry.anchor_call;
    if (*call == '/') ++call;
    size_t n = strlen(f->anchor);
    return !strcmp(v->entry.rule.label, f->anchor) || !strcmp(v->entry.rule.owner, f->anchor) ||
           (!strncmp(call, f->anchor, n) && (!call[n] || call[n] == '/'));
}
static bool find_hook(int fd, const struct fixture *f, pid_t creator, struct head *h, uint32_t *number) {
    *number = UINT32_MAX;
    if (!head_read(fd, "", PF_PASS, h)) return false;
    for (uint32_t i = 0; i < h->count; ++i) {
        struct rule_view v;
        if (!rule_read(fd, "", PF_PASS, *h, i, &v)) return false;
        if (related(f, &v)) {
            if (*number != UINT32_MAX || !exact(f, &v, true, creator)) return false;
            *number = i;
        }
    }
    return stable(fd, "", PF_PASS, *h);
}
static bool child_count(int fd, const char *path, uint32_t *n) {
    struct pfioc_ruleset q = {0};
    strlcpy(q.path, path, sizeof(q.path));
    if (ioctl(fd, DIOCGETRULESETS, &q)) return false;
    if (q.nr > MAX_RULES) { errno = EOVERFLOW; return false; }
    *n = q.nr;
    return true;
}
static bool child_view(int fd, const struct fixture *f, pid_t creator, bool absent_ok,
                       struct head *h, struct rule_view *v) {
    uint32_t children;
    *h = (struct head){0};
    if (!child_count(fd, f->anchor, &children)) return absent_ok && errno == EINVAL;
    if (children) return false;
    for (size_t i = 0; i < sizeof(actions); ++i) {
        struct head a;
        if (!head_read(fd, f->anchor, actions[i], &a)) return false;
        if (actions[i] == PF_PASS) *h = a;
        else if (a.count) return false;
    }
    return h->count == 0 || (h->count == 1 && rule_read(fd, f->anchor, PF_PASS, *h, 0, v) &&
                              exact(f, v, false, creator) && stable(fd, f->anchor, PF_PASS, *h));
}
static bool anchor_absent(int fd, const struct fixture *f) {
    uint32_t n;
    return !child_count(fd, f->anchor, &n) && errno == EINVAL;
}
static bool audit_tree(int fd, const char *path, const struct fixture *f, CC_SHA256_CTX *hash,
                       unsigned depth, unsigned *budget) {
    if (depth > 12 || !*budget) return false;
    --*budget;
    CC_SHA256_Update(hash, path, (CC_LONG)(strlen(path) + 1));
    for (size_t i = 0; i < sizeof(actions); ++i) {
        struct head h;
        if (!head_read(fd, path, actions[i], &h) || h.count > *budget) return false;
        *budget -= h.count;
        CC_SHA256_Update(hash, &actions[i], 1);
        CC_SHA256_Update(hash, &h.count, sizeof(h.count));
        for (uint32_t j = 0; j < h.count; ++j) {
            struct rule_view v;
            if (!rule_read(fd, path, actions[i], h, j, &v) || related(f, &v)) return false;
            // A catch-all root wildcard must not gain a new live child via this test.
            if (v.entry.rule.anchor_wildcard && (!strcmp(v.entry.anchor_call, "*") || !strcmp(v.entry.anchor_call, "/*"))) return false;
            normalize(&v.entry.rule);
            memset(&v.entry.rule.rpool.counter, 0, sizeof(v.entry.rule.rpool.counter));
            v.entry.rule.rpool.tblidx = 0;
            CC_SHA256_Update(hash, &v.entry.rule, sizeof(v.entry.rule));
            CC_SHA256_Update(hash, v.entry.anchor_call, (CC_LONG)(strlen(v.entry.anchor_call) + 1));
            CC_SHA256_Update(hash, &v.pool, sizeof(v.pool));
            if (v.pool > *budget) return false;
            *budget -= v.pool;
            for (uint32_t k = 0; k < v.pool; ++k) {
                struct pfioc_pooladdr p = {0};
                strlcpy(p.anchor, path, sizeof(p.anchor));
                p.r_action = actions[i]; p.ticket = h.ticket; p.r_num = j; p.nr = k;
                if (ioctl(fd, DIOCGETADDR, &p)) return false;
                memset(&p.addr.addr.p, 0, sizeof(p.addr.addr.p));
                CC_SHA256_Update(hash, &p.addr.addr, sizeof(p.addr.addr));
                CC_SHA256_Update(hash, p.addr.ifname, sizeof(p.addr.ifname));
            }
        }
        if (!stable(fd, path, actions[i], h)) return false;
    }
    uint32_t count, again;
    if (!child_count(fd, path, &count) || count > *budget) return false;
    CC_SHA256_Update(hash, &count, sizeof(count));
    for (uint32_t i = 0; i < count; ++i) {
        struct pfioc_ruleset q = { .nr = i };
        strlcpy(q.path, path, sizeof(q.path));
        char next[MAXPATHLEN];
        if (ioctl(fd, DIOCGETRULESET, &q) || !q.name[0] || !memchr(q.name, 0, sizeof(q.name)) ||
            strchr(q.name, '/') || !strcmp(q.name, ".") || !strcmp(q.name, "..") || !strcmp(q.name, f->anchor)) return false;
        int n = snprintf(next, sizeof(next), "%s%s%s", path, *path ? "/" : "", q.name);
        if (n < 0 || (size_t)n >= sizeof(next) || !audit_tree(fd, next, f, hash, depth + 1, budget)) return false;
    }
    return child_count(fd, path, &again) && again == count;
}
static bool status(int fd, struct pf_status_read *s) {
    memset(s, 0, sizeof(*s));
    return !ioctl(fd, DIOCGETSTATUS, s) && s->running == 1 && s->since != 0;
}
static bool same_status(const struct pf_status_read *a, const struct pf_status_read *b) {
    return a->running == b->running && a->since == b->since && a->hostid == b->hostid && a->debug == b->debug &&
           !memcmp(a->ifname, b->ifname, sizeof(a->ifname)) && !memcmp(a->checksum, b->checksum, sizeof(a->checksum));
}
static bool policy_audit(int fd, const struct fixture *f, struct audit *a) {
    CC_SHA256_CTX hash;
    unsigned budget = MAX_RULES;
    struct pf_status_read after;
    return status(fd, &a->status) && anchor_absent(fd, f) && CC_SHA256_Init(&hash) &&
           audit_tree(fd, "", f, &hash, 0, &budget) && CC_SHA256_Final(a->rules, &hash) &&
           status(fd, &after) && same_status(&a->status, &after);
}
static bool same_audit(const struct audit *a, const struct audit *b) {
    return same_status(&a->status, &b->status) && !memcmp(a->rules, b->rules, sizeof(a->rules));
}
static bool skip_ok(int fd, const struct fixture *f, bool require_owned) {
    struct pf_iface_read a[256] = {0};
    struct pf_ifaces_read q = { .buffer = a, .esize = sizeof(a[0]), .size = 256 };
    if (ioctl(fd, DIOCIGETIFACES, &q) || q.size <= 0 || q.size >= 256) return false;
    bool found = false;
    for (int i = 0; i < q.size; ++i) {
        if (!memchr(a[i].name, 0, sizeof(a[i].name)) || !a[i].name[0]) return false;
        if ((a[i].flags & 0x0100) && strcmp(a[i].name, "lo0")) return false;
        if (!strcmp(a[i].name, f->name)) found = true;
    }
    return !require_owned || found;
}
static bool reserved_state(const struct pfsync_state *s) {
    uint32_t a[] = {s->lan.addr.v4addr.s_addr, s->ext_lan.addr.v4addr.s_addr,
                    s->gwy.addr.v4addr.s_addr, s->ext_gwy.addr.v4addr.s_addr};
    for (unsigned i = 0; i < 4; ++i)
        if ((i < 2 ? s->af_lan : s->af_gwy) == AF_INET && (a[i] == inet_addr(LOCAL) || a[i] == inet_addr(PEER))) return true;
    return false;
}
static int id_compare(const void *a, const void *b) { return memcmp(a, b, sizeof(struct state_id)); }
static bool state_audit(int fd, struct states *out) {
    // One bounded complete copy: GETSTATES silently truncates on full buffers.
    struct pfsync_state *buf = calloc(MAX_STATES, sizeof(*buf));
    if (!buf) return false;
    struct pfioc_states q = { .ps_len = MAX_STATES * sizeof(*buf), .ps_states = buf };
    bool ok = !ioctl(fd, DIOCGETSTATES, &q) && q.ps_len >= 0 && (size_t)q.ps_len < MAX_STATES * sizeof(*buf) &&
              (size_t)q.ps_len % sizeof(*buf) == 0;
    size_t count = ok ? (size_t)q.ps_len / sizeof(*buf) : 0;
    for (size_t i = 0; ok && i < count; ++i) {
        if (reserved_state(&buf[i])) ok = false;
        if (out) out->id[i] = (struct state_id){buf[i].creatorid, {buf[i].id[0], buf[i].id[1]}};
    }
    free(buf);
    if (ok && out) { out->count = count; qsort(out->id, count, sizeof(out->id[0]), id_compare); }
    return ok;
}
static size_t states_retained(const struct states *before, const struct states *after) {
    size_t retained = 0;
    for (size_t i = 0; i < before->count; ++i)
        if (bsearch(&before->id[i], after->id, after->count, sizeof(after->id[0]), id_compare)) ++retained;
    return retained;
}

static bool change_rule(int fd, const struct fixture *f, bool hook, struct head h, bool add, uint32_t nr) {
    struct pfioc_rule q = {0};
    if (!hook) strlcpy(q.anchor, f->anchor, sizeof(q.anchor));
    q.rule.action = PF_PASS; q.nr = nr; q.ticket = h.ticket;
    if (add) {
        // XNU's empty staging-pool ticket is mandatory for additive CHANGERULE.
        // Never run this local test concurrently with an external PF policy reload.
        struct pfioc_pooladdr p = {0};
        if (ioctl(fd, DIOCBEGINADDRS, &p)) return false;
        q.pool_ticket = p.ticket; q.action = PF_CHANGE_ADD_TAIL;
        build_rule(f, hook, &q.rule);
        if (hook) strlcpy(q.anchor_call, f->anchor, sizeof(q.anchor_call));
    } else q.action = PF_CHANGE_REMOVE;
    return ioctl(fd, DIOCCHANGERULE, &q) == 0;
}
static bool install(int fd, const struct fixture *f, pid_t creator) {
    struct head root, leaf;
    struct rule_view v;
    uint32_t nr;
    if (!anchor_absent(fd, f) || !find_hook(fd, f, creator, &root, &nr) || nr != UINT32_MAX ||
        !change_rule(fd, f, true, root, true, 0)) return false;
    uint32_t count = root.count, ticket = root.ticket;
    if (!find_hook(fd, f, creator, &root, &nr) || nr != count || root.count != count + 1 || root.ticket != ticket + 1) return false;
    return child_view(fd, f, creator, false, &leaf, &v) && leaf.count == 0 &&
           change_rule(fd, f, false, leaf, true, 0) && child_view(fd, f, creator, false, &leaf, &v) && leaf.count == 1;
}
static bool rollback(int fd, const struct fixture *f, pid_t creator) {
    struct head root, leaf;
    struct rule_view v;
    uint32_t nr;
    if (!find_hook(fd, f, creator, &root, &nr) || !child_view(fd, f, creator, nr == UINT32_MAX, &leaf, &v)) return false;
    if (leaf.count && !change_rule(fd, f, false, leaf, false, 0)) return false;
    if (!child_view(fd, f, creator, nr == UINT32_MAX, &leaf, &v) || leaf.count) return false;
    if (nr != UINT32_MAX && !change_rule(fd, f, true, root, false, nr)) return false;
    return find_hook(fd, f, creator, &root, &nr) && nr == UINT32_MAX && anchor_absent(fd, f);
}
static bool lease_idle(int lease) {
    struct pollfd p = { .fd = lease, .events = POLLIN };
    return poll(&p, 1, 0) == 0;
}
static void watchdog(const struct fixture *f, const struct audit *before, int lease, int ready) {
    // Independent session; EOF or deadline triggers cleanup even if the owner died.
    // Retain only our utun lifetime reference along with the private pipes and PF fd.
    if (setsid() < 0 || signal(SIGHUP, SIG_IGN) == SIG_ERR || signal(SIGINT, SIG_IGN) == SIG_ERR ||
        signal(SIGTERM, SIG_IGN) == SIG_ERR) _exit(2);
    int pf = open_pf(true);
    struct audit check;
    pid_t creator = getpid();
    if (pf < 0 || !policy_audit(pf, f, &check) || !same_audit(before, &check) || !skip_ok(pf, f, false) ||
        !state_audit(pf, NULL) || !lease_idle(lease) || write(ready, "A", 1) != 1) _exit(3);
    uint64_t deadline = now_ms() + 3300;
    if (!lease_idle(lease)) _exit(4);
    bool active = install(pf, f, creator), eof = false;
    if (active && write(ready, "B", 1) == 1) {
        char b;
        int event = event_until(lease, deadline);
        eof = event > 0 && (event & (POLLIN | POLLHUP)) && read(lease, &b, 1) == 0;
    }
    close(lease);
    bool clean = false;
    for (unsigned i = 0; !clean && i < 4; ++i) { clean = rollback(pf, f, creator); if (!clean) usleep(15000); }
    if (!clean) _exit(6);
    if (!active) _exit(5);
    if (!eof || !policy_audit(pf, f, &check) || !same_audit(before, &check)) _exit(7);
    (void)write(ready, "R", 1);
    _exit(0);
}

static struct sockaddr_in address(const char *ip, uint16_t port) {
    return (struct sockaddr_in){ .sin_len = sizeof(struct sockaddr_in), .sin_family = AF_INET,
        .sin_port = htons(port), .sin_addr.s_addr = inet_addr(ip) };
}
static bool addresses_unused(void) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) return false;
    bool ok = true;
    for (const struct ifaddrs *p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        uint32_t ip = ((const struct sockaddr_in *)(const void *)p->ifa_addr)->sin_addr.s_addr;
        if (ip == inet_addr(LOCAL) || ip == inet_addr(PEER)) ok = false;
        if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET) {
            uint32_t m = ((const struct sockaddr_in *)(const void *)p->ifa_netmask)->sin_addr.s_addr;
            if (m && ((ip & m) == (inet_addr(PEER) & m) || (ip & m) == (inet_addr(LOCAL) & m))) ok = false;
        }
    }
    freeifaddrs(list);
    return ok;
}
// Same bounded route audit shape as check-host-mihomo-utun.c.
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
        if (h.rtm_msglen < sizeof(h) || h.rtm_msglen > size - pos || h.rtm_version != RTM_VERSION) { ok = false; break; }
        uint32_t dst = 0, mask = (h.rtm_flags & RTF_HOST) ? UINT32_MAX : 0;
        bool ipv4 = false;
        size_t field = pos + sizeof(h), end = pos + h.rtm_msglen;
        for (unsigned i = 0; i <= RTAX_NETMASK; ++i) {
            if (!(h.rtm_addrs & (1 << i))) continue;
            if (end - field < 4) { ok = false; break; }
            const unsigned char *sa = data + field;
            size_t len = sa[0], padded = len ? (len + 3) & ~(size_t)3 : 4;
            if (padded > end - field) { ok = false; break; }
            if (i == RTAX_DST && len >= 8 && sa[1] == AF_INET) { memcpy(&dst, sa + 4, 4); ipv4 = true; }
            if (i == RTAX_NETMASK && len && !(h.rtm_flags & RTF_HOST))
                for (size_t j = 4; j < len && j < 8; ++j) ((unsigned char *)&mask)[j - 4] = sa[j];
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
static int new_tun(struct fixture *f) {
    int tun = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (tun < 0) return -1;
    struct ctl_info ctl = {0};
    strlcpy(ctl.ctl_name, UTUN_CONTROL_NAME, sizeof(ctl.ctl_name));
    struct sockaddr_ctl sc = { .sc_len = sizeof(sc), .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL };
    socklen_t len = sizeof(f->name);
    if (fcntl(tun, F_SETFD, FD_CLOEXEC) || ioctl(tun, CTLIOCGINFO, &ctl)) goto fail;
    sc.sc_id = ctl.ctl_id;
    if (connect(tun, (void *)&sc, sizeof(sc)) || getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, f->name, &len) ||
        len < 6 || len > sizeof(f->name) || !memchr(f->name, 0, len) || strncmp(f->name, "utun", 4) ||
        !f->name[4] || strspn(f->name + 4, "0123456789") != strlen(f->name + 4)) goto fail;
    f->index = if_nametoindex(f->name);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (!f->index || s < 0) { if (s >= 0) close(s); goto fail; }
    struct ifaliasreq a = {0};
    struct ifreq r = {0};
    strlcpy(a.ifra_name, f->name, sizeof(a.ifra_name)); strlcpy(r.ifr_name, f->name, sizeof(r.ifr_name));
    struct sockaddr_in local = address(LOCAL, 0), peer = address(PEER, 0), mask = address("255.255.255.255", 0);
    memcpy(&a.ifra_addr, &local, sizeof(local)); memcpy(&a.ifra_broadaddr, &peer, sizeof(peer)); memcpy(&a.ifra_mask, &mask, sizeof(mask));
    bool configured = !ioctl(s, SIOCAIFADDR, &a) && !ioctl(s, SIOCGIFFLAGS, &r) && (r.ifr_flags & IFF_POINTOPOINT);
    if (configured) { r.ifr_flags |= IFF_UP; configured = !ioctl(s, SIOCSIFFLAGS, &r); }
    close(s);
    if (configured && routes(f->index) && !fcntl(tun, F_SETFL, O_NONBLOCK)) return tun;
fail:
    close(tun);
    return -1;
}
static int probe_socket(unsigned index, uint16_t *port) {
    struct sockaddr_in src = address(LOCAL, 0), dst = address(PEER, TEST_PORT);
    socklen_t len = sizeof(src);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0 && !fcntl(fd, F_SETFD, FD_CLOEXEC) && !setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) &&
        !bind(fd, (void *)&src, sizeof(src)) && !connect(fd, (void *)&dst, sizeof(dst)) &&
        !getsockname(fd, (void *)&src, &len) && len == sizeof(src) && src.sin_port && src.sin_addr.s_addr == inet_addr(LOCAL)) {
        *port = src.sin_port; return fd;
    }
    if (fd >= 0) close(fd);
    return -1;
}
static uint16_t checksum(const void *bytes, size_t len) {
    const uint8_t *p = bytes;
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) sum += ((uint32_t)p[i] << 8) | p[i + 1];
    if (len & 1) sum += (uint32_t)p[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
    return htons((uint16_t)~sum);
}
static bool probe(int tun, int udp, uint16_t port, bool block) {
    uint8_t nonce[16], packet[2048], response[sizeof(nonce)];
    arc4random_buf(nonce, sizeof(nonce));
    ssize_t sent = send(udp, nonce, sizeof(nonce), 0);
    if (sent != sizeof(nonce) && (!block || sent != -1 ||
        (errno != EHOSTUNREACH && errno != EACCES && errno != EPERM && errno != ENOBUFS))) return false;
    uint64_t deadline = now_ms() + (block ? 650 : 1200);
    for (unsigned i = 0; i < 32; ++i) {
        int ev = event_until(tun, deadline);
        if (ev == 0) return block && recv(udp, response, sizeof(response), MSG_DONTWAIT) < 0 &&
                                   (errno == EAGAIN || errno == EWOULDBLOCK);
        if (ev < 0 || !(ev & POLLIN)) return false;
        ssize_t n = read(tun, packet, sizeof(packet));
        uint32_t family;
        struct ip ip;
        struct udphdr udp_header;
        const size_t bytes = sizeof(family) + sizeof(ip) + sizeof(udp_header) + sizeof(nonce);
        if (n != (ssize_t)bytes) continue;
        memcpy(&family, packet, sizeof(family));
        memcpy(&ip, packet + sizeof(family), sizeof(ip));
        memcpy(&udp_header, packet + sizeof(family) + sizeof(ip), sizeof(udp_header));
        if (ntohl(family) != AF_INET || ip.ip_v != 4 || ip.ip_hl != 5 || ip.ip_p != IPPROTO_UDP ||
            ip.ip_src.s_addr != inet_addr(LOCAL) || ip.ip_dst.s_addr != inet_addr(PEER) ||
            udp_header.uh_sport != port || udp_header.uh_dport != htons(TEST_PORT) ||
            ntohs(udp_header.uh_ulen) != sizeof(udp_header) + sizeof(nonce) ||
            memcmp(packet + bytes - sizeof(nonce), nonce, sizeof(nonce))) continue;
        if (block) return false; // The actual outbound packet reached utun; no negative proof.
        ip.ip_src.s_addr = inet_addr(PEER); ip.ip_dst.s_addr = inet_addr(LOCAL); ip.ip_ttl = 64;
        ip.ip_len = htons(sizeof(ip) + sizeof(udp_header) + sizeof(nonce)); ip.ip_sum = 0;
        ip.ip_sum = checksum(&ip, sizeof(ip));
        udp_header.uh_sport = htons(TEST_PORT); udp_header.uh_dport = port; udp_header.uh_sum = 0;
        memcpy(packet + sizeof(family), &ip, sizeof(ip));
        memcpy(packet + sizeof(family) + sizeof(ip), &udp_header, sizeof(udp_header));
        if (write(tun, packet, bytes) != (ssize_t)bytes) return false;
        int got = event_until(udp, deadline);
        return got > 0 && (got & POLLIN) && recv(udp, response, sizeof(response), MSG_DONTWAIT) == sizeof(response) &&
               !memcmp(response, nonce, sizeof(nonce));
    }
    return false;
}

static int approved(void) {
    if (!physical_build()) { puts("UNVERIFIED HOST-TEST-ONLY PF active: unsupported physical Mac/build; no changes."); return 77; }
    if (signal(SIGALRM, SIG_DFL) == SIG_ERR || signal(SIGPIPE, SIG_IGN) == SIG_ERR || signal(SIGCHLD, SIG_DFL) == SIG_ERR) return 1;
    if (fcntl(STDIN_FILENO, F_GETFD) < 0 || fcntl(STDOUT_FILENO, F_GETFD) < 0 || fcntl(STDERR_FILENO, F_GETFD) < 0) return 1;
    alarm(16);
    struct fixture f = {0};
    snprintf(f.anchor, sizeof(f.anchor), ANCHOR_PREFIX "%08x%08x%08x%08x", arc4random(), arc4random(), arc4random(), arc4random());
    struct audit before, after;
    struct states states_before, states_after;
    const char *stage = "initial PF/namespace, foreign rules, skip and reserved-route audit";
    int pf = open_pf(false), tun = -1, udp[] = {-1, -1, -1}, lease[] = {-1, -1}, ready[] = {-1, -1};
    uint16_t ports[3];
    pid_t child = -1;
    bool ok = false;
    if (pf < 0 || !policy_audit(pf, &f, &before) || !skip_ok(pf, &f, false) || !state_audit(pf, NULL) ||
        !addresses_unused() || !routes(0)) goto done;
    stage = "owned utun /32 and three different bound tuples";
    tun = new_tun(&f);
    if (tun < 0) goto done;
    for (unsigned i = 0; i < 3; ++i) if ((udp[i] = probe_socket(f.index, &ports[i])) < 0) goto done;
    if (ports[0] == ports[1] || ports[0] == ports[2] || ports[1] == ports[2]) goto done;
    f.test_sport = ports[1];
    stage = "initial UDP nonce round trip under unmodified PF";
    if (!probe(tun, udp[0], ports[0], false)) goto done;
    stage = "pre-mutation kernel audit and reserved-state exclusion";
    if (!state_audit(pf, &states_before) || !policy_audit(pf, &f, &after) || !same_audit(&before, &after) ||
        !skip_ok(pf, &f, false)) goto done;
    stage = "arm independent rollback watchdog";
    if (pipe(lease) || pipe(ready)) goto done;
    child = fork();
    if (child == 0) {
        close(lease[1]); close(ready[0]); close(pf);
        for (unsigned i = 0; i < 3; ++i) close(udp[i]);
        close(STDIN_FILENO); close(STDOUT_FILENO); close(STDERR_FILENO);
        watchdog(&f, &before, lease[0], ready[1]);
    }
    if (child < 0) goto done;
    close(lease[0]); lease[0] = -1;
    close(ready[1]); ready[1] = -1;
    uint64_t deadline = now_ms() + 3000;
    if (!receive_byte(ready[0], deadline, 'A')) goto join;
    stage = "read back active scoped PF hook and child";
    if (!receive_byte(ready[0], deadline, 'B')) goto join;
    struct head root, leaf;
    uint32_t nr;
    struct rule_view block_before, block_after;
    if (!find_hook(pf, &f, child, &root, &nr) || nr == UINT32_MAX || nr + 1 != root.count ||
        !child_view(pf, &f, child, false, &leaf, &block_before) || leaf.count != 1 || !skip_ok(pf, &f, true) ||
        !state_audit(pf, NULL) || block_before.entry.rule.packets[1] != 0) goto join;
    stage = "one kernel-counted outbound drop, without nonce reaching utun";
    ok = probe(tun, udp[1], ports[1], true) && stable(pf, "", PF_PASS, root) &&
         child_view(pf, &f, child, false, &leaf, &block_after) && leaf.count == 1 &&
         block_after.entry.rule.packets[1] == 1 && block_after.entry.rule.bytes[1] == sizeof(struct ip) + sizeof(struct udphdr) + 16 &&
         block_after.entry.rule.packets[0] == 0 && state_audit(pf, NULL);
join:
    close(lease[1]); lease[1] = -1; // A real lifeline EOF; no cleanup command from the owner.
    bool replied = receive_byte(ready[0], now_ms() + 6200, 'R');
    int status_code = 0;
    pid_t joined;
    do { joined = waitpid(child, &status_code, 0); } while (joined < 0 && errno == EINTR);
    if (!replied || joined != child || !WIFEXITED(status_code) || WEXITSTATUS(status_code)) {
        printf("Watchdog result: %d (3=preaudit, 5=install refused/rolled back, 6=exact cleanup unverified, 7=EOF/audit missing).\n",
               WIFEXITED(status_code) ? WEXITSTATUS(status_code) : -1);
        stage = "verify independent watchdog rollback and EOF"; ok = false; goto done;
    }
    if (!ok) goto done;
    stage = "restored UDP nonce round trip with a fresh tuple";
    if (!probe(tun, udp[2], ports[2], false)) { ok = false; goto done; }
    stage = "final PF rules, status, skips and reserved-state audit";
    ok = policy_audit(pf, &f, &after) && same_audit(&before, &after) && skip_ok(pf, &f, false) && state_audit(pf, &states_after);
    if (ok && states_before.count && states_retained(&states_before, &states_after) == 0) {
        stage = "unexpected loss of all baseline foreign states"; ok = false;
    }
done:
    for (unsigned i = 0; i < 2; ++i) { if (lease[i] >= 0) close(lease[i]); if (ready[i] >= 0) close(ready[i]); }
    for (unsigned i = 0; i < 3; ++i) if (udp[i] >= 0) close(udp[i]);
    if (tun >= 0) close(tun);
    if (pf >= 0) close(pf);
    if (f.index) {
        for (unsigned i = 0; i < 15 && if_nametoindex(f.name); ++i) usleep(50000);
        if (if_nametoindex(f.name) || !routes(0) || !addresses_unused()) { ok = false; stage = "owned interface/route cleanup unverified"; }
    }
    alarm(0);
    if (!ok) { printf("UNVERIFIED HOST-TEST-ONLY PF active: %s.\n", stage); return 1; }
    printf("Foreign state IDs still observed: %zu/%zu; active after=%zu. Normal lifetime changes permitted; "
           "no state-deletion ioctl or matching reserved state.\n",
           states_retained(&states_before, &states_after), states_before.count, states_after.count);
    fputs(PASS_LINE, stdout);
    return 0;
}

static bool print_result(FILE *stream) {
    char output[8192];
    size_t used = 0;
    int fd = fileno(stream);
    uint64_t deadline = now_ms() + 22000;
    while (used < sizeof(output)) {
        int ev = event_until(fd, deadline);
        if (ev <= 0 || !(ev & (POLLIN | POLLHUP))) break;
        ssize_t n = read(fd, output + used, sizeof(output) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (!n) {
            fwrite(output, 1, used, stdout);
            size_t marker = sizeof(PASS_LINE) - 1;
            return used > marker && output[used - marker - 1] == '\n' && !memcmp(output + used - marker, PASS_LINE, marker);
        }
        used += (size_t)n;
    }
    return false;
}
static int approve(void) {
    AuthorizationRef authorization = NULL;
    if (AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &authorization) != errAuthorizationSuccess) return 77;
    char *arguments[] = { "--approved-operator", NULL };
    FILE *stream = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    OSStatus result = AuthorizationExecuteWithPrivileges(authorization, VEYRA_PF_ACTIVE_HELPER,
                                                         kAuthorizationFlagDefaults, arguments, &stream);
#pragma clang diagnostic pop
    bool ok = result == errAuthorizationSuccess && stream && print_result(stream);
    if (stream) fclose(stream);
    AuthorizationFree(authorization, kAuthorizationFlagDestroyRights);
    if (!ok) fputs("Native PF test did not report verified success and cleanup.\n", stderr);
    return ok ? 0 : 1;
}
static int self_check(void) {
    struct fixture f = { .name = "utun99", .anchor = ANCHOR_PREFIX "00000000000000000000000000000000", .test_sport = htons(61522) };
    struct rule_view v = {0};
    build_rule(&f, true, &v.entry.rule); v.entry.rule.cpid = 123;
    strlcpy(v.entry.anchor_call, f.anchor, sizeof(v.entry.anchor_call));
    if (!related(&f, &v) || !exact(&f, &v, true, 123) || exact(&f, &v, true, 456)) return 1;
    v.entry.rule.src.xport.range.port[0] ^= 1;
    if (exact(&f, &v, true, 123)) return 1;
    build_rule(&f, false, &v.entry.rule); v.entry.anchor_call[0] = 0; v.entry.rule.cpid = 123;
    if (!exact(&f, &v, false, 123) || exact(&f, &v, true, 123)) return 1;
    v.entry.rule.states = 1;
    if (exact(&f, &v, false, 123)) return 1;
    struct pfsync_state s = { .af_lan = AF_INET };
    if (reserved_state(&s)) return 1;
    s.ext_lan.addr.v4addr.s_addr = inet_addr(PEER);
    if (!reserved_state(&s)) return 1;
    int e[2];
    if (pipe(e)) return 1;
    bool armed = lease_idle(e[0]); close(e[1]);
    char b; int event = event_until(e[0], now_ms() + 50);
    bool eof = event > 0 && (event & (POLLIN | POLLHUP)) && read(e[0], &b, 1) == 0;
    close(e[0]);
    if (!armed || !eof) return 1;
    puts("PASS unprivileged PF active rule/tuple and lifeline self-check (no PF access). ");
    return 0;
}
int main(int argc, char **argv) {
    extern char **environ;
    static char *fixed_environment[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };
    environ = fixed_environment;
    if (argc == 2 && !strcmp(argv[1], "--approved-operator") && geteuid() == 0) return approved();
    if (getuid() == 0 || geteuid() == 0) return 77;
    if (argc == 2 && !strcmp(argv[1], "--self-check")) return self_check();
    if (argc == 1) return approve();
    return 77;
}
