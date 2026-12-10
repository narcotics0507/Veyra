/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Veyra contributors. See LICENSE for this new wrapper;
 * Apple-derived ABI declarations retain their own separate notices/licenses.
 */
#include "include/CNetworkPF.h"
#include "darwin_pf_abi.h"
#include "darwin_pf_state_abi.h"

#include <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

/* Apple XNU ABI checked independently against pfctl-rs 0.7.0 bindgen output,
 * commit 273e96bec0f5b983f16cfd43b6512f4c97a3f848, src/ffi/pfvar.rs.
 * Never replace these structures with guessed opaque buffers. */
_Static_assert(sizeof(void *) == 8, "Only 64-bit Darwin is supported");
_Static_assert(sizeof(struct pf_addr_wrap) == 48, "pf_addr_wrap ABI");
_Static_assert(sizeof(struct pf_rule_addr) == 64, "pf_rule_addr ABI");
_Static_assert(sizeof(struct pf_pooladdr) == 88, "pf_pooladdr ABI");
_Static_assert(sizeof(struct pf_pool) == 72, "pf_pool ABI");
_Static_assert(sizeof(struct pf_rule) == 1040, "pf_rule ABI");
_Static_assert(_Alignof(struct pf_rule) == 8, "pf_rule alignment");
_Static_assert(offsetof(struct pf_rule, label) == 192, "label ABI");
_Static_assert(offsetof(struct pf_rule, owner) == 696, "owner ABI");
_Static_assert(offsetof(struct pf_rule, rtableid) == 796, "rtableid ABI");
_Static_assert(offsetof(struct pf_rule, nr) == 948, "nr ABI");
_Static_assert(offsetof(struct pf_rule, cpid) == 960, "cpid ABI");
_Static_assert(offsetof(struct pf_rule, rule_flag) == 1000, "rule_flag ABI");
_Static_assert(offsetof(struct pf_rule, action) == 1004, "action ABI");
_Static_assert(offsetof(struct pf_rule, quick) == 1008, "quick ABI");
_Static_assert(sizeof(struct pfioc_rule) == 3104, "pfioc_rule ABI");
_Static_assert(offsetof(struct pfioc_rule, rule) == 2064, "pfioc_rule offset");
_Static_assert(sizeof(struct pfioc_pooladdr) == 1136, "pool ioctl ABI");
_Static_assert(sizeof(struct pfioc_ruleset) == 1092, "ruleset ioctl ABI");
_Static_assert(DIOCCHANGERULE == 0xcc20441aUL, "DIOCCHANGERULE ABI");
_Static_assert(DIOCGETRULES == 0xcc204406UL, "DIOCGETRULES ABI");
_Static_assert(DIOCGETRULE == 0xcc204407UL, "DIOCGETRULE ABI");
_Static_assert(sizeof(struct pfsync_state) == 297, "pfsync_state ABI");
_Static_assert(_Alignof(struct pfsync_state) == 1, "packed state ABI");
_Static_assert(offsetof(struct pfsync_state, rule) == 216, "state rule ABI");
_Static_assert(offsetof(struct pfsync_state, anchor) == 220, "state anchor ABI");
_Static_assert(sizeof(struct pfioc_states) == 16, "GETSTATES ABI");
_Static_assert(sizeof(struct pfioc_state_kill) == 216, "KILLSTATES ABI");
_Static_assert(offsetof(struct pfioc_state_kill, psk_ownername) == 152, "state owner selector ABI");
_Static_assert(sizeof(struct pfioc_trans) == 16, "transaction ABI");
_Static_assert(sizeof(struct pfioc_trans_e) == 1032, "transaction element ABI");
_Static_assert(DIOCGETSTATES == 0xc0104419UL, "GETSTATES ioctl ABI");
_Static_assert(DIOCKILLSTATES == 0xc0d84429UL, "KILLSTATES ioctl ABI");
_Static_assert(sizeof(struct veyra_pf_status_abi) == 440, "PF status ABI");
_Static_assert(offsetof(struct veyra_pf_status_abi, states) == 380, "PF state count offset");
_Static_assert(sizeof(struct veyra_pfi_iface_entry_abi) == 168, "PF interface entry ABI");
_Static_assert(offsetof(struct veyra_pfi_iface_entry_abi, flags) == 152, "PF interface flag offset");
_Static_assert(sizeof(struct veyra_pfi_iface_query_abi) == 40, "PF interface query ABI");
_Static_assert(VEYRA_DIOCGETSTATUS == 0xc1b84415UL, "GETSTATUS ioctl ABI");
_Static_assert(VEYRA_DIOCIGETIFACES == 0xc0284457UL, "GETIFACES ioctl ABI");

#define VEYRA_MAX_ROOT_RULES 4096U
static pthread_mutex_t pf_mutex = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local char error_message[384];

static int failure(int code, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(error_message, sizeof(error_message), format, args);
    va_end(args);
    return code ? code : EIO;
}

const char *veyra_pf_last_error(void) { return error_message; }

#include "CPhysicalHostAuthority.h"
#include <stdbool.h>

/* Only the original marked guest or an administrator-enrolled physical host.
 * Authority is established before opening /dev/pf. */
static int guest_authority(int *trusted_directory)
{
    if (trusted_directory) *trusted_directory = -1;
    if (geteuid() != 0)
        return failure(EPERM, "PF guest authority requires effective uid 0");

    char model[128] = {0};
    size_t length = sizeof(model);
    if (sysctlbyname("hw.model", model, &length, NULL, 0) != 0)
        return failure(errno, "Cannot establish VirtualMac hardware identity");
    if (length == 0 || length > sizeof(model) || memchr(model, '\0', length) == NULL)
        return failure(EPERM, "Invalid hardware identity");
    bool virtual_guest = strncmp(model, "VirtualMac", 10) == 0;

    char release[128] = {0};
    length = sizeof(release);
    if (sysctlbyname("kern.osrelease", release, &length, NULL, 0) != 0)
        return failure(errno, "Cannot establish Darwin ABI version");
    /* Pinned XNU is Darwin 25. Other major versions require ABI review, not
     * optimism based on the successful compilation of a private header. */
    if (length == 0 || length > sizeof(release) ||
        memchr(release, '\0', length) == NULL || strncmp(release, "25.", 3) != 0)
        return failure(ENOTSUP, "PF private ABI is pinned to Darwin 25");
    if (!virtual_guest) {
        int result = veyra_host_authorized_directory(trusted_directory);
        return result ? failure(result, "Physical PF authority is not enrolled") : 0;
    }

    const char *components[] = {"Library", "Application Support", "VeyraSystemLab"};
    int directory = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) return failure(errno, "Cannot open trusted marker root");
    int result = 0;
    struct stat info;
    for (size_t i = 0; i <= sizeof(components) / sizeof(components[0]); ++i) {
        if (fstat(directory, &info) != 0) {
            result = failure(errno, "Cannot inspect marker ancestor");
            goto done;
        }
        if (!S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 022) != 0) {
            result = failure(EPERM, "Marker ancestors must be root-owned non-writable directories");
            goto done;
        }
        if (i == sizeof(components) / sizeof(components[0])) break;
        int next = openat(directory, components[i],
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            result = failure(errno, "Cannot open fixed guest marker ancestor without symlinks");
            goto done;
        }
        close(directory);
        directory = next;
    }
    int marker = openat(directory, "guest-authority.json", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (marker < 0) {
        result = failure(errno, "Fixed guest authority marker is unavailable");
        goto done;
    }
    if (fstat(marker, &info) != 0) {
        result = failure(errno, "Cannot inspect guest authority marker");
    } else if (!S_ISREG(info.st_mode) || info.st_nlink != 1 ||
               info.st_uid != 0 || info.st_gid != 0 || (info.st_mode & 07777) != 0600) {
        result = failure(EPERM, "Guest marker must be root:wheel 0600 regular single-link file");
    } else {
        const char expected[] = VEYRA_PF_GUEST_AUTHORITY_JSON;
        char contents[sizeof(expected) + 1] = {0};
        /* Canonical JSON, with at most one final LF, and no extra fields. */
        ssize_t count = pread(marker, contents, sizeof(contents), 0);
        const size_t expected_length = sizeof(expected) - 1;
        if (count < 0) {
            result = failure(errno, "Cannot read guest authority marker");
        } else if ((info.st_size != (off_t)expected_length &&
                    info.st_size != (off_t)(expected_length + 1)) ||
                   count != info.st_size ||
                   memcmp(contents, expected, expected_length) != 0 ||
                   ((size_t)count == expected_length + 1 && contents[expected_length] != '\n')) {
            result = failure(EPERM, "Guest authority marker does not contain the exact fixed lab schema");
        } else {
            struct stat after;
            if (fstat(marker, &after) != 0) {
                result = failure(errno, "Cannot revalidate guest marker metadata");
            } else if (after.st_dev != info.st_dev || after.st_ino != info.st_ino ||
                       after.st_uid != info.st_uid || after.st_gid != info.st_gid ||
                       after.st_mode != info.st_mode || after.st_nlink != 1 ||
                       after.st_size != info.st_size ||
                       after.st_mtimespec.tv_sec != info.st_mtimespec.tv_sec ||
                       after.st_mtimespec.tv_nsec != info.st_mtimespec.tv_nsec) {
                result = failure(EBUSY, "Guest marker changed during authority validation");
            }
        }
    }
    close(marker);
done:
    if (result == 0 && trusted_directory) *trusted_directory = directory;
    else close(directory);
    return result;
}

/* Advisory interprocess serialization for all Veyra shim callers. External
 * root writers do not honor this lock; ticket/image comparisons still apply. */
static int lock_pf(int *lock_fd, bool create)
{
    *lock_fd = -1;
    int directory = -1;
    int result = guest_authority(&directory);
    if (result != 0) return result;
    if (directory < 0) return failure(EPROTO, "Trusted guest directory descriptor is unavailable");
    int flags = O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    int fd = openat(directory, "pf-shim.lock", flags | (create ? O_CREAT : 0), 0600);
    close(directory);
    if (fd < 0) return failure(errno, "Cannot open fixed guest PF serialization lock");
    struct stat info;
    if (fstat(fd, &info) != 0) {
        result = failure(errno, "Cannot inspect guest PF lock");
    } else if (!S_ISREG(info.st_mode) || info.st_uid != 0 || info.st_gid != 0 ||
               info.st_nlink != 1 || (info.st_mode & 07777) != 0600) {
        result = failure(EPERM, "Guest PF lock is not root:wheel 0600 single-link regular file");
    } else if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        result = failure(errno, "Another Veyra PF shim operation holds the guest lock");
    }
    if (result != 0) close(fd);
    else *lock_fd = fd;
    return result;
}

static int lock_guest(int *lock_fd) { return lock_pf(lock_fd, true); }

int veyra_pf_check_guest_authority(void)
{
    error_message[0] = '\0';
    return guest_authority(NULL);
}

struct rule_image {
    struct pf_rule rule;
    char anchor_call[MAXPATHLEN];
    uint32_t pool_count;
    uint32_t live_states; /* Observation only; excluded from semantic equality. */
};
struct root_snapshot {
    uint32_t count;
    uint32_t ticket;
    struct rule_image *images;
};

/* Exclude only kernel-maintained counters/linkage/numbering. Keep match,
 * action, quick, label, owner, creator, priority and every policy option.
 * DIOCGETRULE itself redacts kernel pointers (XNU pf_rule_copyout).
 * Address-wrapper p is a changing dynamic/table population count on copyout.
 */
static void normalize_rule(struct pf_rule *rule)
{
    memset(rule->skip, 0, sizeof(rule->skip));
    memset(&rule->entries, 0, sizeof(rule->entries));
    memset(&rule->rpool.list, 0, sizeof(rule->rpool.list));
    rule->rpool.cur = NULL;
    rule->evaluations = 0;
    memset(rule->packets, 0, sizeof(rule->packets));
    memset(rule->bytes, 0, sizeof(rule->bytes));
    rule->states = 0;
    rule->src_nodes = 0;
    rule->nr = 0;
    rule->kif = NULL;
    rule->anchor = NULL;
    rule->overload_tbl = NULL;
    memset(&rule->src.addr.p, 0, sizeof(rule->src.addr.p));
    memset(&rule->dst.addr.p, 0, sizeof(rule->dst.addr.p));
}

static struct pf_rule expected_hook(void)
{
    struct pf_rule rule;
    memset(&rule, 0, sizeof(rule));
    rule.action = PF_PASS;
    rule.quick = 1;
    rule.rtableid = UINT_MAX;
    rule.anchor_relative = 1;
    strlcpy(rule.label, VEYRA_PF_HOOK_LABEL, sizeof(rule.label));
    strlcpy(rule.owner, VEYRA_PF_OWNER_ANCHOR, sizeof(rule.owner));
    return rule;
}

static int exact_hook(const struct rule_image *image)
{
    if (strcmp(image->anchor_call, VEYRA_PF_OWNER_ANCHOR) != 0 || image->rule.cuid != 0 || image->pool_count != 0)
        return 0;
    struct pf_rule actual = image->rule;
    struct pf_rule expected = expected_hook();
    normalize_rule(&actual);
    actual.cpid = 0; /* creator PID is informational; creator uid is checked */
    return memcmp(&actual, &expected, sizeof(actual)) == 0;
}

/* Treat owner label/name or any absolute, descendant, or wildcard call into
 * the owned namespace as conflict. Never adopt a merely similarly named rule. */
static int owner_reference(const struct rule_image *image)
{
    if (strcmp(image->rule.label, VEYRA_PF_HOOK_LABEL) == 0 ||
        strcmp(image->rule.owner, VEYRA_PF_OWNER_ANCHOR) == 0) return 1;
    const char *call = image->anchor_call;
    if (*call == '/') ++call;
    const size_t n = sizeof(VEYRA_PF_OWNER_ANCHOR) - 1;
    return strncmp(call, VEYRA_PF_OWNER_ANCHOR, n) == 0 &&
           (call[n] == '\0' || call[n] == '/');
}

static void dispose_snapshot(struct root_snapshot *snapshot)
{
    free(snapshot->images);
    memset(snapshot, 0, sizeof(*snapshot));
}

static int snapshot_ruleset(int fd, const char *anchor, uint8_t rule_action, struct root_snapshot *snapshot)
{
    struct pfioc_rule query;
    memset(snapshot, 0, sizeof(*snapshot));
    memset(&query, 0, sizeof(query));
    strlcpy(query.anchor, anchor, sizeof(query.anchor));
    query.rule.action = rule_action;
    if (ioctl(fd, DIOCGETRULES, &query) != 0)
        return failure(errno, "DIOCGETRULES failed for root filter rules");
    if (query.nr > VEYRA_MAX_ROOT_RULES)
        return failure(E2BIG, "Root filter rules exceed bounded inspection limit");
    snapshot->count = query.nr;
    snapshot->ticket = query.ticket;
    if (snapshot->count != 0) {
        snapshot->images = calloc(snapshot->count, sizeof(*snapshot->images));
        if (!snapshot->images) return failure(ENOMEM, "Cannot allocate root rule snapshot");
    }
    for (uint32_t i = 0; i < snapshot->count; ++i) {
        memset(&query, 0, sizeof(query));
        strlcpy(query.anchor, anchor, sizeof(query.anchor));
        query.rule.action = rule_action;
        query.ticket = snapshot->ticket;
        query.nr = i;
        if (ioctl(fd, DIOCGETRULE, &query) != 0) {
            int code = errno;
            dispose_snapshot(snapshot);
            return failure(code, "Root rule %u changed or could not be inspected", i);
        }
        if (query.rule.nr != i || memchr(query.anchor_call, '\0', sizeof(query.anchor_call)) == NULL ||
            memchr(query.rule.label, '\0', sizeof(query.rule.label)) == NULL ||
            memchr(query.rule.ifname, '\0', sizeof(query.rule.ifname)) == NULL ||
            memchr(query.rule.owner, '\0', sizeof(query.rule.owner)) == NULL) {
            dispose_snapshot(snapshot);
            return failure(EPROTO, "Unexpected Darwin root rule copyout");
        }
        snapshot->images[i].rule = query.rule;
        snapshot->images[i].live_states = query.rule.states;
        memcpy(snapshot->images[i].anchor_call, query.anchor_call, sizeof(query.anchor_call));
        normalize_rule(&snapshot->images[i].rule);
        struct pfioc_pooladdr pool;
        memset(&pool, 0, sizeof(pool));
        strlcpy(pool.anchor, anchor, sizeof(pool.anchor));
        pool.ticket = snapshot->ticket;
        pool.r_action = rule_action;
        pool.r_num = i;
        if (ioctl(fd, DIOCGETADDRS, &pool) != 0) {
            int code = errno;
            dispose_snapshot(snapshot);
            return failure(code, "Cannot inspect rule address-pool membership");
        }
        snapshot->images[i].pool_count = pool.nr;
    }
    memset(&query, 0, sizeof(query));
    strlcpy(query.anchor, anchor, sizeof(query.anchor));
    query.rule.action = rule_action;
    if (ioctl(fd, DIOCGETRULES, &query) != 0) {
        int code = errno;
        dispose_snapshot(snapshot);
        return failure(code, "Cannot revalidate root rule snapshot ticket");
    }
    if (query.ticket != snapshot->ticket || query.nr != snapshot->count) {
        dispose_snapshot(snapshot);
        return failure(EBUSY, "Root filter rules changed while taking snapshot");
    }
    return 0;
}

static int snapshot_rules(int fd, const char *anchor, struct root_snapshot *snapshot)
{
    return snapshot_ruleset(fd, anchor, PF_PASS, snapshot);
}

static int snapshot_root(int fd, struct root_snapshot *snapshot)
{
    return snapshot_rules(fd, "", snapshot);
}

static int inspect_snapshot(const struct root_snapshot *snapshot, struct veyra_pf_inspection *inspection)
{
    memset(inspection, 0, sizeof(*inspection));
    inspection->owner_rule_number = UINT32_MAX;
    inspection->root_rule_count = snapshot->count;
    inspection->root_ticket = snapshot->ticket;
    for (uint32_t i = 0; i < snapshot->count; ++i) {
        const struct rule_image *image = &snapshot->images[i];
        if (image->rule.quick) ++inspection->root_quick_rule_count;
        if (owner_reference(image)) {
            ++inspection->owner_reference_count;
            inspection->owner_rule_number = i;
            inspection->owned_hook_exact = (uint32_t)exact_hook(image);
            inspection->owned_hook_first = (uint32_t)(i == 0);
        }
    }
    if (inspection->owner_reference_count == 0)
        return failure(ENOENT, "Owned root hook is absent");
    if (inspection->owner_reference_count != 1 || !inspection->owned_hook_exact ||
        !inspection->owned_hook_first)
        return failure(EEXIST, "Owned root namespace conflicts, is duplicated, modified, or not first");
    return 0;
}

static int same_image(const struct rule_image *a, const struct rule_image *b)
{
    return memcmp(&a->rule, &b->rule, sizeof(a->rule)) == 0 &&
           strcmp(a->anchor_call, b->anchor_call) == 0 && a->pool_count == b->pool_count;
}

static int same_foreign_rules(const struct root_snapshot *before, uint32_t before_skip,
                              const struct root_snapshot *after, uint32_t after_skip)
{
    uint32_t a = 0, b = 0;
    while (a < before->count || b < after->count) {
        if (a == before_skip) ++a;
        if (b == after_skip) ++b;
        if (a == before->count || b == after->count) break;
        if (!same_image(&before->images[a], &after->images[b]))
            return 0;
        ++a;
        ++b;
    }
    if (a == before_skip) ++a;
    if (b == after_skip) ++b;
    return a == before->count && b == after->count;
}

static int canonical_interface(const char *name, const char *prefix);

#define VEYRA_PFRULE_PFM UINT32_C(0x00020000)
#define VEYRA_PFRULE_NODF UINT32_C(0x00000100)
#define VEYRA_PF_EXTFILTER_APD 1U

/* Pinned Darwin PF needs an exact structural match. PFM tickets/priority
 * identify and order existing rules. They are not packet actions. Non-quick
 * pass rules only create state if selected, and an exact Veyra quick leaf
 * takes precedence after the caller verifies the previous state table.
 * Darwin applies IPv4 DF clearing and fragment reassembly before filtering.
 * Do not accept changes to TTL, routing, tags, state limits, or IP options
 * beyond the finite pass/scrub forms below. */
static int plain_foreign_rule(const struct rule_image *image, uint8_t action)
{
    if (!image || image->anchor_call[0] || image->pool_count ||
        (action != PF_PASS && action != PF_SCRUB) || image->rule.action != action)
        return 0;
    const struct pf_rule *r = &image->rule;
    if (memchr(r->ifname, '\0', sizeof(r->ifname)) == NULL ||
        memchr(r->label, '\0', sizeof(r->label)) == NULL ||
        memchr(r->owner, '\0', sizeof(r->owner)) == NULL ||
        (r->ifname[0] && !canonical_interface(r->ifname, "en")) ||
        (r->rtableid != 0 && r->rtableid != UINT_MAX)) return 0;
    struct pf_rule actual = *r, expected;
    memset(&expected, 0, sizeof(expected));
    normalize_rule(&actual);
    expected.action = action;
    expected.rtableid = r->rtableid; /* Both are invalid scopes in pinned pf.c. */
    strlcpy(expected.ifname, r->ifname, sizeof(expected.ifname));
    /* Labels/owner and creator identity do not change packet evaluation.
     * Owner namespace conflicts are checked by inspect_snapshot separately. */
    strlcpy(expected.label, r->label, sizeof(expected.label));
    strlcpy(expected.owner, r->owner, sizeof(expected.owner));
    expected.cuid = r->cuid;
    expected.cpid = r->cpid;
    if (r->rule_flag & VEYRA_PFRULE_PFM) {
        expected.rule_flag = VEYRA_PFRULE_PFM;
        expected.ticket = r->ticket;
        expected.priority = r->priority;
        if (action == PF_SCRUB && r->ifname[0])
            expected.rule_flag |= r->rule_flag & VEYRA_PFRULE_NODF;
        if (action == PF_PASS && r->af == AF_INET) {
            expected.af = AF_INET;
            if (r->rpool.af == AF_INET) expected.rpool.af = AF_INET;
            if (r->proto == IPPROTO_IGMP || r->proto == IPPROTO_ESP) expected.proto = r->proto;
            if (r->proto == 0 && r->keep_state == PF_STATE_NORMAL && r->extfilter <= 3)
                expected.extfilter = r->extfilter;
        }
    }
    if (action == PF_PASS) {
        if ((r->keep_state != 0 && r->keep_state != PF_STATE_NORMAL) || r->allow_opts > 1)
            return 0;
        expected.keep_state = r->keep_state;
        expected.allow_opts = r->allow_opts;
        /* The ordinary parser state default SYN/SYN|ACK is only a TCP match.
         * No other TCP flag grammar or state mode is admitted. */
        if (r->keep_state == PF_STATE_NORMAL && r->flags == 0x02 && r->flagset == 0x12) {
            expected.flags = 0x02;
            expected.flagset = 0x12;
        }
    }
    return memcmp(&actual, &expected, sizeof(actual)) == 0;
}

static int safe_anchor_path(const char *path)
{
    if (!*path || *path == '/' || strstr(path, "..") || strstr(path, "//") ||
        path[strlen(path) - 1] == '/') return 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-' || *p == '/'))
            return 0;
        if (*p == '.' && (p == (const unsigned char *)path || p[-1] == '/') &&
            (p[1] == '/' || p[1] == '\0')) return 0;
    }
    return 1;
}

static int foreign_anchor_path(const struct rule_image *image, uint8_t action,
                               const char *scope, char path[MAXPATHLEN])
{
    const struct pf_rule *rule = &image->rule;
    const char *call = image->anchor_call;
    if (!*call || rule->action != action || rule->anchor_relative > 1 || rule->anchor_wildcard > 1 ||
        rule->keep_state || rule->allow_opts || (rule->anchor_relative == 0) != (*call == '/')) return 0;
    struct rule_image hook = *image;
    memset(hook.anchor_call, 0, sizeof(hook.anchor_call));
    hook.rule.anchor_relative = 0;
    hook.rule.anchor_wildcard = 0;
    hook.rule.action = PF_PASS;
    if (!plain_foreign_rule(&hook, PF_PASS)) return 0;

    char target[MAXPATHLEN];
    strlcpy(target, call + (*call == '/'), sizeof(target));
    if (rule->anchor_wildcard) {
        size_t len = strlen(target);
        if (!strcmp(target, "*")) target[0] = '\0';
        else if (len >= 3 && !strcmp(target + len - 2, "/*")) target[len - 2] = '\0';
        else return 0;
    }
    int size;
    if (!rule->anchor_relative || !*scope) size = snprintf(path, MAXPATHLEN, "%s", target);
    else size = snprintf(path, MAXPATHLEN, "%s%s%s", scope, *target ? "/" : "", target);
    if (size <= 0 || size >= MAXPATHLEN || !safe_anchor_path(path)) return 0;
    if (!*scope) return 1;
    if (!strcmp(scope, path)) return rule->anchor_wildcard && !*target;
    size_t scope_size = strlen(scope);
    return !strncmp(scope, path, scope_size) && path[scope_size] == '/';
}

#define VEYRA_MAX_FOREIGN_DEPTH 8U
#define VEYRA_MAX_FOREIGN_CHILDREN 32U
struct foreign_budget { unsigned rules; unsigned scopes; CC_SHA256_CTX *digest; };

static int check_foreign_scope(int fd, const char *path, uint8_t action, unsigned depth,
                               struct foreign_budget *budget, const struct root_snapshot *known);

static int foreign_children(int fd, const char *path, struct pfioc_ruleset *query)
{
    memset(query, 0, sizeof(*query));
    strlcpy(query->path, path, sizeof(query->path));
    return ioctl(fd, DIOCGETRULESETS, query) == 0 ? 0 :
        failure(errno, "Cannot inspect foreign wildcard child anchors");
}

static int foreign_child_name(int fd, const char *path, unsigned index, struct pfioc_ruleset *query)
{
    memset(query, 0, sizeof(*query));
    strlcpy(query->path, path, sizeof(query->path));
    query->nr = index;
    if (ioctl(fd, DIOCGETRULESET, query) != 0) return failure(errno, "Cannot read foreign child anchor");
    if (!memchr(query->name, '\0', sizeof(query->name)) || !safe_anchor_path(query->name) ||
        strchr(query->name, '/')) return failure(EPROTO, "Invalid foreign child anchor name");
    return 0;
}

static int check_foreign_wildcard(int fd, const char *path, uint8_t action, unsigned depth,
                                  struct foreign_budget *budget)
{
    struct pfioc_ruleset query;
    int result = foreign_children(fd, path, &query);
    if (result != 0) return result;
    unsigned count = query.nr;
    if (count > VEYRA_MAX_FOREIGN_CHILDREN) return failure(E2BIG, "Too many foreign wildcard children");
    char names[VEYRA_MAX_FOREIGN_CHILDREN][sizeof(query.name)];
    for (unsigned i = 0; i < count; ++i) {
        result = foreign_child_name(fd, path, i, &query);
        if (result != 0) return result;
        strlcpy(names[i], query.name, sizeof(names[i]));
        char child[MAXPATHLEN];
        int size = snprintf(child, sizeof(child), "%s/%s", path, names[i]);
        if (size < 0 || (size_t)size >= sizeof(child)) return failure(E2BIG, "Foreign child path is too long");
        result = check_foreign_scope(fd, child, action, depth, budget, NULL);
        if (result != 0) return result;
    }
    result = foreign_children(fd, path, &query);
    if (result != 0) return result;
    if (query.nr != count) return failure(EBUSY, "Foreign wildcard child count changed during inspection");
    for (unsigned i = 0; i < count; ++i) {
        result = foreign_child_name(fd, path, i, &query);
        if (result != 0) return result;
        if (strcmp(names[i], query.name)) return failure(EBUSY, "Foreign wildcard children changed during inspection");
    }
    return 0;
}

static int check_foreign_scope(int fd, const char *path, uint8_t action, unsigned depth,
                               struct foreign_budget *budget, const struct root_snapshot *known)
{
    if (depth > VEYRA_MAX_FOREIGN_DEPTH || !budget->scopes)
        return failure(E2BIG, "Foreign anchor traversal exceeds inspection bounds");
    --budget->scopes;
    struct root_snapshot before = {0}, after = {0};
    int result = known ? 0 : snapshot_ruleset(fd, path, action, &before);
    if (!known) known = &before;
    if (result != 0) goto done;
    if (known->count > budget->rules) {
        result = failure(E2BIG, "Foreign rules exceed bounded inspection limit");
        goto done;
    }
    budget->rules -= known->count;
    if (budget->digest) {
        CC_SHA256_Update(budget->digest, path, (CC_LONG)strlen(path) + 1);
        CC_SHA256_Update(budget->digest, &action, sizeof(action));
        CC_SHA256_Update(budget->digest, &known->ticket, sizeof(known->ticket));
        CC_SHA256_Update(budget->digest, &known->count, sizeof(known->count));
    }
    for (uint32_t i = 0; i < known->count; ++i) {
        const struct rule_image *image = &known->images[i];
        if (budget->digest) {
            CC_SHA256_Update(budget->digest, &image->rule, sizeof(image->rule));
            CC_SHA256_Update(budget->digest, image->anchor_call, (CC_LONG)strlen(image->anchor_call) + 1);
            CC_SHA256_Update(budget->digest, &image->pool_count, sizeof(image->pool_count));
        }
        if (owner_reference(image)) {
            if (!*path && action == PF_PASS && exact_hook(image)) continue;
            result = failure(ENOTSUP, "Foreign rule references the reserved Veyra PF namespace");
            goto done;
        }
        if (plain_foreign_rule(image, action)) continue;
        char target[MAXPATHLEN];
        if (!foreign_anchor_path(image, action, path, target)) {
            result = failure(ENOTSUP, "Foreign PF rule has unclassified filter, normalization, or translation behavior");
            goto done;
        }
        result = image->rule.anchor_wildcard
            ? check_foreign_wildcard(fd, target, action, depth + 1, budget)
            : check_foreign_scope(fd, target, action, depth + 1, budget, NULL);
        if (result != 0) goto done;
    }
    result = snapshot_ruleset(fd, path, action, &after);
    if (result == 0 && (after.ticket != known->ticket ||
        !same_foreign_rules(known, UINT32_MAX, &after, UINT32_MAX)))
        result = failure(EBUSY, "Foreign PF rules changed during composition inspection");
done:
    dispose_snapshot(&before);
    dispose_snapshot(&after);
    return result;
}

static int read_foreign_composition(int fd, const struct root_snapshot *snapshot, CC_SHA256_CTX *digest)
{
    /* Check reachable foreign rules, including translation/dummynet anchors
     * that run independently of the filter hook. Unknown direct rules in
     * those categories are incompatible with the lock. */
    struct foreign_budget budget = {.rules = 256, .scopes = 64, .digest = digest};
    const uint8_t actions[] = {PF_PASS, PF_SCRUB, PF_NAT, PF_BINAT, PF_RDR, PF_DUMMYNET};
    for (size_t i = 0; i < sizeof(actions); ++i) {
        int result = check_foreign_scope(fd, "", actions[i], 0, &budget,
                                         actions[i] == PF_PASS ? snapshot : NULL);
        if (result != 0) return result;
    }
    return 0;
}

static int foreign_composition(int fd, const struct root_snapshot *snapshot)
{
    return read_foreign_composition(fd, snapshot, NULL);
}

static int child_anchor_empty(int fd)
{
    const uint8_t actions[] = {PF_SCRUB, PF_PASS, PF_NAT, PF_BINAT, PF_RDR, PF_DUMMYNET};
    for (size_t i = 0; i < sizeof(actions); ++i) {
        struct pfioc_rule query;
        memset(&query, 0, sizeof(query));
        strlcpy(query.anchor, VEYRA_PF_OWNER_ANCHOR, sizeof(query.anchor));
        query.rule.action = actions[i];
        if (ioctl(fd, DIOCGETRULES, &query) != 0)
            return failure(errno, "Cannot inspect owned child anchor before hook removal");
        if (query.nr != 0)
            return failure(EBUSY, "Owned child anchor must be empty before removing root hook");
    }
    struct pfioc_ruleset children;
    memset(&children, 0, sizeof(children));
    strlcpy(children.path, VEYRA_PF_OWNER_ANCHOR, sizeof(children.path));
    if (ioctl(fd, DIOCGETRULESETS, &children) != 0)
        return failure(errno, "Cannot inspect owned descendant anchors");
    if (children.nr != 0)
        return failure(EBUSY, "Owned child anchor has descendant anchors; refusing hook removal");
    return 0;
}

static int open_pf_readonly(int *fd, int *lock_fd)
{
    *fd = *lock_fd = -1;
    int result = lock_pf(lock_fd, false);
    if (result != 0) return result;
    *fd = open("/dev/pf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (*fd < 0) return failure(errno, "Cannot open PF for native readback");
    struct stat device;
    if (fstat(*fd, &device) != 0 || !S_ISCHR(device.st_mode) || device.st_uid != 0)
        return failure(EPERM, "PF device identity could not be verified");
    return 0;
}

static int read_interface_filtering(int fd, int *unsafe_skip, CC_SHA256_CTX *digest)
{
    struct veyra_pfi_iface_entry_abi entries[256] = {0};
    struct veyra_pfi_iface_query_abi query = {
        .buffer = entries, .entry_size = sizeof(entries[0]), .count = sizeof(entries) / sizeof(entries[0])
    };
    if (ioctl(fd, VEYRA_DIOCIGETIFACES, &query) != 0)
        return failure(errno, "Cannot read native PF interface flags");
    if (query.count < 1 || (size_t)query.count > sizeof(entries) / sizeof(entries[0]))
        return failure(E2BIG, "Native PF interface inventory was empty or truncated");
    *unsafe_skip = 0;
    for (int i = 0; i < query.count; ++i) {
        const struct veyra_pfi_iface_entry_abi *entry = &entries[i];
        if (!memchr(entry->name, '\0', sizeof(entry->name)) || !entry->name[0] ||
            (i > 0 && strcmp(entries[i - 1].name, entry->name) >= 0))
            return failure(EPROTO, "Native PF interface inventory was malformed");
        int skip = entry->flags & VEYRA_PFI_IFLAG_SKIP;
        if (skip && strcmp(entry->name, "lo0")) *unsafe_skip = 1;
        if (digest) {
            CC_SHA256_Update(digest, entry->name, (CC_LONG)strlen(entry->name) + 1);
            CC_SHA256_Update(digest, &skip, sizeof(skip));
        }
    }
    return 0;
}

static int read_owned_scope(int fd, int *occupied)
{
    struct pfioc_ruleset query;
    int result = foreign_children(fd, "", &query);
    if (result != 0) return result;
    unsigned count = query.nr;
    if (count > 256) return failure(E2BIG, "Native PF root namespace inventory is too large");
    for (unsigned i = 0; i < count; ++i) {
        result = foreign_child_name(fd, "", i, &query);
        if (result != 0) return result;
        if (strcmp(query.name, VEYRA_PF_OWNER_ANCHOR)) continue;
        result = child_anchor_empty(fd);
        if (result == EBUSY) { *occupied = 1; break; }
        if (result != 0) return result;
        break;
    }
    result = foreign_children(fd, "", &query);
    if (result == 0 && query.nr != count)
        result = failure(EBUSY, "Native PF root namespace changed during readback");
    return result;
}

static int read_fresh_capture(int fd, struct veyra_pf_fresh_readback *readback)
{
    memset(readback, 0, sizeof(*readback));
    struct root_snapshot snapshot = {0};
    struct veyra_pf_status_abi status = {0};
    int result;
    if (ioctl(fd, VEYRA_DIOCGETSTATUS, &status) != 0) {
        result = failure(errno, "Cannot read native PF status");
        goto done;
    }
    if (status.running > 1) {
        result = failure(EPROTO, "Invalid native PF running flag");
        goto done;
    }
    readback->state_count = status.states;
    readback->pf_enabled = status.running != 0;
    CC_SHA256_CTX digest;
    CC_SHA256_Init(&digest);
    result = read_interface_filtering(fd, &readback->non_loopback_skip, &digest);
    if (result != 0) goto done;
    result = snapshot_root(fd, &snapshot);
    if (result != 0) goto done;
    struct veyra_pf_inspection inspection;
    result = inspect_snapshot(&snapshot, &inspection);
    if (result != 0 && result != ENOENT && result != EEXIST) goto done;
    readback->owned_scope_occupied = result != ENOENT;
    result = read_owned_scope(fd, &readback->owned_scope_occupied);
    if (result != 0) goto done;
    result = read_foreign_composition(fd, &snapshot, &digest);
    if (result != 0 && result != ENOTSUP) goto done;
    readback->foreign_policy_compatible = result == 0;
    uint8_t bytes[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(bytes, &digest);
    for (size_t i = 0; i < sizeof(bytes); ++i)
        snprintf(readback->policy_digest + i * 2, 3, "%02x", bytes[i]);
    result = 0;
    error_message[0] = '\0';
done:
    dispose_snapshot(&snapshot);
    return result;
}

int veyra_pf_read_fresh_capture(struct veyra_pf_fresh_readback *readback)
{
    if (!readback) return failure(EINVAL, "Missing native PF preflight output");
    error_message[0] = '\0';
    int fd, lock_fd;
    int result = open_pf_readonly(&fd, &lock_fd);
    if (result == 0) result = read_fresh_capture(fd, readback);
    if (fd >= 0) close(fd);
    if (lock_fd >= 0) close(lock_fd);
    return result;
}

int veyra_pf_validate_interface_filtering(void)
{
    error_message[0] = '\0';
    int fd, lock_fd, unsafe_skip;
    int result = open_pf_readonly(&fd, &lock_fd);
    if (result == 0) result = read_interface_filtering(fd, &unsafe_skip, NULL);
    if (result == 0 && unsafe_skip) result = failure(ENOTSUP, "PF skips a non-loopback interface");
    if (fd >= 0) close(fd);
    if (lock_fd >= 0) close(lock_fd);
    return result;
}

static int no_states(int fd);
static int empty_hook_has_no_states(int fd, const struct root_snapshot *root);
enum operation { OP_INSPECT, OP_COMPOSITION, OP_INSTALL, OP_REMOVE };

static int operate(enum operation operation, struct veyra_pf_inspection *inspection)
{
    error_message[0] = '\0';
    int result = pthread_mutex_lock(&pf_mutex);
    if (result != 0) return failure(result, "Cannot serialize PF shim operation");
    int fd = -1, lock_fd = -1;
    struct root_snapshot before = {0}, acquired = {0}, after = {0};
    result = lock_guest(&lock_fd);
    if (result != 0) goto done;
    if (operation == OP_INSTALL && veyra_host_authorized() == 0 && (result = veyra_host_can_activate()) != 0) {
        result = failure(result, "Physical PF installation requires an active watchdog trial");
        goto done;
    }
    fd = open("/dev/pf", ((operation == OP_INSPECT || operation == OP_COMPOSITION) ? O_RDONLY : O_RDWR) | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        result = failure(errno, "Cannot open guest PF device");
        goto done;
    }
    struct stat device;
    if (fstat(fd, &device) != 0) {
        result = failure(errno, "Cannot inspect PF device identity");
        goto done;
    }
    if (!S_ISCHR(device.st_mode) || device.st_uid != 0) {
        result = failure(EPERM, "PF path is not a root-owned character device");
        goto done;
    }
    result = snapshot_root(fd, &before);
    if (result != 0) goto done;
    struct veyra_pf_inspection local;
    result = inspect_snapshot(&before, &local);
    if (inspection) *inspection = local;
    if ((operation == OP_COMPOSITION || operation == OP_INSTALL) && (result == 0 || result == ENOENT)) {
        int composition = foreign_composition(fd, &before);
        if (composition != 0) { result = composition; goto done; }
        /* ENOENT from hook inspection is distinct from affirmative foreign
         * classification. Never turn ENOENT from a failed traversal into 0. */
        if (operation == OP_COMPOSITION) {
            result = snapshot_root(fd, &after);
            if (result == 0 && (after.ticket != before.ticket || after.count != before.count ||
                !same_foreign_rules(&before, UINT32_MAX, &after, UINT32_MAX)))
                result = failure(EBUSY, "Root rules changed during foreign composition inspection");
        }
    }
    if (operation == OP_INSPECT || operation == OP_COMPOSITION) goto done;
    if (operation == OP_INSTALL) {
        if (result == 0) goto done;
        if (result != ENOENT) goto done;
    } else {
        if (result != 0) goto done;
        result = child_anchor_empty(fd);
        if (result == 0) result = empty_hook_has_no_states(fd, &before);
        if (result != 0) goto done;
    }

    /* DIOCCHANGERULE GET_TICKET, as in pfctl-rs utils::get_ticket.
     * It increments, rather than merely reads, the active ticket. Compare the
     * expected increment AND re-read the complete root image with that ticket. */
    result = guest_authority(NULL);
    if (result != 0) goto done;
    struct pfioc_rule change;
    memset(&change, 0, sizeof(change));
    change.rule.action = PF_PASS;
    change.action = PF_CHANGE_GET_TICKET;
    if (ioctl(fd, DIOCCHANGERULE, &change) != 0) {
        result = failure(errno, "Cannot acquire root filter change ticket");
        goto done;
    }
    if (change.ticket != (uint32_t)(before.ticket + 1)) {
        result = failure(EBUSY, "Concurrent root PF writer detected while acquiring ticket");
        goto done;
    }
    result = snapshot_root(fd, &acquired);
    if (result != 0) goto done;
    if (acquired.ticket != change.ticket || acquired.count != before.count ||
        !same_foreign_rules(&before, UINT32_MAX, &acquired, UINT32_MAX)) {
        result = failure(EBUSY, "Root filter image changed before selective mutation");
        goto done;
    }
    if (operation == OP_INSTALL) {
        result = foreign_composition(fd, &acquired);
        if (result != 0) goto done;
        struct pfioc_pooladdr pool;
        memset(&pool, 0, sizeof(pool));
        if (ioctl(fd, DIOCBEGINADDRS, &pool) != 0) {
            result = failure(errno, "Cannot acquire empty pool ticket for root anchor hook");
            goto done;
        }
        change.pool_ticket = pool.ticket;
        change.action = PF_CHANGE_ADD_HEAD;
        change.rule = expected_hook();
        strlcpy(change.anchor_call, VEYRA_PF_OWNER_ANCHOR, sizeof(change.anchor_call));
    } else {
        result = child_anchor_empty(fd);
        if (result == 0) result = empty_hook_has_no_states(fd, &acquired);
        if (result != 0) goto done;
        /* Only the previously exact, unique first hook, under its matching
         * ticket, is removable. No scanning-delete, flush, or blanket fallback. */
        change.action = PF_CHANGE_REMOVE;
        change.nr = 0;
    }
    if (ioctl(fd, DIOCCHANGERULE, &change) != 0) {
        int code = errno;
        result = failure(code, "Selective root hook mutation rejected; possible concurrent PF writer");
        goto done;
    }
    result = snapshot_root(fd, &after);
    if (result != 0) {
        result = failure(result, "Hook mutation completed but postimage unavailable; state is unverified");
        goto done;
    }
    if (after.ticket != (uint32_t)(acquired.ticket + 1)) {
        result = failure(EBUSY, "Hook mutation completed but concurrent root writer invalidated verification");
        goto done;
    }
    int status = inspect_snapshot(&after, &local);
    if (operation == OP_INSTALL) {
        if (status != 0 || after.count != before.count + 1 ||
            !same_foreign_rules(&before, UINT32_MAX, &after, 0)) {
            result = failure(EBUSY, "Installed root hook or foreign-rule postimage differs; no blind rollback");
            goto done;
        }
        result = foreign_composition(fd, &after);
        if (result != 0) {
            result = failure(result, "Root hook installed but foreign filter/scrub composition is unverified");
            goto done;
        }
    } else {
        if (status != ENOENT || after.count + 1 != before.count ||
            !same_foreign_rules(&before, 0, &after, UINT32_MAX)) {
            result = failure(EBUSY, "Removed root hook but foreign-rule postimage differs; no blind rollback");
            goto done;
        }
    }
    result = 0;
done:
    dispose_snapshot(&before);
    dispose_snapshot(&acquired);
    dispose_snapshot(&after);
    if (fd >= 0) close(fd);
    if (lock_fd >= 0) close(lock_fd);
    pthread_mutex_unlock(&pf_mutex);
    if (result == 0) error_message[0] = '\0';
    return result;
}

struct state_snapshot {
    size_t count;
    struct pfsync_state *states;
};

static void dispose_states(struct state_snapshot *snapshot)
{
    free(snapshot->states);
    memset(snapshot, 0, sizeof(*snapshot));
}

/* XNU silently truncates a GETSTATES buffer that is too small. Allocate slack
 * and require strictly less than its capacity, with a hard bounded retry. */
static int snapshot_states(int fd, struct state_snapshot *snapshot)
{
    memset(snapshot, 0, sizeof(*snapshot));
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        struct pfioc_states query;
        memset(&query, 0, sizeof(query));
        if (ioctl(fd, DIOCGETSTATES, &query) != 0)
            return failure(errno, "Cannot size guest PF state snapshot");
        if (query.ps_len < 0 || (size_t)query.ps_len % sizeof(struct pfsync_state) != 0)
            return failure(EPROTO, "Unexpected GETSTATES size for pinned Darwin ABI");
        size_t capacity = (size_t)query.ps_len / sizeof(struct pfsync_state) + 32 * (attempt + 1);
        if (capacity > 65536)
            return failure(E2BIG, "PF state snapshot exceeds safe bounded inspection size");
        struct pfsync_state *buffer = calloc(capacity, sizeof(*buffer));
        if (!buffer) return failure(ENOMEM, "Cannot allocate guest PF state snapshot");
        query.ps_len = (int)(capacity * sizeof(*buffer));
        query.ps_states = buffer;
        if (ioctl(fd, DIOCGETSTATES, &query) != 0) {
            int code = errno;
            free(buffer);
            return failure(code, "Cannot read guest PF states");
        }
        if (query.ps_len < 0 || (size_t)query.ps_len > capacity * sizeof(*buffer) ||
            (size_t)query.ps_len % sizeof(*buffer) != 0) {
            free(buffer);
            return failure(EPROTO, "Invalid GETSTATES copyout length");
        }
        size_t count = (size_t)query.ps_len / sizeof(*buffer);
        if (count < capacity) {
            snapshot->count = count;
            snapshot->states = buffer;
            return 0;
        }
        free(buffer);
    }
    return failure(EBUSY, "PF states are growing too quickly for complete inspection");
}

static int no_states(int fd)
{
    struct state_snapshot snapshot = {0};
    int result = snapshot_states(fd, &snapshot);
    if (result == 0 && snapshot.count != 0)
        result = failure(EBUSY, "Zero global PF states required before claiming/reloading child rules");
    dispose_states(&snapshot);
    return result;
}

/* Finite policy ranks: loopback, one complete physical bootstrap block,
 * optional complete per-local IPv6 blocks (indices0..7), engine TCP/UDP,
 * tunnel, terminal deny. No wildcard labels or root-UID general exception. */
enum policy_kind {
    K_LO = 0, K_D4BO, K_D4BI, K_D4UO, K_D4UI, K_D6O, K_D6I,
    K_RS0, K_RS6, K_RAM, K_RAU, K_NS0, K_NSO, K_NSW, K_NSI,
    K_NSD, K_NSU, K_NAO, K_NAM, K_NAI, K_NAN,
    K_GLOBAL_FIRST, K_GLOBAL_LAST = K_GLOBAL_FIRST + 8 * 12 - 1,
    K_TCP = 200, K_UDP, K_TUN, K_DENY
};

struct global_nd_profile {
    struct pf_addr_wrap local;
    struct pf_addr_wrap network;
    unsigned seen;
};
struct physical_profile {
    char interface[IFNAMSIZ];
    uint32_t base_seen;
    struct pf_addr_wrap dhcp_local;
    struct pf_addr_wrap dhcp_server;
    struct global_nd_profile global[8];
};

static int canonical_interface(const char *name, const char *prefix)
{
    size_t n = strlen(prefix);
    if (strncmp(name, prefix, n) != 0 || !name[n] || (name[n] == '0' && name[n + 1])) return 0;
    unsigned value = 0;
    for (size_t i = n; name[i]; ++i) {
        if (name[i] < '0' || name[i] > '9') return 0;
        value = value * 10 + (unsigned)(name[i] - '0');
        if (value > UINT16_MAX) return 0;
    }
    return 1;
}

static struct pf_addr_wrap address_wrap(int af, const uint8_t *address, unsigned prefix)
{
    struct pf_addr_wrap result;
    memset(&result, 0, sizeof(result));
    unsigned width = af == AF_INET ? 4 : 16;
    memcpy(result.v.a.addr.addr8, address, width);
    for (unsigned i = 0; i < width; ++i) {
        unsigned bits = prefix >= 8 ? 8 : prefix;
        result.v.a.mask.addr8[i] = bits ? (uint8_t)(0xffU << (8 - bits)) : 0;
        prefix -= bits;
    }
    return result;
}

static struct pf_addr_wrap literal_address(int af, const char *address, unsigned prefix)
{
    uint8_t bytes[16] = {0};
    /* All callers use fixed reviewed literals, never untrusted text. */
    if (inet_pton(af, address, bytes) != 1) abort();
    return address_wrap(af, bytes, prefix);
}

static int same_address(const struct pf_addr_wrap *a, const struct pf_addr_wrap *b)
{
    return memcmp(a, b, sizeof(*a)) == 0;
}

static int exact_unicast4(const struct pf_addr_wrap *address)
{
    const uint8_t *b = address->v.a.addr.addr8;
    if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return 0;
    struct pf_addr_wrap expected = address_wrap(AF_INET, b, 32);
    return same_address(address, &expected);
}

static int global_local6(const struct pf_addr_wrap *address)
{
    const uint8_t *b = address->v.a.addr.addr8;
    if ((b[0] & 0xe0) != 0x20 && (b[0] & 0xfe) != 0xfc) return 0;
    struct pf_addr_wrap expected = address_wrap(AF_INET6, b, 128);
    return same_address(address, &expected);
}

static int global_network6(const struct pf_addr_wrap *network, const struct pf_addr_wrap *local)
{
    const uint8_t *a = network->v.a.addr.addr8, *m = network->v.a.mask.addr8;
    unsigned prefix = 0;
    int zero_seen = 0;
    for (unsigned i = 0; i < 16; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            int set = !!(m[i] & (0x80U >> bit));
            if (set && zero_seen) return 0;
            if (set) ++prefix;
            else zero_seen = 1;
        }
        if ((a[i] & m[i]) != a[i] || (local->v.a.addr.addr8[i] & m[i]) != a[i]) return 0;
    }
    if (!(((a[0] & 0xe0) == 0x20 && prefix >= 3) ||
          ((a[0] & 0xfe) == 0xfc && prefix >= 7))) return 0;
    struct pf_addr_wrap expected = address_wrap(AF_INET6, a, prefix);
    return same_address(network, &expected);
}

static struct pf_addr_wrap local_solicited6(const struct pf_addr_wrap *local)
{
    struct pf_addr_wrap result = literal_address(AF_INET6, "ff02::1:ff00:0", 128);
    memcpy(result.v.a.addr.addr8 + 13, local->v.a.addr.addr8 + 13, 3);
    return result;
}

static void exact_port(union pf_rule_xport *port, uint16_t value)
{
    memset(port, 0, sizeof(*port));
    port->range.op = PF_OP_EQ;
    port->range.port[0] = htons(value);
    port->range.port[1] = htons(value);
}

/* pf_match_port only uses endpoint0 for EQ. Both zero and a repeated endpoint1
 * are native parser/builder representations of exactly the same singleton. */
static void canonicalize_singleton(union pf_rule_xport *port)
{
    if (port->range.op == PF_OP_EQ && port->range.port[1] == 0)
        port->range.port[1] = port->range.port[0];
}
static int label_kind(const char *label, char uuid[37])
{
    if (strncmp(label, "veyra:", 6) != 0 || strlen(label) < 45 || label[42] != ':') return -1;
    for (size_t i = 0; i < 36; ++i) {
        char c = label[6 + i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return -1;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    }
    memcpy(uuid, label + 6, 36);
    uuid[36] = '\0';
    const char *suffix = label + 43;
    static const char *const base[] = {
        "lo", "d4bo", "d4bi", "d4uo", "d4ui", "d6o", "d6i", "rs0", "rs6", "ram", "rau",
        "ns0", "nso", "nsw", "nsi", "nsd", "nsu", "nao", "nam", "nai", "nan"
    };
    for (size_t i = 0; i < sizeof(base) / sizeof(base[0]); ++i)
        if (strcmp(suffix, base[i]) == 0) return (int)i;
    static const char *const global[] = {"go", "gu", "gl", "ni", "nl", "nm", "ao", "al", "am", "ai", "il", "im"};
    if (strlen(suffix) == 3 && suffix[2] >= '0' && suffix[2] <= '7') {
        for (size_t i = 0; i < sizeof(global) / sizeof(global[0]); ++i)
            if (strncmp(suffix, global[i], 2) == 0)
                return K_GLOBAL_FIRST + (suffix[2] - '0') * 12 + (int)i;
    }
    if (strcmp(suffix, "tcp") == 0) return K_TCP;
    if (strcmp(suffix, "udp") == 0) return K_UDP;
    if (strcmp(suffix, "tun") == 0) return K_TUN;
    if (strcmp(suffix, "deny") == 0) return K_DENY;
    return -1;
}

static int expected_physical(int kind, const struct pf_rule *actual,
                             struct physical_profile *profile, struct pf_rule *expected)
{
    if (!canonical_interface(actual->ifname, "en"))
        return failure(EEXIST, "Bootstrap exception is not bound to a canonical physical enN interface");
    if (!profile->interface[0]) strlcpy(profile->interface, actual->ifname, sizeof(profile->interface));
    if (strcmp(profile->interface, actual->ifname) != 0)
        return failure(EEXIST, "Bootstrap exceptions use different physical interfaces");
    strlcpy(expected->ifname, profile->interface, sizeof(expected->ifname));
    expected->action = PF_PASS;
    expected->af = AF_INET6;
    expected->proto = IPPROTO_ICMPV6;
    expected->code = 1; /* Darwin PF encodes the exact ICMP code as code+1. */
    struct pf_addr_wrap linklocal = literal_address(AF_INET6, "fe80::", 10);
    struct pf_addr_wrap unspecified = literal_address(AF_INET6, "::", 128);
    struct pf_addr_wrap routers = literal_address(AF_INET6, "ff02::2", 128);
    struct pf_addr_wrap allnodes = literal_address(AF_INET6, "ff02::1", 128);
    struct pf_addr_wrap solicited = literal_address(AF_INET6, "ff02::1:ff00:0", 104);
    expected->src.addr = linklocal;
    expected->dst.addr = linklocal;
    if (kind >= K_GLOBAL_FIRST && kind <= K_GLOBAL_LAST) {
        unsigned index = (unsigned)(kind - K_GLOBAL_FIRST) / 12;
        unsigned field = (unsigned)(kind - K_GLOBAL_FIRST) % 12;
        struct global_nd_profile *g = &profile->global[index];
        g->seen |= 1U << field;
        if (field == 0) {
            if (!global_local6(&actual->src.addr))
                return failure(EEXIST, "Global ND local must be an exact global/ULA unicast IPv6 address");
            g->local = actual->src.addr;
            for (unsigned i = 0; i < index; ++i)
                if (same_address(&profile->global[i].local, &g->local))
                    return failure(EEXIST, "Duplicate global ND local address index");
        }
        if (field == 1) {
            if (!global_network6(&actual->dst.addr, &g->local))
                return failure(EEXIST, "Global ND prefix is not canonical, contained in global/ULA space, and local-containing");
            g->network = actual->dst.addr;
        }
        expected->type = (uint8_t)((field < 6 ? 135 : 136) + 1);
        expected->direction = (field <= 2 || (field >= 6 && field <= 8)) ? PF_OUT : PF_IN;
        switch (field) {
            case 0: expected->src.addr = g->local; expected->dst.addr = solicited; break;
            case 1: expected->src.addr = g->local; expected->dst.addr = g->network; break;
            case 2: expected->src.addr = g->local; break;
            case 3: expected->src.addr = g->network; expected->dst.addr = g->local; break;
            case 4: expected->dst.addr = g->local; break;
            case 5: expected->src.addr = g->network; expected->dst.addr = local_solicited6(&g->local); break;
            case 6: expected->src.addr = g->local; expected->dst.addr = g->network; break;
            case 7: expected->src.addr = g->local; break;
            case 8: expected->src.addr = g->local; expected->dst.addr = allnodes; break;
            case 9: expected->src.addr = g->network; expected->dst.addr = g->local; break;
            case 10: expected->dst.addr = g->local; break;
            case 11: expected->src.addr = g->network; expected->dst.addr = allnodes; break;
        }
        return 0;
    }
    if (kind < K_D4BO || kind > K_NAN)
        return failure(EINVAL, "Physical policy kind is outside its finite base/global grammar");
    profile->base_seen |= 1U << (unsigned)kind;
    if (kind >= K_D4BO && kind <= K_D6I) {
        expected->proto = IPPROTO_UDP;
        expected->code = 0;
        int outgoing = kind == K_D4BO || kind == K_D4UO || kind == K_D6O;
        expected->direction = outgoing ? PF_OUT : PF_IN;
        if (outgoing) expected->uid.op = PF_OP_EQ; /* Only exact DHCP client traffic may match uid0. */
        if (kind <= K_D4UI) {
            expected->af = AF_INET;
            uint8_t zero[16] = {0};
            expected->src.addr = kind == K_D4BO ? literal_address(AF_INET, "0.0.0.0", 32) : address_wrap(AF_INET, zero, 0);
            expected->dst.addr = literal_address(AF_INET, "255.255.255.255", 32);
            if (kind == K_D4UO) {
                if (!exact_unicast4(&actual->src.addr) || !exact_unicast4(&actual->dst.addr))
                    return failure(EEXIST, "DHCP4 renewal requires exact unicast local/server addresses");
                profile->dhcp_local = actual->src.addr;
                profile->dhcp_server = actual->dst.addr;
            }
            if (kind == K_D4UO || kind == K_D4UI) {
                expected->src.addr = outgoing ? profile->dhcp_local : profile->dhcp_server;
                expected->dst.addr = outgoing ? profile->dhcp_server : profile->dhcp_local;
            }
            exact_port(&expected->src.xport, outgoing ? 68 : 67);
            exact_port(&expected->dst.xport, outgoing ? 67 : 68);
        } else {
            expected->src.addr = linklocal;
            expected->dst.addr = outgoing ? literal_address(AF_INET6, "ff02::1:2", 128) : linklocal;
            exact_port(&expected->src.xport, outgoing ? 546 : 547);
            exact_port(&expected->dst.xport, outgoing ? 547 : 546);
        }
        return 0;
    }
    expected->type = (uint8_t)((kind <= K_RS6 ? 133 : kind <= K_RAU ? 134 : kind <= K_NSU ? 135 : 136) + 1);
    expected->direction = (kind == K_RS0 || kind == K_RS6 || kind == K_NS0 ||
                           kind == K_NSO || kind == K_NSW || kind == K_NAO || kind == K_NAM) ? PF_OUT : PF_IN;
    switch (kind) {
        case K_RS0: expected->src.addr = unspecified; expected->dst.addr = routers; break;
        case K_RS6: expected->dst.addr = routers; break;
        case K_RAM: expected->dst.addr = allnodes; break;
        case K_RAU: break;
        case K_NS0: expected->src.addr = unspecified; expected->dst.addr = solicited; break;
        case K_NSO: expected->dst.addr = solicited; break;
        case K_NSW: break;
        case K_NSI: expected->dst.addr = solicited; break;
        case K_NSD: expected->src.addr = unspecified; expected->dst.addr = solicited; break;
        case K_NSU: break;
        case K_NAO: break;
        case K_NAM: expected->dst.addr = allnodes; break;
        case K_NAI: break;
        case K_NAN: expected->dst.addr = allnodes; break;
        default: return failure(EINVAL, "Unknown finite physical bootstrap rule kind");
    }
    return 0;
}

/* Compare ALL policy fields to a finite expected rule; normalize only kernel
 * counters/linkage, creator metadata, equivalent invalid routing scopes, and
 * equivalent singleton operands. Unknown options fail closed. min_ttl MUST
 * remain0: ND hop-limit255 rejection belongs to the pinned native nd6 input
 * handlers, not PF. In particular, no scrub TTL rewriting is authorized. */
static int exact_policy_rule(const struct rule_image *image, struct pf_rule *expected)
{
    struct pf_rule actual = image->rule;
    normalize_rule(&actual);
    memset(actual.label, 0, sizeof(actual.label));
    memset(actual.owner, 0, sizeof(actual.owner));
    actual.cuid = 0;
    actual.cpid = 0;
    if (actual.rtableid == UINT_MAX) actual.rtableid = 0;
    memset(actual.uid._pad, 0, sizeof(actual.uid._pad));
    memset(actual.gid._pad, 0, sizeof(actual.gid._pad));
    canonicalize_singleton(&actual.src.xport);
    canonicalize_singleton(&actual.dst.xport);
    expected->quick = 1;
    expected->rpool.af = expected->af; /* Set by XNU pf_rule_setup even without an address pool. */
    if (!expected->keep_state) expected->rule_flag = actual.rule_flag & PFRULE_IFBOUND;
    if (image->anchor_call[0] || image->pool_count || memcmp(&actual, expected, sizeof(actual)) != 0)
        return failure(EEXIST, "Child rule differs from its exact finite label semantics (including no TTL rewrite)");
    return 0;
}

static int validate_child_policy(const struct root_snapshot *child, int require_owner)
{
    if (child->count < 2 || child->count > 128)
        return failure(EEXIST, "Child filter policy exceeds finite Veyra policy bounds");
    int previous = -1, tcp_seen = 0, udp_seen = 0, tun_seen = 0;
    char common_uuid[37] = {0};
    uid_t engine_uid = 0;
    struct physical_profile physical;
    memset(&physical, 0, sizeof(physical));
    for (uint32_t i = 0; i < child->count; ++i) {
        const struct rule_image *image = &child->images[i];
        const struct pf_rule *r = &image->rule;
        char uuid[37];
        int kind = label_kind(r->label, uuid);
        if (kind < 0 || kind <= previous || (i == 0 && kind != K_LO) ||
            (i == child->count - 1 && kind != K_DENY))
            return failure(EEXIST, "Child label ownership/order conflicts with finite Veyra policy");
        if (i == 0) memcpy(common_uuid, uuid, sizeof(uuid));
        else if (strcmp(common_uuid, uuid) != 0)
            return failure(EEXIST, "Child contains mixed Veyra ownership UUIDs");
        previous = kind;
        if (r->cuid != 0 ||
            (r->owner[0] && strcmp(r->owner, VEYRA_PF_OWNER_ANCHOR) != 0) ||
            (require_owner && strcmp(r->owner, VEYRA_PF_OWNER_ANCHOR) != 0))
            return failure(EEXIST, "Child rule is not root-created with the fixed kernel owner");
        struct pf_rule expected;
        memset(&expected, 0, sizeof(expected));
        int result = 0;
        if (kind >= K_D4BO && kind <= K_GLOBAL_LAST) {
            result = expected_physical(kind, r, &physical, &expected);
        } else if (kind == K_DENY) {
            expected.action = PF_DROP;
        } else if (kind == K_LO || kind == K_TUN) {
            expected.action = PF_PASS;
            if (kind == K_LO) strlcpy(expected.ifname, "lo0", sizeof(expected.ifname));
            else {
                if (!canonical_interface(r->ifname, "utun"))
                    return failure(EEXIST, "Owned tunnel is not bound to one canonical utun interface");
                strlcpy(expected.ifname, r->ifname, sizeof(expected.ifname));
                tun_seen = 1;
            }
        } else if (kind == K_TCP || kind == K_UDP) {
            if (r->uid.uid[0] < 200 || r->uid.uid[0] > 499 ||
                (r->uid.uid[1] != 0 && r->uid.uid[1] != r->uid.uid[0]))
                return failure(EEXIST, "Engine pass uid is not in the dedicated nonroot daemon range");
            expected.action = PF_PASS;
            expected.direction = PF_OUT;
            expected.proto = kind == K_TCP ? IPPROTO_TCP : IPPROTO_UDP;
            expected.keep_state = PF_STATE_NORMAL;
            expected.rule_flag = PFRULE_IFBOUND;
            expected.uid.op = PF_OP_EQ;
            expected.uid.uid[0] = r->uid.uid[0];
            expected.uid.uid[1] = r->uid.uid[1];
            if (kind == K_TCP) {
                expected.flags = 0x02; /* SYN */
                expected.flagset = 0x12; /* SYN | ACK */
                engine_uid = r->uid.uid[0];
                tcp_seen = 1;
            } else {
                if (!tcp_seen || engine_uid != r->uid.uid[0])
                    return failure(EEXIST, "TCP/UDP engine passes do not use one dedicated uid");
                // This Mac's pfctl explicitly sets APD on ordinary UDP
                // keep-state rules. Pinned XNU clamps an unset mode to APD
                // too. AD/EI and translation options must still fail closed.
                if (r->extfilter == VEYRA_PF_EXTFILTER_APD) expected.extfilter = VEYRA_PF_EXTFILTER_APD;
                udp_seen = 1;
            }
        }
        if (result == 0) result = exact_policy_rule(image, &expected);
        if (result != 0) {
            char reason[sizeof(error_message)];
            strlcpy(reason, error_message, sizeof(reason));
            return failure(result, "Child rule %u kind %d: %s", i, kind, reason);
        }
    }
    if (tcp_seen != udp_seen || (tun_seen && !tcp_seen))
        return failure(EEXIST, "Engine TCP/UDP must be paired, and a tunnel requires that engine pair");
    uint32_t mandatory = ((1U << (K_NAN + 1)) - 2) & ~((1U << K_D4UO) | (1U << K_D4UI));
    if (physical.interface[0] && ((physical.base_seen & mandatory) != mandatory ||
        !!(physical.base_seen & (1U << K_D4UO)) != !!(physical.base_seen & (1U << K_D4UI))))
        return failure(EEXIST, "Physical bootstrap block is incomplete or DHCP4 renewal pair is incomplete");
    int gap = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (physical.global[i].seen == 0) gap = 1;
        else if (gap || physical.global[i].seen != 0xfff)
            return failure(EEXIST, "Global IPv6 ND blocks must be complete and use contiguous indices");
    }
    return 0;
}

static int validate_child_shape(int fd, const struct root_snapshot *child, int require_owner)
{
    int policy_result = validate_child_policy(child, require_owner);
    if (policy_result != 0) return policy_result;
    const uint8_t other_actions[] = {PF_SCRUB, PF_NAT, PF_BINAT, PF_RDR, PF_DUMMYNET};
    for (size_t i = 0; i < sizeof(other_actions); ++i) {
        struct pfioc_rule query;
        memset(&query, 0, sizeof(query));
        strlcpy(query.anchor, VEYRA_PF_OWNER_ANCHOR, sizeof(query.anchor));
        query.rule.action = other_actions[i];
        if (ioctl(fd, DIOCGETRULES, &query) != 0)
            return failure(errno, "Cannot inspect non-filter child policy");
        if (query.nr != 0)
            return failure(EEXIST, "Owned child contains unexpected non-filter rules");
    }
    struct pfioc_ruleset children;
    memset(&children, 0, sizeof(children));
    strlcpy(children.path, VEYRA_PF_OWNER_ANCHOR, sizeof(children.path));
    if (ioctl(fd, DIOCGETRULESETS, &children) != 0)
        return failure(errno, "Cannot inspect child descendants before state ownership operation");
    if (children.nr != 0)
        return failure(EEXIST, "Owned child has unclaimed descendant anchors");

    return 0;
}

static int root_still_matches(int fd, const struct root_snapshot *original)
{
    struct root_snapshot current = {0};
    int result = snapshot_root(fd, &current);
    if (result == 0 && (current.ticket != original->ticket || current.count != original->count ||
        !same_foreign_rules(original, UINT32_MAX, &current, UINT32_MAX)))
        result = failure(EBUSY, "Root hook/policy changed during child ownership operation");
    if (result == 0) result = foreign_composition(fd, &current);
    dispose_snapshot(&current);
    return result;
}

static int child_still_matches(int fd, const struct root_snapshot *original)
{
    struct root_snapshot current = {0};
    int result = snapshot_rules(fd, VEYRA_PF_OWNER_ANCHOR, &current);
    if (result == 0 && (current.ticket != original->ticket || current.count != original->count ||
        !same_foreign_rules(original, UINT32_MAX, &current, UINT32_MAX)))
        result = failure(EBUSY, "Child rules changed during state ownership operation");
    dispose_snapshot(&current);
    return result;
}

static int claim_child(int fd, const struct root_snapshot *root, const struct root_snapshot *child)
{
    int result = no_states(fd);
    if (result != 0) return result;
    result = validate_child_shape(fd, child, 0);
    if (result != 0) return result;
    struct pfioc_trans_e element;
    memset(&element, 0, sizeof(element));
    element.rs_num = PF_RULESET_FILTER;
    strlcpy(element.anchor, VEYRA_PF_OWNER_ANCHOR, sizeof(element.anchor));
    struct pfioc_trans transaction = { .size = 1, .esize = sizeof(element), .array = &element };
    if (ioctl(fd, DIOCXBEGIN, &transaction) != 0)
        return failure(errno, "Cannot begin child-only owner-stamping transaction");
    struct pfioc_pooladdr pool;
    memset(&pool, 0, sizeof(pool));
    if (ioctl(fd, DIOCBEGINADDRS, &pool) != 0) {
        result = failure(errno, "Cannot acquire empty child-rule pool ticket");
        goto rollback;
    }
    for (uint32_t i = 0; i < child->count; ++i) {
        struct pfioc_rule add;
        memset(&add, 0, sizeof(add));
        add.ticket = element.ticket;
        add.pool_ticket = pool.ticket;
        strlcpy(add.anchor, VEYRA_PF_OWNER_ANCHOR, sizeof(add.anchor));
        add.rule = child->images[i].rule;
        strlcpy(add.rule.owner, VEYRA_PF_OWNER_ANCHOR, sizeof(add.rule.owner));
        if (ioctl(fd, DIOCADDRULE, &add) != 0) {
            result = failure(errno, "Cannot stage fixed-owner child rule %u", i);
            goto rollback;
        }
    }
    result = root_still_matches(fd, root);
    if (result == 0) result = child_still_matches(fd, child);
    if (result == 0) result = no_states(fd);
    if (result == 0) result = guest_authority(NULL);
    if (result != 0) goto rollback;
    if (ioctl(fd, DIOCXCOMMIT, &transaction) != 0) {
        result = failure(errno, "Child owner-stamping commit rejected");
        goto rollback;
    }
    struct root_snapshot after = {0};
    result = snapshot_rules(fd, VEYRA_PF_OWNER_ANCHOR, &after);
    if (result == 0) result = validate_child_shape(fd, &after, 1);
    if (result == 0 && after.count != child->count)
        result = failure(EBUSY, "Owner-stamped child rule count differs from preimage");
    for (uint32_t i = 0; result == 0 && i < child->count; ++i) {
        struct rule_image expected = child->images[i], actual = after.images[i];
        strlcpy(expected.rule.owner, VEYRA_PF_OWNER_ANCHOR, sizeof(expected.rule.owner));
        expected.rule.cpid = actual.rule.cpid = 0;
        if (!same_image(&expected, &actual))
            result = failure(EBUSY, "Owner stamping changed child semantics or concurrent writer detected");
    }
    dispose_snapshot(&after);
    if (result == 0) result = root_still_matches(fd, root);
    if (result == 0) result = no_states(fd);
    if (result != 0)
        return failure(result, "Child stamp committed but postimage/state verification failed; no enforcement claim");
    return 0;
rollback:
    /* Only this uncommitted child transaction. Never a root ruleset rollback. */
    if (ioctl(fd, DIOCXROLLBACK, &transaction) != 0)
        return failure(result ? result : errno, "Child stamping failed and inactive rollback could not be verified");
    return result;
}

/* Removal is not activation. Once the complete owned scope is empty, the
 * no-state root hook cannot create states. Its live anchor-reference count
 * must also be zero. Unrelated (including NAT) states do not prevent removing
 * this empty hook. Callers must owner-prune BEFORE clearing a stateful child;
 * this check is not a replacement for that explicit-unlock lifecycle step. */
static int empty_hook_has_no_states(int fd, const struct root_snapshot *root)
{
    struct root_snapshot current = {0};
    int result = snapshot_root(fd, &current);
    if (result == 0 && (current.ticket != root->ticket || current.count != root->count ||
        !same_foreign_rules(root, UINT32_MAX, &current, UINT32_MAX)))
        result = failure(EBUSY, "Root changed while verifying empty-hook state references");
    if (result == 0 && (current.count == 0 || !exact_hook(&current.images[0]) ||
        current.images[0].live_states != 0))
        result = failure(EBUSY, "Empty owned hook still has state references or is no longer exact");
    if (result == 0) result = child_anchor_empty(fd);
    dispose_snapshot(&current);
    return result;
}

static int active_owned_state(const struct pfsync_state *state, const struct root_snapshot *child)
{
    if (state->anchor != 0 || state->rule >= child->count ||
        state->nat_rule != UINT32_MAX || state->direction != PF_OUT) return 0;
    const struct pf_rule *rule = &child->images[state->rule].rule;
    return rule->action == PF_PASS && rule->keep_state == PF_STATE_NORMAL &&
           strcmp(rule->owner, VEYRA_PF_OWNER_ANCHOR) == 0 &&
           rule->proto == state->proto && (rule->rule_flag & PFRULE_IFBOUND) &&
           (rule->proto == IPPROTO_TCP || rule->proto == IPPROTO_UDP);
}

static int prune_states(int fd, const struct root_snapshot *root, const struct root_snapshot *child, int kill_states)
{
    int result = validate_child_shape(fd, child, 1);
    if (result != 0) return result;
    struct state_snapshot before = {0}, after = {0};
    result = snapshot_states(fd, &before);
    if (result != 0) goto done;
    for (size_t i = 0; i < before.count; ++i) {
        const struct pfsync_state *state = &before.states[i];
        if (!active_owned_state(state, child)) {
            result = failure(EBUSY, "State identity is not an active owned engine pass");
            goto done;
        }
    }
    result = root_still_matches(fd, root);
    if (result == 0) result = child_still_matches(fd, child);
    if (result == 0) result = guest_authority(NULL);
    if (result != 0 || !kill_states) goto done;
    if (before.count != 0) {
        struct pfioc_state_kill kill;
        memset(&kill, 0, sizeof(kill));
        /* The essential safety property: XNU checks s->rule.ptr->owner under
         * its PF lock for each state. Never omit this nonempty selector. */
        strlcpy(kill.psk_ownername, VEYRA_PF_OWNER_ANCHOR, sizeof(kill.psk_ownername));
        if (ioctl(fd, DIOCKILLSTATES, &kill) != 0) {
            result = failure(errno, "Kernel fixed-owner state prune failed");
            goto done;
        }
    }
    result = snapshot_states(fd, &after);
    if (result == 0 && after.count != 0)
        result = failure(EBUSY, "State prune did not reach zero; dedicated engine may still be sending");
    if (result == 0) result = child_still_matches(fd, child);
    if (result == 0) result = root_still_matches(fd, root);
done:
    dispose_states(&before);
    dispose_states(&after);
    return result;
}

static struct pfioc_state_kill fixed_owner_state_selector(void)
{
    struct pfioc_state_kill selector;
    memset(&selector, 0, sizeof(selector));
    strlcpy(selector.psk_ownername, VEYRA_PF_OWNER_ANCHOR, sizeof(selector.psk_ownername));
    return selector;
}

static int owned_live_counts_zero(const struct root_snapshot *root, const struct root_snapshot *child)
{
    if (!root->count || !exact_hook(&root->images[0]) || root->images[0].live_states) return 0;
    for (uint32_t i = 0; i < child->count; ++i)
        if (child->images[i].live_states) return 0;
    return 1;
}

/* Explicit UNLOCK only; never use this instead of strict prune for rearming.
 * pf_ioctl.c (pinned ac9718f), DIOCKILLSTATES, ANDs owner_matched with all
 * match criteria and compares the retained s->rule.ptr->owner. Thus the exact
 * nonempty selector removes even orphan OWN states, and cannot target other
 * owners. Do not infer ownership from pfsync rule/anchor numbers: UINT_MAX
 * represents both NULL and removed pointers. Nor is psk_af a reliable zero
 * count proof: the kernel casts killed to the 8-bit sa_family_t field.
 *
 * The caller stops the dedicated engine first and calls this before clearing
 * the child. Inactive/orphan rules cannot create new states; unchanged active
 * stamped rules and their raw zero state counts supply the postcheck. Counts
 * can conservatively remain nonzero until the kernel frees unlinked states;
 * such a result is unverified and the caller must not advance cleanup.
 * Foreign state IDs may expire naturally; equality is not promised. */
static int prune_states_preserving_foreign(int fd, const struct root_snapshot *root,
                                         const struct root_snapshot *child)
{
    int result = child->count ? validate_child_shape(fd, child, 1) : child_anchor_empty(fd);
    struct state_snapshot before = {0}, after = {0};
    struct root_snapshot current_root = {0}, current_child = {0};
    if (result == 0) result = snapshot_states(fd, &before);
    if (result == 0) result = child_still_matches(fd, child);
    if (result == 0) result = snapshot_root(fd, &current_root);
    if (result == 0 && (current_root.ticket != root->ticket ||
        !same_foreign_rules(root, UINT32_MAX, &current_root, UINT32_MAX)))
        result = failure(EBUSY, "Root changed before explicit-unlock owner prune");
    if (result == 0) result = guest_authority(NULL);
    if (result != 0) goto done;
    struct pfioc_state_kill selector = fixed_owner_state_selector();
    /* Always perform the owner-filtered operation, even with no exported
     * states: there is no exported owner field with which to skip it safely. */
    if (ioctl(fd, DIOCKILLSTATES, &selector) != 0) {
        result = failure(errno, "Explicit-unlock fixed-owner state prune failed");
        goto done;
    }
    result = snapshot_states(fd, &after);
    if (result == 0) result = snapshot_rules(fd, VEYRA_PF_OWNER_ANCHOR, &current_child);
    if (result == 0 && (current_child.ticket != child->ticket ||
        !same_foreign_rules(child, UINT32_MAX, &current_child, UINT32_MAX)))
        result = failure(EBUSY, "Child changed during explicit-unlock owner prune");
    dispose_snapshot(&current_root);
    if (result == 0) result = snapshot_root(fd, &current_root);
    if (result == 0 && (current_root.ticket != root->ticket ||
        !same_foreign_rules(root, UINT32_MAX, &current_root, UINT32_MAX)))
        result = failure(EBUSY, "Root changed during explicit-unlock owner prune");
    if (result == 0 && !owned_live_counts_zero(&current_root, &current_child))
        result = failure(EAGAIN, "Owned state references remain after explicit-unlock prune");
    if (result == 0) result = child->count ? validate_child_shape(fd, &current_child, 1) : child_anchor_empty(fd);
    if (result == 0) result = child_still_matches(fd, &current_child);
 done:
    dispose_states(&before);
    dispose_states(&after);
    dispose_snapshot(&current_root);
    dispose_snapshot(&current_child);
    return result;
}

/* operation: 0 strict prune, 1 claim, 2 read-only active-state proof,
 * 3 explicit-unlock fixed-owner prune without targeting foreign owners. */
static int state_operation(int operation)
{
    error_message[0] = '\0';
    int result = pthread_mutex_lock(&pf_mutex);
    if (result != 0) return failure(result, "Cannot serialize child PF state operation");
    int fd = -1, lock_fd = -1;
    struct root_snapshot root = {0}, child = {0};
    result = lock_guest(&lock_fd);
    if (result != 0) goto done;
    fd = open("/dev/pf", (operation == 2 ? O_RDONLY : O_RDWR) | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { result = failure(errno, "Cannot open guest PF device for child ownership operation"); goto done; }
    struct stat device;
    if (fstat(fd, &device) != 0) { result = failure(errno, "Cannot inspect PF state device"); goto done; }
    if (!S_ISCHR(device.st_mode) || device.st_uid != 0) {
        result = failure(EPERM, "PF state path is not a root-owned character device"); goto done;
    }
    result = snapshot_root(fd, &root);
    struct veyra_pf_inspection inspection;
    if (result == 0) result = inspect_snapshot(&root, &inspection);
    if (result == 0 && operation != 3) result = foreign_composition(fd, &root);
    if (result == 0) result = snapshot_rules(fd, VEYRA_PF_OWNER_ANCHOR, &child);
    if (result == 0) {
        if (operation == 3) result = prune_states_preserving_foreign(fd, &root, &child);
        else if (operation != 1 && child.count == 0) result = no_states(fd);
        else result = operation == 1 ? claim_child(fd, &root, &child) :
                                      prune_states(fd, &root, &child, operation != 2);
    }
done:
    dispose_snapshot(&root);
    dispose_snapshot(&child);
    if (fd >= 0) close(fd);
    if (lock_fd >= 0) close(lock_fd);
    pthread_mutex_unlock(&pf_mutex);
    if (result == 0) error_message[0] = '\0';
    return result;
}

int veyra_pf_claim_child_rules(void) { return state_operation(1); }
int veyra_pf_prune_owned_states(void) { return state_operation(0); }
int veyra_pf_prune_owned_states_preserving_foreign(void) { return state_operation(3); }
int veyra_pf_validate_owned_states(void) { return state_operation(2); }
int veyra_pf_validate_composition(void) { return operate(OP_COMPOSITION, NULL); }

int veyra_pf_install_root_hook(void) { return operate(OP_INSTALL, NULL); }
int veyra_pf_validate_root_hook(void) { return operate(OP_INSPECT, NULL); }
int veyra_pf_remove_root_hook(void) { return operate(OP_REMOVE, NULL); }
int veyra_pf_inspect_root_hook(struct veyra_pf_inspection *inspection)
{
    if (!inspection) return failure(EINVAL, "Inspection output pointer is required");
    memset(inspection, 0, sizeof(*inspection));
    inspection->owner_rule_number = UINT32_MAX;
    return operate(OP_INSPECT, inspection);
}
