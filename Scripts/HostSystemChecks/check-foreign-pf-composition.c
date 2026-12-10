/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Veyra contributors. Pure field checks by default.
 * The included Apple ABI declarations retain their original notices.
 * Compile alone, not together with CNetworkPF.c; link PhysicalHostAuthority.c.
 * Define VEYRA_PF_SHAPE_INSPECTOR for a separate root-approved READ-ONLY helper.
 * Neither mode loads rules, enables PF, or changes/kills states.
 */
#include <inttypes.h>

#ifndef VEYRA_PF_SHAPE_INSPECTOR
#include <sys/ioctl.h>
static int fixture_ioctl(int fd, unsigned long request, ...);
#define ioctl fixture_ioctl
#endif
#include "../../Sources/CNetworkPF/CNetworkPF.c"
#ifndef VEYRA_PF_SHAPE_INSPECTOR
#undef ioctl
#endif

#ifdef VEYRA_PF_SHAPE_INSPECTOR
#ifdef VEYRA_PF_ENGINE_SMOKE
#include <grp.h>
#include <pwd.h>
#include <sys/wait.h>

bool veyra_run_bounded_pfctl(char *const arguments[], const char *input, char output[65537]);

static int check_engine_config_descriptor(uid_t uid, gid_t gid)
{
    char directory[] = "/private/tmp/veyra-config-proof.XXXXXXXX";
    if (!mkdtemp(directory)) return failure(errno, "Cannot create private descriptor fixture");
    char path[sizeof(directory) + sizeof("/Corefile")];
    snprintf(path, sizeof(path), "%s/Corefile", directory);
    static const char expected[] = "Veyra inherited configuration proof\n";
    int file = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    int result = 0;
    bool prepared = file >= 0 && write(file, expected, sizeof(expected)) == (ssize_t)sizeof(expected) &&
        fchown(file, 0, gid) == 0 && fchmod(file, 0640) == 0;
    if (file >= 0 && close(file)) prepared = false;
    if (!prepared) {
        result = failure(errno, "Cannot prepare descriptor-only config fixture");
    } else {
        file = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (file < 0) result = failure(errno, "Cannot open verified descriptor fixture");
        else {
            pid_t child = fork();
            if (child == 0) {
                alarm(5);
                if (setgid(gid) || setgroups(1, &gid) || setuid(uid)) _exit(2);
                if (open(path, O_RDONLY) >= 0) _exit(3);
                char descriptor[32], body[sizeof(expected)];
                snprintf(descriptor, sizeof(descriptor), "/dev/fd/%d", file);
                int reopened = open(descriptor, O_RDONLY);
                if (reopened < 0 || read(reopened, body, sizeof(body)) != (ssize_t)sizeof(body) ||
                    memcmp(body, expected, sizeof(body))) _exit(4);
                _exit(0);
            }
            close(file);
            int status = 0;
            if (child < 0) result = failure(errno, "Cannot launch dedicated config fixture");
            else {
                pid_t joined;
                do { joined = waitpid(child, &status, 0); } while (joined < 0 && errno == EINTR);
                if (joined != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
                    result = failure(EACCES, "Dedicated account did not pass descriptor-only config proof (wait status %d)", status);
            }
        }
    }
    if ((unlink(path) && errno != ENOENT) || rmdir(directory))
        result = failure(EIO, "Descriptor proof fixture cleanup failed");
    if (!result) puts("PASS dedicated engine account reopened inherited config and was denied the filesystem path.");
    return result;
}

static void print_previous_pf_receipt(void)
{
    int directory = -1;
    if (veyra_host_authorized_directory(&directory) != 0) return;
    int firewall = openat(directory, "Firewall", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(directory);
    if (firewall < 0) return;
    struct stat info;
    if (fstat(firewall, &info) != 0 || info.st_uid != 0 || (info.st_mode & 07777) != 0700) {
        close(firewall);
        return;
    }
    int journal = openat(firewall, "firewall-journal.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(firewall);
    if (journal < 0) return;
    char report[65537];
    if (fstat(journal, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || info.st_gid != 0 ||
        (info.st_mode & 07777) != 0600 || info.st_nlink != 1 ||
        info.st_size < 1 || info.st_size > (off_t)(sizeof(report) - 1)) {
        close(journal);
        return;
    }
    FILE *file = fdopen(journal, "r");
    if (!file) { close(journal); return; }
    size_t length = fread(report, 1, (size_t)info.st_size, file);
    fclose(file);
    if (length != (size_t)info.st_size) return;
    report[length] = 0;
    const char *cause = "not retained";
    if (strstr(report, "\"lastFailure\":")) {
        cause = "other protected PF error";
        if (strstr(report, "State identity is not")) cause = "old kernel state was not attributable";
        else if (strstr(report, "exact finite label semantics")) cause = "native rule fields differed";
        else if (strstr(report, "rule semantics differ")) cause = "rule text did not match";
        else if (strstr(report, "dedicated-engine process snapshot")) cause = "engine process inventory failed";
    }
    printf("Prior PF receipt: unlocked=%d, engine rules reached=%d, failure=%s.\n",
           strstr(report, "\"phase\":\"unlocked") != NULL,
           strstr(report, "\"dedicatedEngineUID\":") != NULL, cause);
}

static int detached_engine_rule_check(int fd, const struct root_snapshot *original)
{
    const struct passwd *engine = getpwnam("_veyra_engine");
    if (!engine || engine->pw_uid < 200 || engine->pw_uid > 499 || engine->pw_uid != engine->pw_gid)
        return failure(EPERM, "Installed engine account could not be verified");
    const uid_t uid = engine->pw_uid;
    int descriptor_result = check_engine_config_descriptor(uid, engine->pw_gid);
    if (descriptor_result != 0) {
        fprintf(stderr, "%s\n", veyra_pf_last_error());
        return descriptor_result;
    }
    char tunnel[IFNAMSIZ] = {0};
    struct if_nameindex *interfaces = if_nameindex();
    if (interfaces) {
        for (struct if_nameindex *item = interfaces; item->if_index; ++item) {
            if (!canonical_interface(item->if_name, "utun")) continue;
            strlcpy(tunnel, item->if_name, sizeof(tunnel));
            break;
        }
        if_freenameindex(interfaces);
    }
    if (!*tunnel) return failure(ENOENT, "No existing utun available for detached parser check");
    char anchor[64], policy[1024];
    snprintf(anchor, sizeof(anchor), "com.veyra.host-check.%08x%08x", arc4random(), arc4random());
    const char *uuid = "00000000-0000-4000-8000-000000000001";
    int length = snprintf(policy, sizeof(policy),
        "pass quick on lo0 all no state label \"veyra:%s:lo\"\n"
        "pass out quick proto tcp all user = %u flags S/SA keep state (if-bound) label \"veyra:%s:tcp\"\n"
        "pass out quick proto udp all user = %u keep state (if-bound) label \"veyra:%s:udp\"\n"
        "pass quick on %s all no state label \"veyra:%s:tun\"\n"
        "block drop quick all label \"veyra:%s:deny\"\n",
        uuid, uid, uuid, uid, uuid, tunnel, uuid, uuid);
    if (length < 1 || length >= (int)sizeof(policy)) return failure(E2BIG, "Detached test policy exceeds its bound");
    char output[65537];
    char *read[] = {"pfctl", "-a", anchor, "-s", "rules", NULL};
    char *replace[] = {"pfctl", "-a", anchor, "-R", "-o", "none", "-f", "-", NULL};
    if (!veyra_run_bounded_pfctl(read, NULL, output) || output[0])
        return failure(EBUSY, "Fresh detached test anchor was not empty");
    bool loaded = veyra_run_bounded_pfctl(replace, policy, output);
    struct root_snapshot child = {0}, after = {0};
    int snapshot_result = snapshot_rules(fd, anchor, &child);
    int result = loaded ? snapshot_result : failure(EIO, "pfctl refused detached engine rules");
    if (result == 0) {
        if (child.count != 5) result = failure(EPROTO, "Unexpected detached test rule count");
        else result = validate_child_policy(&child, 0);
    }
    bool clearable = snapshot_result == 0 && child.count <= 5;
    for (uint32_t i = 0; clearable && i < child.count; ++i)
        clearable = !strncmp(child.images[i].rule.label, "veyra:00000000-0000-4000-8000-000000000001:", 43);
    if (result != 0) fprintf(stderr, "Detached kernel engine-rule check refused (%d): %s\n", result, veyra_pf_last_error());
    bool already_clear = veyra_run_bounded_pfctl(read, NULL, output) && !output[0];
    if (!already_clear && (!clearable || !veyra_run_bounded_pfctl(replace, "# clear detached test rules\n", output) ||
        !veyra_run_bounded_pfctl(read, NULL, output) || output[0])) {
        result = failure(EIO, "Detached fixture cleanup could not be verified");
    }
    if (result == 0) result = snapshot_root(fd, &after);
    if (result == 0 && (original->ticket != after.ticket ||
        !same_foreign_rules(original, UINT32_MAX, &after, UINT32_MAX)))
        result = failure(EBUSY, "Root PF changed during the detached engine-rule check");
    dispose_snapshot(&child);
    dispose_snapshot(&after);
    if (result == 0) puts("PASS detached macOS kernel accepted the exact TCP, UDP and utun rules; fixture cleared.");
    return result;
}
#endif

static char report[4096];
static size_t used;
static int append(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int n = vsnprintf(report + used, sizeof(report) - used, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof(report) - used) return 0;
    used += (size_t)n;
    return 1;
}
static int nonzero(const void *data, size_t n)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < n; ++i) if (p[i]) return 1;
    return 0;
}
static int shape(const struct rule_image *image, unsigned index, uint8_t action, unsigned depth)
{
    const struct pf_rule *r = &image->rule;
    if (!append("depth=%u %s[%u] anchor=%u pool=%u classified=%d if=%s act=%u dir=%u af=%u proto=%u state=%u opts=%u flags=%02x/%02x ruleflag=%08x rtable=%u reticmp=%u/%u any=%u/%u poolaf=%u poolopts=%u extfilter=%u extmap=%u nonzero:",
        depth, action == PF_PASS ? "filter" : "scrub", index, !!image->anchor_call[0], image->pool_count,
        plain_foreign_rule(image, action), r->ifname[0] ? (canonical_interface(r->ifname,"en") ? r->ifname : "other") : "any",
        r->action,r->direction,r->af,r->proto,r->keep_state,r->allow_opts,r->flags,r->flagset,
        r->rule_flag,r->rtableid,r->return_icmp,r->return_icmp6,
        !nonzero(&r->src,sizeof(r->src)),!nonzero(&r->dst,sizeof(r->dst)),
        r->rpool.af,r->rpool.opts,r->extfilter,r->extmap)) return 0;
#define FIELD(name) if (nonzero(&r->name,sizeof(r->name)) && !append(" %s",#name)) return 0
    FIELD(src); FIELD(dst); FIELD(qname); FIELD(pqname); FIELD(tagname); FIELD(match_tagname);
    FIELD(overload_tblname); FIELD(rpool); FIELD(ticket); FIELD(priority); FIELD(os_fingerprint);
    FIELD(timeout); FIELD(max_states); FIELD(max_src_nodes); FIELD(max_src_states); FIELD(max_src_conn);
    FIELD(max_src_conn_rate); FIELD(qid); FIELD(pqid); FIELD(rt_listid); FIELD(prob); FIELD(max_mss);
    FIELD(tag); FIELD(match_tag); FIELD(uid); FIELD(gid); FIELD(log); FIELD(logif); FIELD(quick);
    FIELD(ifnot); FIELD(match_tag_not); FIELD(natpass); FIELD(type); FIELD(code); FIELD(min_ttl);
    FIELD(rt); FIELD(return_ttl); FIELD(tos); FIELD(anchor_relative); FIELD(anchor_wildcard);
    FIELD(flush); FIELD(proto_variant); FIELD(extfilter); FIELD(extmap); FIELD(dnpipe); FIELD(dntype);
#undef FIELD
    return append("\n");
}
struct inspected_node { char path[MAXPATHLEN]; struct root_snapshot sets[2]; };
static struct inspected_node nodes[32];
static unsigned node_count, rule_count;
static int walk(int fd, const char *path, unsigned depth, unsigned *cursor, int verify)
{
    if (depth > 8 || *cursor >= 32) return E2BIG;
    unsigned index = (*cursor)++;
    struct inspected_node *node = &nodes[index];
    if (verify) {
        if (index >= node_count || strcmp(node->path,path)) return EBUSY;
    } else {
        strlcpy(node->path,path,sizeof(node->path));
        node_count = *cursor;
    }
    const uint8_t actions[] = {PF_PASS,PF_SCRUB};
    for (unsigned set = 0; set < 2; ++set) {
        struct root_snapshot current = {0};
        int result = snapshot_ruleset(fd,path,actions[set],&current);
        if (result) return result;
        if (verify) {
            int equal = current.ticket == node->sets[set].ticket &&
                same_foreign_rules(&current,UINT32_MAX,&node->sets[set],UINT32_MAX);
            dispose_snapshot(&current);
            if (!equal) return EBUSY;
        } else {
            node->sets[set] = current;
            rule_count += current.count;
            if (rule_count > 32) return E2BIG;
            for (unsigned r = 0; r < current.count; ++r)
                if (!shape(&current.images[r],r,actions[set],depth)) return E2BIG;
        }
    }
    struct pfioc_ruleset list;
    memset(&list,0,sizeof(list)); strlcpy(list.path,path,sizeof(list.path));
    if (ioctl(fd,DIOCGETRULESETS,&list)) return errno;
    unsigned count = list.nr;
    if (count > 31) return E2BIG;
    for (unsigned i = 0; i < count; ++i) {
        memset(&list,0,sizeof(list)); strlcpy(list.path,path,sizeof(list.path)); list.nr = i;
        if (ioctl(fd,DIOCGETRULESET,&list)) return errno;
        if (!memchr(list.name,0,sizeof(list.name)) || !list.name[0] || strchr(list.name,'/') ||
            !strcmp(list.name,".") || !strcmp(list.name,"..")) return EPROTO;
        char child[MAXPATHLEN];
        int n = snprintf(child,sizeof(child),"%s%s%s",path,*path ? "/" : "",list.name);
        if (n < 0 || (size_t)n >= sizeof(child)) return E2BIG;
        int result = walk(fd,child,depth+1,cursor,verify);
        if (result) return result;
    }
    memset(&list,0,sizeof(list)); strlcpy(list.path,path,sizeof(list.path));
    if (ioctl(fd,DIOCGETRULESETS,&list)) return errno;
    return list.nr == count ? 0 : EBUSY;
}
int main(int argc, char **argv)
{
    if ((argc != 1 && !(argc == 2 && !strcmp(argv[1],"--approved-operator"))) || geteuid() != 0) return 2;
    char release[128] = {0}; size_t length = sizeof(release);
    if (sysctlbyname("kern.osrelease",release,&length,NULL,0) || length > sizeof(release) ||
        !memchr(release,0,length) || strncmp(release,"25.",3)) return 2;
    int fd = open("/dev/pf",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return 2;
    struct stat info;
    if (fstat(fd,&info) || !S_ISCHR(info.st_mode) || info.st_uid) { close(fd); return 2; }
    unsigned cursor = 0;
    int result = walk(fd,"",0,&cursor,0);
    cursor = 0;
    if (!result) result = walk(fd,"",0,&cursor,1);
    if (!result && cursor != node_count) result = EBUSY;
#ifdef VEYRA_PF_COMPARE_COMPOSITION
    if (!result) {
        result = foreign_composition(fd, &nodes[0].sets[0]);
        if (result) fprintf(stderr,"Native PF composition refused (%d): %s\n",result,veyra_pf_last_error());
        fputs(report, stdout);
        if (!result) {
            struct veyra_pf_fresh_readback readback;
            result = veyra_pf_read_fresh_capture(&readback);
            if (result) fprintf(stderr,"Native PF readback refused (%d): %s\n",result,veyra_pf_last_error());
            else if (readback.non_loopback_skip || readback.owned_scope_occupied || !readback.foreign_policy_compatible) {
                fprintf(stderr,"Native PF blockers: skip=%d owned=%d compatible=%d\n",
                        readback.non_loopback_skip,readback.owned_scope_occupied,readback.foreign_policy_compatible);
                result = EBUSY;
            } else {
                printf("PASS live native PF rules are compatible with the restricted physical trial. "
                       "Kernel readback: PF enabled=%d, active states=%" PRIu32 ".\n",
                       readback.pf_enabled,readback.state_count);
#ifdef VEYRA_PF_ENGINE_SMOKE
                print_previous_pf_receipt();
                result = detached_engine_rule_check(fd, &nodes[0].sets[0]);
#endif
            }
        }
    }
#else
    if (!result && !append("PASS HOST-TEST-ONLY native PF shape snapshot complete.\n")) result = E2BIG;
#endif
    for (unsigned i = 0; i < node_count; ++i)
        for (unsigned set = 0; set < 2; ++set) dispose_snapshot(&nodes[i].sets[set]);
    close(fd);
    if (result) { fprintf(stderr,"Read-only native shape inspection unverified: %d\n",result); return 1; }
#ifndef VEYRA_PF_COMPARE_COMPOSITION
    fputs(report,stdout);
#endif
    return 0;
}
#else
static unsigned cases, failures;
static void check(int ok, const char *name)
{
    ++cases;
    if (!ok) { ++failures; fprintf(stderr,"FAIL %s\n",name); }
}
static struct rule_image fixture(uint8_t action)
{
    struct rule_image image;
    memset(&image,0,sizeof(image));
    image.rule.action = action;
    image.rule.rtableid = UINT_MAX;
    strlcpy(image.rule.ifname,"en0",sizeof(image.rule.ifname));
    return image;
}

enum fixture_policy { PFM_COMPATIBLE, PFM_QUICK, FOREIGN_NAT };
static enum fixture_policy fixture_policy;
static uint32_t fixture_state_count = 749;
static bool fixture_unsafe_skip;

static bool fixture_rule(const char *path, uint8_t action, struct rule_image *image)
{
    *image = fixture(action);
    if (action == PF_NAT && fixture_policy == FOREIGN_NAT && !*path) return true;
    if (action != PF_PASS && action != PF_SCRUB) return false;
    if (!*path || !strcmp(path, "com.apple/pfm")) {
        const char *target = *path ? "*" : "com.apple/*";
        memset(image->rule.ifname, 0, sizeof(image->rule.ifname));
        image->rule.anchor_relative = image->rule.anchor_wildcard = 1;
        strlcpy(image->anchor_call, target, sizeof(image->anchor_call));
        return true;
    }
    if (strcmp(path, "com.apple/pfm/en0")) return false;
    image->rule.rule_flag = VEYRA_PFRULE_PFM;
    if (action == PF_SCRUB) image->rule.rule_flag |= VEYRA_PFRULE_NODF;
    else {
        image->rule.af = image->rule.rpool.af = AF_INET;
        image->rule.keep_state = PF_STATE_NORMAL;
        image->rule.extfilter = 3;
        image->rule.quick = fixture_policy == PFM_QUICK;
    }
    return true;
}

static int fixture_ioctl(int fd, unsigned long request, ...)
{
    if (fd != 73) { errno = EBADF; return -1; }
    va_list args;
    va_start(args, request);
    void *argument = va_arg(args, void *);
    va_end(args);
    if (request == VEYRA_DIOCGETSTATUS) {
        struct veyra_pf_status_abi *status = argument;
        status->running = 1;
        status->states = fixture_state_count;
        return 0;
    } else if (request == VEYRA_DIOCIGETIFACES) {
        struct veyra_pfi_iface_query_abi *query = argument;
        struct veyra_pfi_iface_entry_abi *interfaces = query->buffer;
        if (query->count >= 2 && query->entry_size == sizeof(*interfaces)) {
            strlcpy(interfaces[0].name, "en0", sizeof(interfaces[0].name));
            strlcpy(interfaces[1].name, "lo0", sizeof(interfaces[1].name));
            interfaces[0].flags = fixture_unsafe_skip ? VEYRA_PFI_IFLAG_SKIP : 0;
            interfaces[1].flags = VEYRA_PFI_IFLAG_SKIP;
            query->count = 2;
            return 0;
        }
    } else if (request == DIOCGETRULES || request == DIOCGETRULE) {
        struct pfioc_rule *query = argument;
        struct rule_image image;
        bool present = fixture_rule(query->anchor, query->rule.action, &image);
        if (request == DIOCGETRULES) {
            query->nr = present;
            query->ticket = 1;
            return 0;
        }
        if (present && !query->nr && query->ticket == 1) {
            query->rule = image.rule;
            strlcpy(query->anchor_call, image.anchor_call, sizeof(query->anchor_call));
            return 0;
        }
    } else if (request == DIOCGETADDRS) {
        ((struct pfioc_pooladdr *)argument)->nr = 0;
        return 0;
    } else if (request == DIOCGETRULESETS || request == DIOCGETRULESET) {
        struct pfioc_ruleset *query = argument;
        const char *child = !*query->path ? "com.apple" : (!strcmp(query->path, "com.apple") ? "pfm" :
            (!strcmp(query->path, "com.apple/pfm") ? "en0" : NULL));
        if (request == DIOCGETRULESETS) {
            query->nr = child != NULL;
            return 0;
        }
        if (child && !query->nr) {
            strlcpy(query->name, child, sizeof(query->name));
            return 0;
        }
    }
    errno = EINVAL;
    return -1;
}

static int check_fixture_policy(enum fixture_policy policy)
{
    fixture_policy = policy;
    struct root_snapshot root;
    int result = snapshot_root(73, &root);
    if (!result) result = foreign_composition(73, &root);
    dispose_snapshot(&root);
    return result;
}

static int ignored_byte(size_t i)
{
#define IN(member) if (i >= offsetof(struct pf_rule,member) && i < offsetof(struct pf_rule,member)+sizeof(((struct pf_rule *)0)->member)) return 1
    IN(skip); IN(entries); IN(rpool.list); IN(rpool.cur); IN(evaluations); IN(packets); IN(bytes);
    IN(states); IN(src_nodes); IN(nr); IN(kif); IN(anchor); IN(overload_tbl); IN(src.addr.p); IN(dst.addr.p);
    IN(cuid); IN(cpid); IN(label); IN(owner);
#undef IN
    return 0;
}
int main(void)
{
    struct rule_image pass = fixture(PF_PASS), scrub = fixture(PF_SCRUB), r;
    check(plain_foreign_rule(&pass,PF_PASS),"no-state pass");
    pass.rule.keep_state = PF_STATE_NORMAL;
    check(plain_foreign_rule(&pass,PF_PASS),"normal pass");
    pass.rule.flags = 2; pass.rule.flagset = 18;
    check(plain_foreign_rule(&pass,PF_PASS),"ordinary SYN/SA state match");
    pass.rule.allow_opts = 1; memset(pass.rule.ifname,0,sizeof(pass.rule.ifname));
    check(plain_foreign_rule(&pass,PF_PASS),"unscoped normal allow-opts pass");
    check(plain_foreign_rule(&scrub,PF_SCRUB),"plain fragment reassembly");
    r = pass; r.rule.rtableid = 0;
    check(plain_foreign_rule(&r,PF_PASS),"neutral Darwin scope zero");
    r = pass; r.rule.keep_state = PF_STATE_MODULATE;
    check(!plain_foreign_rule(&r,PF_PASS),"reject modulation");
    r.rule.keep_state = PF_STATE_SYNPROXY;
    check(!plain_foreign_rule(&r,PF_PASS),"reject SYN proxy");
    r = pass; r.rule.action = PF_DROP;
    check(!plain_foreign_rule(&r,PF_PASS),"reject DROP");
    r.rule.action = 255;
    check(!plain_foreign_rule(&r,PF_PASS),"reject unknown action");
    r = scrub; r.rule.action = PF_NOSCRUB;
    check(!plain_foreign_rule(&r,PF_SCRUB),"reject NOSCRUB");
    r = pass; r.pool_count = 1;
    check(!plain_foreign_rule(&r,PF_PASS),"reject nonempty pool");
    r = pass; strlcpy(r.anchor_call,"foreign",sizeof(r.anchor_call));
    check(!plain_foreign_rule(&r,PF_PASS),"direct classifier rejects anchor");
    r = pass; r.rule.keep_state = 0;
    check(!plain_foreign_rule(&r,PF_PASS),"no-state SYN/SA not in finite grammar");
#define BAD(field,value,name) do { r = pass; r.rule.field = (value); check(!plain_foreign_rule(&r,PF_PASS),name); } while (0)
    BAD(max_states,1,"reject state limit");
    BAD(max_src_nodes,1,"reject source nodes limit");
    BAD(max_src_states,1,"reject source states limit");
    BAD(max_src_conn,1,"reject source connection limit");
    BAD(max_src_conn_rate.limit,1,"reject connection rate limit");
    BAD(max_src_conn_rate.seconds,1,"reject connection rate period");
    BAD(rule_flag,PFRULE_IFBOUND,"reject foreign state-policy restriction");
    BAD(allow_opts,2,"reject unknown allow-opts value");
    BAD(quick,1,"reject quick direct pass");
    BAD(natpass,1,"reject NAT pass");
    BAD(rt,1,"reject route action");
    BAD(rtableid,1,"reject valid route scope");
    BAD(dnpipe,1,"reject dummynet pipe");
    BAD(tag,1,"reject tag side effect");
    BAD(qid,1,"reject queue side effect");
#undef BAD
    for (unsigned i = 0; i < PFTM_MAX; ++i) {
        r = pass; r.rule.timeout[i] = 1;
        check(!plain_foreign_rule(&r,PF_PASS),"reject each timeout override");
    }
    r = scrub; r.rule.min_ttl = 255;
    check(!plain_foreign_rule(&r,PF_SCRUB),"reject scrub TTL rewrite");
    r = scrub; r.rule.max_mss = 1200;
    check(!plain_foreign_rule(&r,PF_SCRUB),"reject scrub MSS rewrite");
    for (unsigned bit = 0; bit < 32; ++bit) {
        r = scrub; r.rule.rule_flag = UINT32_C(1) << bit;
        check(plain_foreign_rule(&r,PF_SCRUB) == (r.rule.rule_flag == VEYRA_PFRULE_PFM),
              "standalone scrub flags only accept PFM provenance");
    }
    struct rule_image apple = fixture(PF_PASS);
    apple.rule.rtableid = 0;
    apple.rule.rule_flag = VEYRA_PFRULE_PFM;
    apple.rule.priority = 42;
    apple.rule.af = apple.rule.rpool.af = AF_INET;
    apple.rule.keep_state = PF_STATE_NORMAL;
    apple.rule.extfilter = 3;
    check(plain_foreign_rule(&apple,PF_PASS),"accept observed PFM IPv4 pass with normal state");
    r = apple; r.rule.extmap = 1;
    check(!plain_foreign_rule(&r,PF_PASS),"reject additional PFM translation option");
    r = apple; r.rule.quick = 1;
    check(!plain_foreign_rule(&r,PF_PASS),"reject a quick PFM pass");
    r = apple; r.rule.action = PF_DROP;
    check(!plain_foreign_rule(&r,PF_PASS),"reject a PFM block");
    r = apple; r.rule.extfilter = 0; r.rule.keep_state = 0; r.rule.proto = IPPROTO_ESP;
    check(plain_foreign_rule(&r,PF_PASS),"accept observed scoped PFM ESP rule");
    r = apple; r.rule.extfilter = 0; r.rule.proto = IPPROTO_IGMP; r.rule.allow_opts = 1;
    memset(r.rule.ifname, 0, sizeof(r.rule.ifname));
    check(plain_foreign_rule(&r,PF_PASS),"accept observed PFM IGMP rule");
    r = scrub; r.rule.rule_flag = VEYRA_PFRULE_PFM | VEYRA_PFRULE_NODF;
    check(plain_foreign_rule(&r,PF_SCRUB),"accept observed PFM IPv4 DF normalization");
    r.rule.min_ttl = 255;
    check(!plain_foreign_rule(&r,PF_SCRUB),"reject TTL rewrite in PFM scrub");
    struct rule_image call = fixture(PF_PASS);
    memset(call.rule.ifname, 0, sizeof(call.rule.ifname));
    call.rule.rtableid = 0;
    call.rule.rule_flag = VEYRA_PFRULE_PFM;
    call.rule.anchor_relative = 1;
    call.rule.anchor_wildcard = 1;
    call.rule.ticket = 1;
    strlcpy(call.anchor_call, "com.apple/*", sizeof(call.anchor_call));
    char path[MAXPATHLEN];
    check(foreign_anchor_path(&call,PF_PASS,"",path) && !strcmp(path,"com.apple"),
          "root wildcard resolves only its native child scope");
    strlcpy(call.anchor_call, "*", sizeof(call.anchor_call));
    check(foreign_anchor_path(&call,PF_PASS,"com.apple",path) && !strcmp(path,"com.apple"),
          "relative wildcard inside an anchor resolves its immediate children");
    check(!foreign_anchor_path(&call,PF_PASS,"",path),"reject a wildcard over every PF root scope");
    strlcpy(call.anchor_call, "../foreign/*", sizeof(call.anchor_call));
    check(!foreign_anchor_path(&call,PF_PASS,"com.apple",path),"reject a call that leaves the checked subtree");
    strlcpy(call.anchor_call, "com.apple/*", sizeof(call.anchor_call));
    call.rule.action = PF_NAT;
    check(foreign_anchor_path(&call,PF_NAT,"",path),"allow inspection of a neutral NAT anchor");
    call.rule.natpass = 1;
    check(!foreign_anchor_path(&call,PF_NAT,"",path),"reject NAT bypass on a foreign anchor");
    check(check_fixture_policy(PFM_COMPATIBLE) == 0, "inspect both levels of the observed PFM wildcard structure");
    check(check_fixture_policy(PFM_QUICK) == ENOTSUP, "reject quick PASS nested under a wildcard");
    check(check_fixture_policy(FOREIGN_NAT) == ENOTSUP, "reject active translation outside the filter tree");
    fixture_policy = PFM_COMPATIBLE;
    struct veyra_pf_fresh_readback first, second;
    check(read_fresh_capture(73, &first) == 0 && first.pf_enabled &&
          first.state_count == 749 && !first.non_loopback_skip && !first.owned_scope_occupied &&
          first.foreign_policy_compatible && strlen(first.policy_digest) == 64,
          "read complete kernel admission without textual output");
    fixture_state_count = 750;
    check(read_fresh_capture(73, &second) == 0 && second.state_count == 750 &&
          !strcmp(first.policy_digest, second.policy_digest), "state churn does not change the kernel policy digest");
    fixture_unsafe_skip = true;
    check(read_fresh_capture(73, &second) == 0 && second.non_loopback_skip &&
          strcmp(first.policy_digest, second.policy_digest), "non-loopback bypass is captured in native policy");
    r = pass; r.rule.label[sizeof(r.rule.label)-1] = 'x';
    check(!plain_foreign_rule(&r,PF_PASS),"reject unknown trailing label bytes");
    for (unsigned kind = 0; kind < 2; ++kind) {
        struct rule_image base = fixture(kind ? PF_SCRUB : PF_PASS);
        for (size_t byte = 0; byte < sizeof(struct pf_rule); ++byte) {
            if (ignored_byte(byte)) continue;
            r = base;
            ((unsigned char *)&r.rule)[byte] ^= 0x80;
            char name[96]; snprintf(name,sizeof(name),"reject unknown native byte %zu action %u",byte,base.rule.action);
            check(!plain_foreign_rule(&r,base.rule.action),name);
        }
    }
    struct rule_image images[2] = {{0},pass};
    images[0].rule = expected_hook();
    strlcpy(images[0].anchor_call,VEYRA_PF_OWNER_ANCHOR,sizeof(images[0].anchor_call));
    struct root_snapshot root = {.count=2,.images=images};
    struct root_snapshot child = {0};
    check(owned_live_counts_zero(&root,&child),"empty owned state counts");
    images[1].live_states=9;
    check(owned_live_counts_zero(&root,&child),"unrelated live states do not establish own states");
    images[0].live_states=1;
    check(!owned_live_counts_zero(&root,&child),"live owned hook reference rejected");
    images[0].live_states=0;
    child.count=1; child.images=&images[1];
    check(!owned_live_counts_zero(&root,&child),"live owned child reference rejected");
    struct pfioc_state_kill selector = fixed_owner_state_selector(), expected;
    memset(&expected,0,sizeof(expected));
    strlcpy(expected.psk_ownername,VEYRA_PF_OWNER_ANCHOR,sizeof(expected.psk_ownername));
    check(!memcmp(&selector,&expected,sizeof(selector)),"entire native kill selector is exact fixed-owner-only");
    check(selector.psk_ownername[0]!=0,"owner selector is never empty");
    struct veyra_pf_inspection inspection;
    root.count=0;
    check(inspect_snapshot(&root,&inspection)==ENOENT,"hook validation remains ENOENT");
    printf("Foreign PF pure field checks: %u cases, %u failures. No PF/authority/filesystem calls.\n",cases,failures);
    return failures ? 1 : 0;
}
#endif
