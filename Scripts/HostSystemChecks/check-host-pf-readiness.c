// Physical-Mac preflight. The separate rollback build may stage one detached,
// stateless TEST-NET anchor only. Neither build attaches hooks or prints rules.
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OUTPUT_CAP (64 * 1024)

static uint64_t milliseconds(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000;
}

static bool run_pf(char *const arguments[], const char *input, char output[OUTPUT_CAP + 1]) {
    int channel[2], rules[2] = {-1, -1};
    if (pipe(channel) != 0) return false;
    if (input && (strlen(input) > 1024 || pipe(rules) != 0)) {
        close(channel[0]); close(channel[1]);
        return false;
    }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int code = posix_spawn_file_actions_init(&actions);
    bool actions_ready = code == 0, attr_ready = false;
    pid_t pid = -1;
    if (!code) { code = posix_spawnattr_init(&attr); attr_ready = code == 0; }
    if (!code) code = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    if (!code && !input) code = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!code && input) code = posix_spawn_file_actions_adddup2(&actions, rules[0], STDIN_FILENO);
    if (!code && input) code = posix_spawn_file_actions_addclose(&actions, rules[0]);
    if (!code && input) code = posix_spawn_file_actions_addclose(&actions, rules[1]);
    if (!code) code = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (!code) code = posix_spawn_file_actions_adddup2(&actions, channel[1], STDOUT_FILENO);
    if (!code) code = posix_spawn_file_actions_addclose(&actions, channel[1]);
    if (!code) code = posix_spawn_file_actions_addclose(&actions, channel[0]);
    char *env[] = { "PATH=/sbin:/usr/bin:/bin", "LC_ALL=C", NULL };
    if (!code) code = posix_spawn(&pid, "/sbin/pfctl", &actions, &attr, arguments, env);
    if (actions_ready) posix_spawn_file_actions_destroy(&actions);
    if (attr_ready) posix_spawnattr_destroy(&attr);
    close(channel[1]);
    if (input) {
        close(rules[0]);
        size_t count = strlen(input);
        if (!code && write(rules[1], input, count) != (ssize_t)count) code = EIO;
        close(rules[1]);
    }
    size_t used = 0;
    bool eof = false;
    uint64_t deadline = milliseconds() + 1500;
    while (!code && used < OUTPUT_CAP) {
        uint64_t now = milliseconds();
        if (now >= deadline) break;
        struct pollfd event = { .fd = channel[0], .events = POLLIN };
        int ready = poll(&event, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        ssize_t n = read(channel[0], output + used, OUTPUT_CAP - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) { eof = true; break; }
        used += (size_t)n;
    }
    close(channel[0]);
    output[used] = 0;
    if (pid <= 0) return false;
    int status;
    for (unsigned i = 0; eof && i < 20; i++) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (done < 0 && errno != EINTR) return false;
        usleep(5000);
    }
    // Only this exact, unreaped, read-only child was started by this process.
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
    return false;
}

static bool read_snapshot(char *const arguments[], char output[OUTPUT_CAP + 1]) {
    return run_pf(arguments, NULL, output);
}

#ifdef VEYRA_HOST_PF_COMMAND_SHARING
bool veyra_run_bounded_pfctl(char *const arguments[], const char *input, char output[OUTPUT_CAP + 1]) {
    return run_pf(arguments, input, output);
}
#endif

static const char *setting(const char *text, const char *prefix) {
    size_t size = strlen(prefix);
    for (const char *line = text; *line;) {
        while (*line == ' ' || *line == '\t') line++;
        if (strncmp(line, prefix, size) == 0) {
            line += size;
            while (*line == ' ' || *line == '\t') line++;
            return line;
        }
        const char *end = strchr(line, '\n');
        if (!end) return NULL;
        line = end + 1;
    }
    return NULL;
}

static int line_count(const char *text) {
    int count = 0;
    bool nonempty = false;
    for (; *text; text++) {
        if (*text == '\n') { if (nonempty) count++; nonempty = false; }
        else if (!isspace((unsigned char)*text)) nonempty = true;
    }
    return count + nonempty;
}

static bool have_reserved_anchor(const char *text) {
    // Mere name presence is a conservative collision, never an ownership claim.
    return strstr(text, "com.veyra.networkclient") != NULL || strstr(text, "com.veyra.host-check") != NULL;
}

static void report_filter_shapes(const char *text) {
    unsigned passes = 0, blocks = 0, scrub = 0, quick = 0, scoped = 0, special = 0, anchors = 0, other = 0;
    char copy[OUTPUT_CAP + 1];
    strlcpy(copy, text, sizeof(copy));
    char *cursor = NULL;
    for (char *line = strtok_r(copy, "\n", &cursor); line; line = strtok_r(NULL, "\n", &cursor)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '}' || *line == 0) continue;
        if (!strncmp(line, "anchor ", 7) || !strncmp(line, "scrub-anchor ", 13)) { anchors++; continue; }
        if (!strncmp(line, "pass ", 5)) passes++;
        else if (!strncmp(line, "block ", 6)) blocks++;
        else if (!strncmp(line, "scrub ", 6)) scrub++;
        else other++;
        if (strstr(line, " quick ")) quick++;
        const char *on = strstr(line, " on ");
        if (on) scoped++;
        char interface_kind[24] = "unscoped";
        if (on) {
            const char *name = on + 4;
            size_t n = strcspn(name, " \t\r\n");
            if (n < sizeof(interface_kind) && n > 0 && strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") >= n) {
                memcpy(interface_kind, name, n); interface_kind[n] = 0;
            } else strlcpy(interface_kind, "other-or-negated", sizeof(interface_kind));
        }
        printf("PF filter kind=%s interface=%s state=%s fragments=%s options-allowed=%s.\n",
               !strncmp(line, "pass ", 5) ? "pass" : !strncmp(line, "scrub ", 6) ? "scrub" : "other",
               interface_kind, strstr(line, "keep state") ? "normal" : strstr(line, "no state") ? "none" : "other",
               strstr(line, "fragment reassemble") ? "reassemble" : "none",
               strstr(line, "allow-opts") ? "yes" : "no");
        const char *options[] = {"route-to", "reply-to", "dup-to", " tag ", " tagged ", "queue", "rtable", "divert", "modulate", "synproxy", "probability", "max-src", "overload", "set-tos", "min-ttl", "max-mss"};
        for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
            if (strstr(line, options[i])) { special++; break; }
        }
    }
    printf("PF rule shapes only: pass=%u block=%u scrub=%u quick=%u interface-scoped=%u special-options=%u anchors=%u other=%u. No rule addresses or state tuples printed.\n",
           passes, blocks, scrub, quick, scoped, special, anchors, other);
}

static int non_loopback_skips(char *text) {
    int count = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        while (*line == ' ' || *line == '\t') line++;
        if (strstr(line, "(skip)") && strncmp(line, "lo0 ", 4) != 0) count++;
    }
    return count;
}

static int empty_detached_names(const char *inventory) {
    static const char prefix[] = "com.veyra.host-check.";
    char output[OUTPUT_CAP + 1];
    int count = 0;
    for (const char *line = inventory; *line;) {
        const char *next = strchr(line, '\n');
        if (next == NULL) next = line + strlen(line);
        const char *start = line, *end = next;
        while (start < end && isspace((unsigned char)*start)) start++;
        while (end > start && isspace((unsigned char)end[-1])) end--;
        if (memmem(start, (size_t)(end - start), prefix, sizeof(prefix) - 1) != NULL) {
            size_t length = (size_t)(end - start);
            char name[sizeof(prefix) + 16];
            if (length != sizeof(name) - 1 || memcmp(start, prefix, sizeof(prefix) - 1) != 0 || ++count > 8) return -1;
            memcpy(name, start, length); name[length] = 0;
            if (strspn(name + sizeof(prefix) - 1, "0123456789abcdef") != 16) return -1;
            char *rules[] = { "pfctl", "-a", name, "-s", "rules", NULL };
            char *nat[] = { "pfctl", "-a", name, "-s", "nat", NULL };
            char *children[] = { "pfctl", "-a", name, "-s", "Anchors", NULL };
            if (!read_snapshot(rules, output) || line_count(output) != 0 ||
                !read_snapshot(nat, output) || line_count(output) != 0 ||
                !read_snapshot(children, output) || line_count(output) != 0) return -1;
        }
        line = *next ? next + 1 : next;
    }
    return count;
}

#ifdef VEYRA_HOST_PF_ROLLBACK_TEST
static const char test_rule[] =
    "block drop quick on lo0 inet from 192.0.2.253 to 192.0.2.254 label \"veyra-detached-rollback\"\n";

static bool clear_exact_test_anchor(char *anchor) {
    char output[OUTPUT_CAP + 1];
    char *read_args[] = { "pfctl", "-a", anchor, "-s", "rules", NULL };
    char *child_args[] = { "pfctl", "-a", anchor, "-s", "Anchors", NULL };
    char *replace_args[] = { "pfctl", "-a", anchor, "-R", "-o", "none", "-f", "-", NULL };
    if (!read_snapshot(child_args, output) || line_count(output) != 0 || !read_snapshot(read_args, output)) return false;
    if (line_count(output) == 0) return true;
    // Never wipe an anchor with altered or unrecognized live contents.
    if (strcmp(output, test_rule) != 0) return false;
    (void)run_pf(replace_args, "# empty detached test anchor\n", output);
    return read_snapshot(read_args, output) && line_count(output) == 0;
}

static void rollback_worker(char *anchor, int owner_lifeline, int ready) {
    // The supervisor's death or a short deadline must advance, not cancel, cleanup.
    signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGHUP, SIG_IGN);
    char output[OUTPUT_CAP + 1];
    char *read_args[] = { "pfctl", "-a", anchor, "-s", "rules", NULL };
    char *child_args[] = { "pfctl", "-a", anchor, "-s", "Anchors", NULL };
    char *replace_args[] = { "pfctl", "-a", anchor, "-R", "-o", "none", "-f", "-", NULL };
    struct pollfd lease = { .fd = owner_lifeline, .events = POLLIN };
    if (!read_snapshot(child_args, output) || line_count(output) != 0 ||
        !read_snapshot(read_args, output) || line_count(output) != 0 || poll(&lease, 1, 0) != 0) _exit(1);
    bool loaded = run_pf(replace_args, test_rule, output) && read_snapshot(read_args, output) && strcmp(output, test_rule) == 0;
    // On a failed or timed-out load the normal caller cannot assume rejection;
    // the same immutable rule receipt is still used to check/undo its effect.
    if (loaded && write(ready, "Y", 1) == 1) (void)poll(&lease, 1, 1700);
    close(ready); close(owner_lifeline);
    bool cleaned = clear_exact_test_anchor(anchor);
    _exit(loaded && cleaned ? 0 : 1);
}

static bool test_addresses_absent(void) {
    struct ifaddrs *list;
    if (getifaddrs(&list) != 0) return false;
    bool absent = true;
    for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET ||
            entry->ifa_addr->sa_len < sizeof(struct sockaddr_in)) continue;
        const struct sockaddr_in *address = (const void *)entry->ifa_addr;
        unsigned long ip = ntohl(address->sin_addr.s_addr);
        if (ip == 0xc00002fdUL || ip == 0xc00002feUL) absent = false;
    }
    freeifaddrs(list);
    return absent;
}

static bool rollback_failed(const char *stage) {
    printf("UNVERIFIED HOST-TEST-ONLY PF detached rollback at %s.\n", stage);
    return false;
}

static bool enabled_status(const char *text) {
    const char *state = setting(text, "Status:");
    return state && strncmp(state, "Enabled", 7) == 0 && isspace((unsigned char)state[7]);
}

static void omit_exact_empty_name(char *inventory, const char *name) {
    size_t length = strlen(name);
    for (char *line = inventory; *line;) {
        char *next = strchr(line, '\n');
        if (next == NULL) next = line + strlen(line);
        char *start = line, *end = next;
        while (start < end && isspace((unsigned char)*start)) start++;
        while (end > start && isspace((unsigned char)end[-1])) end--;
        if ((size_t)(end - start) == length && memcmp(start, name, length) == 0) {
            char *rest = *next ? next + 1 : next;
            memmove(line, rest, strlen(rest) + 1);
            return;
        }
        line = *next ? next + 1 : next;
    }
}

static bool test_detached_rollback(void) {
    if (!test_addresses_absent()) return rollback_failed("reserved address preflight");
    char before[OUTPUT_CAP + 1], translations[OUTPUT_CAP + 1], anchors[OUTPUT_CAP + 1], after[OUTPUT_CAP + 1];
    char *info[] = { "pfctl", "-s", "info", NULL };
    char *filter[] = { "pfctl", "-a", "*", "-s", "rules", NULL };
    char *nat[] = { "pfctl", "-a", "*", "-s", "nat", NULL };
    char *all_anchors[] = { "pfctl", "-a", "*", "-s", "Anchors", NULL };
    if (!read_snapshot(info, after) || !enabled_status(after)) return rollback_failed("existing PF status"); // Never enable PF.
    if (!read_snapshot(filter, before) || have_reserved_anchor(before)) return rollback_failed("foreign filter inventory");
    if (!read_snapshot(nat, translations)) return rollback_failed("foreign translation inventory");
    if (!read_snapshot(all_anchors, anchors) || strstr(anchors, "com.veyra.networkclient") || empty_detached_names(anchors) < 0) {
        return rollback_failed("anchor namespace inventory");
    }
    char name[64];
    snprintf(name, sizeof(name), "com.veyra.host-check.%08x%08x", arc4random(), arc4random());
    int alive[2], ready[2];
    if (pipe(alive) != 0) return false;
    if (pipe(ready) != 0) { close(alive[0]); close(alive[1]); return false; }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    pid_t worker = fork();
    if (worker == 0) {
        close(alive[1]); close(ready[0]);
        rollback_worker(name, alive[0], ready[1]);
    }
    close(alive[0]); close(ready[1]);
    struct pollfd event = { .fd = ready[0], .events = POLLIN };
    char armed;
    bool installed = worker > 0 && poll(&event, 1, 3500) == 1 && read(ready[0], &armed, 1) == 1 && armed == 'Y';
    // Simulates a lost owner connection without killing a user process.
    close(ready[0]); close(alive[1]);
    int status;
    pid_t joined;
    if (worker <= 0) return false;
    do { joined = waitpid(worker, &status, 0); } while (joined < 0 && errno == EINTR);
    bool child_ok = joined == worker && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    // A crashed rollback child also cannot make the supervisor report clean.
    bool clean = clear_exact_test_anchor(name);
    if (!installed || !child_ok || !clean) {
        printf("UNVERIFIED HOST-TEST-ONLY PF rollback: staged=%s watchdog-rollback=%s anchor-cleanup=%s.\n",
               installed ? "yes" : "no", child_ok ? "confirmed" : "unverified", clean ? "confirmed" : "unverified");
        return false;
    }
    puts("PF detached test rules absent; watchdog cleanup confirmed.");
    if (!read_snapshot(info, after) || !enabled_status(after)) return rollback_failed("PF status readback");
    if (!read_snapshot(filter, after) || strcmp(before, after) != 0) return rollback_failed("foreign filter readback");
    if (!read_snapshot(nat, after) || strcmp(translations, after) != 0) return rollback_failed("foreign translation readback");
    if (!read_snapshot(all_anchors, after) || empty_detached_names(after) < 0) return rollback_failed("anchor namespace readback");
    // Darwin can keep an empty internal ruleset name after a rules-only
    // transaction. Only the exact freshly allocated, proven-empty name can
    // be omitted; all other names must match the baseline byte for byte.
    omit_exact_empty_name(after, name);
    if (strcmp(anchors, after) != 0) return rollback_failed("foreign anchor namespace readback");
    return true;
}
#endif

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--self-check") == 0 && geteuid() != 0) {
        char fixture[] = "lo0 (skip)\nen0\nutun8 (skip)\n";
        if (strcmp(setting("State Table\n  current entries 7\n", "current entries"), "7\n") ||
            non_loopback_skips(fixture) != 1 || line_count("A\n\n B\n\t") != 2 ||
            have_reserved_anchor("com.apple/*") || !have_reserved_anchor("com.veyra.host-check")) return 1;
        puts("PASS unprivileged PF preflight parser checks");
        return 0;
    }
    if (argc != 2 || strcmp(argv[1], "--approved-operator") || geteuid() != 0) return 77;
    if (fcntl(STDIN_FILENO, F_GETFD) < 0 || fcntl(STDOUT_FILENO, F_GETFD) < 0 || fcntl(STDERR_FILENO, F_GETFD) < 0) return 1;
    char output[OUTPUT_CAP + 1];
    char *info[] = { "pfctl", "-s", "info", NULL };
    char *rules[] = { "pfctl", "-s", "rules", NULL };
    char *recursive[] = { "pfctl", "-a", "*", "-s", "rules", NULL };
    char *nat[] = { "pfctl", "-a", "*", "-s", "nat", NULL };
    char *anchors[] = { "pfctl", "-a", "*", "-s", "Anchors", NULL };
    char *interfaces[] = { "pfctl", "-s", "Interfaces", "-v", NULL };
    const char *stage = "status";
    if (!read_snapshot(info, output)) goto failed;
    const char *value = setting(output, "Status:");
    const char *state_count = setting(output, "current entries");
    if (!value || !state_count || !isdigit((unsigned char)*state_count)) goto failed;
    bool pf_enabled = strncmp(value, "Enabled", 7) == 0;
    if (!pf_enabled && strncmp(value, "Disabled", 8) != 0) goto failed;
    errno = 0;
    unsigned long states = strtoul(state_count, NULL, 10);
    if (errno != 0) goto failed;
    stage = "root filter rules";
    if (!read_snapshot(rules, output)) goto failed;
    int root = line_count(output);
    bool collision = have_reserved_anchor(output);
    stage = "recursive filter rules";
    if (!read_snapshot(recursive, output)) goto failed;
    int filter = line_count(output);
    report_filter_shapes(output);
    collision |= have_reserved_anchor(output);
    stage = "recursive translation rules";
    if (!read_snapshot(nat, output)) goto failed;
    int translation = line_count(output);
    collision |= have_reserved_anchor(output);
    stage = "recursive anchors";
    if (!read_snapshot(anchors, output)) goto failed;
    int detached_empty = empty_detached_names(output);
    collision |= strstr(output, "com.veyra.networkclient") != NULL || detached_empty < 0;
    stage = "interfaces";
    if (!read_snapshot(interfaces, output)) goto failed;
    printf("PASS HOST-TEST-ONLY PF read-only snapshot: enabled=%s active-states=%lu root-filter-lines=%d "
           "recursive-filter-lines=%d recursive-translation-lines=%d reserved-anchor-conflict=%s "
           "non-loopback-skip=%d verified-empty-detached-names=%d.\n",
           pf_enabled ? "yes" : "no", states, root, filter, translation, collision ? "yes" : "no",
           non_loopback_skips(output), detached_empty);
#ifdef VEYRA_HOST_PF_ROLLBACK_TEST
    if (!pf_enabled || collision || !test_detached_rollback()) {
        puts("UNVERIFIED HOST-TEST-ONLY PF detached rollback; no hook or PF enable/disable operation was attempted.");
        return 1;
    }
    puts("PASS HOST-TEST-ONLY PF detached rollback; watchdog confirmed removal and foreign rules unchanged.");
#endif
    return 0;
failed:
    printf("UNVERIFIED HOST-TEST-ONLY PF read-only snapshot at %s; no changes made.\n", stage);
    return 1;
}
