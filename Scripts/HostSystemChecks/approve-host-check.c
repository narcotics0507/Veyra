// Local test launcher only: not a product installer or a general root launcher.
// The helper path is fixed at build time; operation and result size are bounded.
#include <Security/Authorization.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef VEYRA_HOST_APPROVAL_HELPER
#error A fixed, reviewed one-shot helper is required
#endif

static bool print_result(FILE *pipe) {
    int fd = fileno(pipe);
    char output[8193];
    size_t used = 0;
#ifdef VEYRA_HOST_APPROVAL_PACKAGE
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + 90000000000ULL;
#else
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + 22000000000ULL;
#endif
    while (used < sizeof(output) - 1) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        if (now >= deadline) return false;
        struct pollfd event = { .fd = fd, .events = POLLIN };
        int ready = poll(&event, 1, (int)((deadline - now + 999999) / 1000000));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return false;
        ssize_t count = read(fd, output + used, sizeof(output) - 1 - used);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (count == 0) {
            output[used] = '\0';
            fwrite(output, 1, used, stdout);
#if defined(VEYRA_HOST_APPROVAL_SHAPES)
            return strstr(output, "\nPASS HOST-TEST-ONLY native PF shape snapshot complete.\n") != NULL;
#elif defined(VEYRA_HOST_APPROVAL_RESTORE)
            return strstr(output, "\nPASS original Veyra bundle restore completed; no capture requested.\n") != NULL;
#elif defined(VEYRA_HOST_APPROVAL_PACKAGE)
            return strstr(output, "\nPASS local service installer completed; no capture requested.\n") != NULL;
#elif defined(VEYRA_HOST_APPROVAL_ROLLBACK)
            return strstr(output, "\nPASS HOST-TEST-ONLY PF detached rollback; watchdog confirmed removal and foreign rules unchanged.\n") != NULL;
#elif defined(VEYRA_HOST_APPROVAL_PREFLIGHT)
            return used > 0 && output[used - 1] == '\n' &&
                (strncmp(output, "PASS HOST-TEST-ONLY PF read-only snapshot:",
                         sizeof("PASS HOST-TEST-ONLY PF read-only snapshot:") - 1) == 0 ||
                 strstr(output, "\nPASS HOST-TEST-ONLY PF read-only snapshot:") != NULL);
#else
            return strstr(output, "\nPASS HOST-TEST-ONLY Mihomo v1.19.34 fd=3 ") != NULL &&
                strstr(output, "; children reaped and route/interface removed.\n") != NULL;
#endif
        }
        used += (size_t)count;
    }
    return false;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || getuid() == 0 || geteuid() == 0) return 77;
    AuthorizationRef authorization = NULL;
    OSStatus status = AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &authorization);
    if (status != errAuthorizationSuccess) {
        fprintf(stderr, "Native authorization unavailable: %d\n", (int)status);
        return 77;
    }
    char *arguments[] = { "--approved-operator", NULL };
    FILE *pipe = NULL;
    // The platform's one-shot authorization dialog is used only for this local test.
    // The installed product uses its separately reviewed privileged service.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    status = AuthorizationExecuteWithPrivileges(authorization, VEYRA_HOST_APPROVAL_HELPER,
                                                kAuthorizationFlagDefaults, arguments, &pipe);
#pragma clang diagnostic pop
    bool result = false;
    if (status != errAuthorizationSuccess || !pipe) {
        fprintf(stderr, "Native administrator authorization did not start the check: %d\n", (int)status);
    } else {
        result = print_result(pipe);
        fclose(pipe);
        if (!result) fputs("Native one-shot did not report verified success and cleanup.\n", stderr);
    }
    AuthorizationFree(authorization, kAuthorizationFlagDestroyRights);
    return result ? 0 : 1;
}
