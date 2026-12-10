// Local one-time installer for one exact, reviewed development package.
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef VEYRA_LAB_PKG_PATH
#error fixed development package path required
#endif
#ifndef VEYRA_LAB_PKG_SHA256
#error fixed development package SHA256 required
#endif
#ifndef VEYRA_LAB_PKG_BYTES
#error fixed development package size required
#endif

#ifdef VEYRA_LAB_CHECK_PF_BEFORE_INSTALL
int veyra_check_physical_pf(int argc, char **argv);
#endif

static bool copy_verified_package(const char *destination) {
    int input = open(VEYRA_LAB_PKG_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (input < 0) return false;
    struct stat st;
    if (fstat(input, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != VEYRA_LAB_PKG_BYTES ||
        st.st_size <= 0 || st.st_size > 128 * 1024 * 1024) { close(input); return false; }
    int output = open(destination, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (output < 0) { close(input); return false; }
    unsigned char bytes[64 * 1024], digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX checksum;
    CC_SHA256_Init(&checksum);
    off_t left = st.st_size;
    while (left > 0) {
        size_t block = left < (off_t)sizeof(bytes) ? (size_t)left : sizeof(bytes);
        ssize_t count = read(input, bytes, block);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        CC_SHA256_Update(&checksum, bytes, (CC_LONG)count);
        ssize_t done = 0;
        while (done < count) {
            ssize_t n = write(output, bytes + done, (size_t)(count - done));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) goto failed;
            done += n;
        }
        left -= count;
    }
    CC_SHA256_Final(digest, &checksum);
    char hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    for (size_t i = 0; i < sizeof(digest); i++) snprintf(hex + i * 2, 3, "%02x", digest[i]);
    bool valid = left == 0 && strcmp(hex, VEYRA_LAB_PKG_SHA256) == 0 && fsync(output) == 0;
    close(input); close(output);
    return valid;
failed:
    close(input); close(output);
    return false;
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "--approved-operator") != 0 || geteuid() != 0) return 77;
    if (getuid() != 0 && setuid(0) != 0) return 77;
    if (getuid() != 0 || geteuid() != 0 || dup2(STDOUT_FILENO, STDERR_FILENO) < 0) return 77;
    umask(0077);
    signal(SIGCHLD, SIG_DFL);
    char root[] = "/private/tmp/veyra-verified-pkg.XXXXXXXX";
    char package[128];
    if (!mkdtemp(root)) return 1;
    snprintf(package, sizeof(package), "%s/development.pkg", root);
    bool success = false;
    if (!copy_verified_package(package)) {
        puts("Fixed development package bytes do not match; nothing installed.");
        goto done;
    }
#ifdef VEYRA_LAB_CHECK_PF_BEFORE_INSTALL
    char *pf_args[] = {"verify-live-pf-composition", "--approved-operator", NULL};
    if (veyra_check_physical_pf(2, pf_args) != 0) {
        puts("Live PF rules did not pass compatibility. The installed service was left in place.");
        goto done;
    }
    fflush(stdout);
#endif
    char *args[] = {"installer", "-pkg", package, "-target", "/", NULL};
    char *environment[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
    pid_t child;
    int err = posix_spawn(&child, "/usr/sbin/installer", NULL, NULL, args, environment);
    if (err) { printf("Apple Installer did not launch (errno=%d).\n", err); goto done; }
    int status;
    pid_t done_pid;
    do { done_pid = waitpid(child, &status, 0); } while (done_pid < 0 && errno == EINTR);
    success = done_pid == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
done:
    if (unlink(package) != 0 && errno != ENOENT) success = false;
    if (rmdir(root) != 0) success = false;
#ifdef VEYRA_LAB_PKG_RESTORE
    if (success) puts("PASS original Veyra bundle restore completed; no capture requested.");
#else
    if (success) puts("PASS local service installer completed; no capture requested.");
#endif
    return !success;
}
