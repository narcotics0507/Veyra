// SPDX-License-Identifier: BSD-2-Clause
#include "CPhysicalHostAuthority.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

#define ENROLLMENT "physical-host-authority"
#define CONSENT "physical-host-consent.json"
#define TRIAL "physical-host-trial"
#define NEXT_TRIAL "physical-host-trial-next"
#define RECONNECT "physical-host-reconnect-once"
#define CONSUMED "physical-host-reconnect-consumed"
#define TESTED_KERNEL "25G241"
#define SECOND UINT64_C(1000000000)
#define RECONNECT_APPROVAL_SECONDS 600

static bool text_sysctl(const char *key, char *output, size_t capacity) {
    size_t size = capacity;
    return sysctlbyname(key, output, &size, NULL, 0) == 0 && size > 1 && size <= capacity &&
        output[size - 1] == 0 && strlen(output) == size - 1;
}

static bool no_acl(int fd) {
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!acl) return errno == ENOENT;
    acl_entry_t entry = NULL;
    errno = 0;
    bool empty = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) == -1 && errno == EINVAL;
    acl_free(acl);
    return empty;
}

static bool trusted(int fd, bool directory, struct stat *info) {
    struct statfs fs;
    return fstat(fd, info) == 0 && fstatfs(fd, &fs) == 0 &&
        (fs.f_flags & MNT_LOCAL) && !(fs.f_flags & MNT_IGNORE_OWNERSHIP) &&
        info->st_uid == 0 && no_acl(fd) &&
        (directory ? (S_ISDIR(info->st_mode) && (info->st_mode & 07022) == 0) :
                     (S_ISREG(info->st_mode) && info->st_gid == 0 && info->st_nlink == 1 && (info->st_mode & 07777) == 0600));
}

// A physical path may never adopt a guest's marker, even if root copied it here.
static int open_lab(void) {
    char model[128];
    if (getuid() != 0 || geteuid() != 0 || !text_sysctl("hw.model", model, sizeof(model)) ||
        (strncmp(model, "Mac", 3) && strncmp(model, "iMac", 4))) {
        errno = EPERM;
        return -1;
    }
    const char *parts[] = {"Library", "Application Support", "VeyraSystemLab"};
    struct stat info;
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        if (!trusted(fd, true, &info)) { close(fd); errno = EPERM; return -1; }
        int next = openat(fd, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int error = errno;
        close(fd);
        if (next < 0) { errno = error; return -1; }
        fd = next;
    }
    if (!trusted(fd, true, &info) || info.st_gid != 0 || (info.st_mode & 07777) != 0700 ||
        fstatat(fd, "guest-authority.json", &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        close(fd); errno = EPERM; return -1;
    }
    int consent = openat(fd, CONSENT, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (consent < 0) { int error = errno; close(fd); errno = error; return -1; }
    bool valid = trusted(consent, false, &info) && info.st_size > 0 && info.st_size <= 4096;
    close(consent);
    if (!valid) { close(fd); errno = EPERM; return -1; }
    return fd;
}

static int read_record(int dir, const char *name, char *out, size_t capacity) {
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno;
    struct stat a, b;
    int result = EPERM;
    if (!trusted(fd, false, &a) || a.st_size < 1 || a.st_size >= (off_t)capacity) goto done;
    size_t used = 0;
    while (used < (size_t)a.st_size) {
        ssize_t n = read(fd, out + used, (size_t)a.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { result = EIO; goto done; }
        used += (size_t)n;
    }
    if (memchr(out, 0, used) || !trusted(fd, false, &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev ||
        a.st_size != b.st_size || a.st_mtimespec.tv_sec != b.st_mtimespec.tv_sec || a.st_mtimespec.tv_nsec != b.st_mtimespec.tv_nsec ||
        a.st_ctimespec.tv_sec != b.st_ctimespec.tv_sec || a.st_ctimespec.tv_nsec != b.st_ctimespec.tv_nsec) goto done;
    out[used] = 0;
    result = 0;
done:
    close(fd);
    return result;
}

static int write_record(int dir, const char *name, const char *value) {
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return errno;
    int result = 0;
    if (fchown(fd, 0, 0) != 0 || fchmod(fd, 0600) != 0) result = errno;
    size_t length = strlen(value), used = 0;
    while (!result && used < length) {
        ssize_t n = write(fd, value + used, length - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { result = EIO; break; }
        used += (size_t)n;
    }
    if (!result && (fsync(fd) != 0 || fcntl(fd, F_FULLFSYNC) != 0 || fsync(dir) != 0)) result = errno;
    close(fd);
    return result;
}

static bool host_receipt(char output[96]) {
    uuid_t uuid;
    struct timespec try_for = { .tv_sec = 1 };
    if (gethostuuid(uuid, &try_for) != 0 || uuid_is_null(uuid)) return false;
    char name[37];
    uuid_unparse_lower(uuid, name);
    return snprintf(output, 96, "VEYRA-PHYSICAL-INSTALL-V1\n%s\n", name) > 0;
}

static int enrolled(int dir) {
    char expected[96], actual[96];
    if (!host_receipt(expected)) return EIO;
    int result = read_record(dir, ENROLLMENT, actual, sizeof(actual));
    return result ? result : strcmp(expected, actual) ? EPERM : 0;
}

int veyra_host_write_enrollment(void) {
    int dir = open_lab();
    if (dir < 0) return errno;
    char record[96];
    int result = host_receipt(record) ? write_record(dir, ENROLLMENT, record) : EIO;
    if (result == EEXIST) result = enrolled(dir);
    close(dir);
    return result;
}

int veyra_host_authorized_directory(int *directory) {
    if (directory) *directory = -1;
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    if (!result && directory) *directory = dir;
    else close(dir);
    return result;
}

int veyra_host_authorized(void) { return veyra_host_authorized_directory(NULL); }

static bool trial_identity(char prefix[96]) {
    char build[128], seen[128], boot[37];
    uuid_t uuid;
    if (!text_sysctl("kern.osversion", build, sizeof(build)) || strcmp(build, TESTED_KERNEL) ||
        !text_sysctl("kern.bootsessionuuid", seen, sizeof(seen)) || uuid_parse(seen, uuid) != 0 || uuid_is_null(uuid)) return false;
    uuid_unparse_lower(uuid, boot);
    return snprintf(prefix, 96, "VEYRA-PHYSICAL-TRIAL-V1\n%s\n", boot) > 0;
}

int veyra_host_write_trial_permit(uint32_t seconds) {
    if (seconds < 15 || seconds > 120) return EINVAL;
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    char prefix[96], record[128];
    if (!result && !trial_identity(prefix)) result = ENOTSUP;
    if (!result) {
        uint64_t expiry = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + seconds * SECOND;
        int written = snprintf(record, sizeof(record), "%s%" PRIu64 "\n", prefix, expiry);
        result = written > 0 && written < (int)sizeof(record) ? write_record(dir, TRIAL, record) : EINVAL;
    }
    close(dir);
    return result;
}

static int verify_permit(const char *prefix, const char *record, uint32_t seconds) {
    size_t length = strlen(prefix);
    if (strncmp(prefix, record, length) != 0) return EPERM;
    const char *number = record + length;
    char *end = NULL;
    errno = 0;
    uint64_t expiry = strtoull(number, &end, 10);
    uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    if (errno || end == number || *end != '\n' || end[1] != 0 ||
        strspn(number, "0123456789") != (size_t)(end - number)) return EINVAL;
    return expiry <= now || expiry - now > seconds * SECOND ? ETIMEDOUT : 0;
}

int veyra_host_can_activate(void) {
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    char prefix[96], record[128];
    if (!result && !trial_identity(prefix)) result = ENOTSUP;
    if (!result) result = read_record(dir, TRIAL, record, sizeof(record));
    if (!result) result = verify_permit(prefix, record, 120);
    close(dir);
    return result;
}

int veyra_host_refresh_trial_permit(uint32_t seconds) {
    if (seconds < 15 || seconds > 120) return EINVAL;
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    char prefix[96], previous[128], next[128];
    if (!result && !trial_identity(prefix)) result = ENOTSUP;
    if (!result) result = read_record(dir, TRIAL, previous, sizeof(previous));
    if (!result) result = verify_permit(prefix, previous, 120);
    if (!result) {
        uint64_t expiry = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + seconds * SECOND;
        int written = snprintf(next, sizeof(next), "%s%" PRIu64 "\n", prefix, expiry);
        result = written > 0 && written < (int)sizeof(next) ? write_record(dir, NEXT_TRIAL, next) : EINVAL;
        if (!result) {
            // Never revive a permit that expired during a slow write. Readers
            // see either the old complete receipt or its complete replacement.
            result = verify_permit(prefix, previous, 120);
            if (!result && (renameat(dir, NEXT_TRIAL, dir, TRIAL) != 0 || fsync(dir) != 0)) result = errno;
            if (result) (void)unlinkat(dir, NEXT_TRIAL, 0);
        }
    }
    close(dir);
    return result;
}

static int reconnect_prefix(int directory, char expected[128]) {
    char prefix[96];
    if (!trial_identity(prefix)) return ENOTSUP;
    int n = snprintf(expected, 128, "ONE-EXPLICIT-PF-STATE-RESET\n%s", prefix);
    if (n <= 0 || n >= 128) return EINVAL;
    struct stat info;
    if (fstatat(directory, CONSUMED, &info, AT_SYMLINK_NOFOLLOW) == 0) return EALREADY;
    return errno == ENOENT ? 0 : errno;
}

int veyra_host_authorize_one_reconnect(void) {
    int directory = open_lab();
    if (directory < 0) return errno;
    int result = enrolled(directory);
    char prefix[128], record[160];
    if (!result) result = reconnect_prefix(directory, prefix);
    if (!result) {
        uint64_t expiry = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + RECONNECT_APPROVAL_SECONDS * SECOND;
        int written = snprintf(record, sizeof(record), "%s%" PRIu64 "\n", prefix, expiry);
        result = written > 0 && written < (int)sizeof(record) ? write_record(directory, RECONNECT, record) : EINVAL;
        if (result == EEXIST) {
            result = read_record(directory, RECONNECT, record, sizeof(record));
            if (!result) result = verify_permit(prefix, record, RECONNECT_APPROVAL_SECONDS);
        }
    }
    close(directory);
    return result;
}

static int read_reconnect_approval(int directory, char approval[160]) {
    char prefix[128];
    int result = reconnect_prefix(directory, prefix);
    if (!result) result = read_record(directory, RECONNECT, approval, 160);
    if (!result) result = verify_permit(prefix, approval, RECONNECT_APPROVAL_SECONDS);
    return result;
}

int veyra_host_reconnect_authorized(void) {
    int directory = open_lab();
    if (directory < 0) return errno;
    int result = enrolled(directory);
    char approval[160];
    if (!result) result = read_reconnect_approval(directory, approval);
    close(directory);
    return result;
}

int veyra_host_consume_reconnect(void) {
    int result = veyra_host_can_activate();
    if (result) return result;
    int directory = open_lab();
    if (directory < 0) return errno;
    char approval[160];
    result = enrolled(directory);
    if (!result) result = read_reconnect_approval(directory, approval);
    // O_EXCL consumes the authority durably BEFORE the one allowed reset.
    // Failure or crash afterwards cannot silently grant a second reset.
    if (!result) result = write_record(directory, CONSUMED, approval);
    if (!result && (unlinkat(directory, RECONNECT, 0) != 0 || fsync(directory) != 0)) result = errno;
    close(directory);
    return result;
}

static int remove_permit_file(int dir, const char *name) {
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : errno;
    struct stat info;
    int result = trusted(fd, false, &info) ? (unlinkat(dir, name, 0) == 0 ? 0 : errno) : EPERM;
    close(fd);
    return result;
}

int veyra_host_reauthorize_reconnect(void) {
    int current = veyra_host_can_activate();
    if (current != ENOENT) return current ? current : EBUSY;
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    if (!result) result = remove_permit_file(dir, RECONNECT);
    if (!result) result = remove_permit_file(dir, CONSUMED);
    if (!result && fsync(dir) != 0) result = errno;
    close(dir);
    return result ? result : veyra_host_authorize_one_reconnect();
}

int veyra_host_clear_trial_permit(void) {
    int dir = open_lab();
    if (dir < 0) return errno;
    int result = enrolled(dir);
    if (!result) {
        result = remove_permit_file(dir, TRIAL);
        if (!result) result = remove_permit_file(dir, NEXT_TRIAL);
        if (!result && fsync(dir) != 0) result = errno;
    }
    close(dir);
    return result;
}
