// SPDX-License-Identifier: BSD-2-Clause
#ifndef VEYRA_PHYSICAL_HOST_AUTHORITY_H
#define VEYRA_PHYSICAL_HOST_AUTHORITY_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

// These functions return 0 or errno. There are no caller-supplied paths.
// Enrollment is an administrator-only installation effect. Network authority
// is separate, expires within one boot, and must not gate offline cleanup.
int veyra_host_write_enrollment(void);
int veyra_host_authorized(void);
int veyra_host_authorized_directory(int *directory);
int veyra_host_can_activate(void);
int veyra_host_write_trial_permit(uint32_t seconds);
// The independent watchdog may replace an existing, unexpired permit.
int veyra_host_refresh_trial_permit(uint32_t seconds);
int veyra_host_clear_trial_permit(void);

// Separate administrator approval for exactly one connection-state reset.
// It never changes PF itself and is not granted by a regular capture lease.
int veyra_host_authorize_one_reconnect(void);
// Called only after fresh administrator consent for a new, idle capture.
int veyra_host_reauthorize_reconnect(void);
int veyra_host_reconnect_authorized(void);
int veyra_host_consume_reconnect(void);

#ifdef __cplusplus
}
#endif
#endif
