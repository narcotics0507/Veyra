/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Veyra contributors. Original component API; see ../LICENSE.
 */
#ifndef VEYRA_C_NETWORK_PF_H
#define VEYRA_C_NETWORK_PF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEYRA_PF_OWNER_ANCHOR "com.veyra.networkclient"
#define VEYRA_PF_HOOK_LABEL "veyra-owned-root-v1"
#define VEYRA_PF_GUEST_AUTHORITY_PATH "/Library/Application Support/VeyraSystemLab/guest-authority.json"
#define VEYRA_PF_GUEST_AUTHORITY_JSON "{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\"}"

/* All functions return 0 or an errno value, never -1. No function enables,
 * disables, flushes, or reloads PF. Every device access requires euid 0,
 * VirtualMac hardware, a supported Darwin ABI, and the fixed root-trusted
 * guest-authority marker. No environment variables or alternate paths apply.
 *
 * Install is idempotent only for the exact, unique, first root filter hook.
 * Validate returns ENOENT when absent and EEXIST for conflicting ownership,
 * duplicates, non-first placement, or altered hook semantics.
 * Removal requires the owned child anchor to contain no rules of any kind
 * and no descendant anchors. Absent returns ENOENT. Callers must not clear
 * their fail-closed state on any nonzero return. A post-mutation failure may
 * mean the hook changed but could not be verified; no blind rollback occurs.
 *
 * DIOCBEGINADDRS is required by Darwin before ADD_HEAD and resets the global
 * uncommitted address-pool staging area, not active foreign rules. Coordinate
 * exclusive PF writers inside the lab. Kernel tickets cannot lock out a root
 * process doing unrelated transactions; detected races return EBUSY.
 */
int veyra_pf_install_root_hook(void);
int veyra_pf_validate_root_hook(void);
/* Same guarded root validation plus conservative foreign-policy composition. */
int veyra_pf_validate_composition(void);
int veyra_pf_remove_root_hook(void);

struct veyra_pf_fresh_readback {
    uint32_t state_count;
    int pf_enabled;
    int non_loopback_skip;
    int owned_scope_occupied;
    int foreign_policy_compatible;
    char policy_digest[65];
};

/* Fresh physical activation readback. No file creation or PF mutation. */
int veyra_pf_read_fresh_capture(struct veyra_pf_fresh_readback *readback);
int veyra_pf_validate_interface_filtering(void);

/* Internal API of the independent native executable, not an inter-program
 * struct ABI. External clients use only main.c's versioned bounded JSON.
 * After an administrator loads the finite child profile with pfctl and verifies
 * readback, atomically stamp its exact labeled pass/drop rules with fixed kernel
 * owner. Profiles include optional complete DHCP/ND maintenance on one enN and
 * at most8 exact global/ULA local-address ND blocks, no TTL rewriting, plus
 * optional dedicated uid200..499 TCP/UDP if-bound passes and a utun pass.
 * Requires zero global states, no child descendants/non-filter rules, no pools/
 * routes/tables, and an exact reachable root hook with proven filter/scrub
 * composition. Keep the dedicated engine stopped until claim and readback pass. */
int veyra_pf_claim_child_rules(void);

/* Stop/quiesce all traffic of the dedicated engine uid, then call BEFORE
 * replacing/removing the current child rules. GETSTATES must prove every
 * extant state belongs to a currently stamped owned child stateful pass rule
 * under the exact first root hook. Unknown/foreign/orphan states refuse the
 * operation. DIOCKILLSTATES uses the fixed nonempty kernel owner selector,
 * never broad tuple matching or global flush. A zero post-state snapshot is
 * required for success. Reloaded orphan rules have no provable numeric rule
 * identity and are deliberately not guessed/adopted. */
int veyra_pf_prune_owned_states(void);
/* Explicit unlock only. Remove the fixed Veyra owner and leave foreign
 * states in place even if their policy has changed since activation. */
int veyra_pf_prune_owned_states_preserving_foreign(void);
/* Guarded read-only active-state proof using the same current root/child
 * identity checks as prune, but never kills or requires an empty state set. */
int veyra_pf_validate_owned_states(void);

/* Diagnostic details for the calling thread, valid until its next API call. */
const char *veyra_pf_last_error(void);

/* Guard-only check; never opens /dev/pf. Useful for privileged helper preflight. */
int veyra_pf_check_guest_authority(void);

struct veyra_pf_inspection {
    uint32_t root_rule_count;
    uint32_t root_quick_rule_count;
    uint32_t owner_reference_count;
    uint32_t owner_rule_number; /* UINT32_MAX when absent */
    uint32_t root_ticket;
    uint32_t owned_hook_exact;
    uint32_t owned_hook_first;
};

/* Guarded, read-only root rule inspection. Reports counts even if conflicting.
 * ENOENT means absent; EEXIST means conflicting; no rule counters are cleared. */
int veyra_pf_inspect_root_hook(struct veyra_pf_inspection *inspection);

#ifdef __cplusplus
}
#endif
#endif
