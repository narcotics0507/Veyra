/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Veyra contributors.
 * This newly authored CLI is covered by LICENSE, not the separate licenses
 * of Apple-derived ABI declarations in darwin_pf*_abi.h.
 */
#include "include/CNetworkPF.h"
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct backend_command {
    const char *name;
    int (*perform)(void);
};

static int emit_result(int code, const struct veyra_pf_inspection *inspection, int status)
{
    char output[512];
    int length;
    if (code == 0 && inspection) {
        length = snprintf(output, sizeof(output),
            "{\"schemaVersion\":1,\"errno\":0,\"inspection\":{"
            "\"rootRuleCount\":%" PRIu32 ",\"rootQuickRuleCount\":%" PRIu32 ","
            "\"ownerReferenceCount\":%" PRIu32 ",\"ownerRuleNumber\":%" PRIu32 ","
            "\"rootTicket\":%" PRIu32 ",\"ownedHookExact\":%s,\"ownedHookFirst\":%s}}\n",
            inspection->root_rule_count, inspection->root_quick_rule_count,
            inspection->owner_reference_count, inspection->owner_rule_number,
            inspection->root_ticket, inspection->owned_hook_exact ? "true" : "false",
            inspection->owned_hook_first ? "true" : "false");
    } else {
        length = snprintf(output, sizeof(output), "{\"schemaVersion\":1,\"errno\":%" PRId32 "}\n", (int32_t)code);
    }
    if (length < 0 || (size_t)length >= sizeof(output)) {
        (void)fprintf(stdout, "{\"schemaVersion\":1,\"errno\":%d}\n", EOVERFLOW);
        return 70;
    }
    if (fwrite(output, 1, (size_t)length, stdout) != (size_t)length || fflush(stdout) != 0) return 74;
    return status;
}

int main(int argc, char **argv)
{
    /* No path, uid, anchor, policy, JSON input, environment override, or extra
     * command options cross this boundary. Every valid command performs its
     * own root + fixed marked Darwin25 VirtualMac authority check. */
    if (argc != 2) return emit_result(EINVAL, NULL, 64);
    if (strcmp(argv[1], "inspect-root-hook") == 0) {
        struct veyra_pf_inspection inspection;
        int result = veyra_pf_inspect_root_hook(&inspection);
        return emit_result(result, result == 0 ? &inspection : NULL, result == 0 ? 0 : 1);
    }
    if (strcmp(argv[1], "read-fresh-capture") == 0) {
        struct veyra_pf_fresh_readback readback;
        int result = veyra_pf_read_fresh_capture(&readback);
        if (result != 0) {
            fprintf(stderr, "%s\n", veyra_pf_last_error());
            return emit_result(result, NULL, 1);
        }
        int written = printf("{\"schemaVersion\":1,\"errno\":0,\"stateCount\":%" PRIu32
            ",\"pfEnabled\":%s,\"nonLoopbackSkip\":%s,\"ownedScopeOccupied\":%s,"
            "\"foreignPolicyCompatible\":%s,\"policyDigest\":\"%s\"}\n",
            readback.state_count, readback.pf_enabled ? "true" : "false",
            readback.non_loopback_skip ? "true" : "false",
            readback.owned_scope_occupied ? "true" : "false",
            readback.foreign_policy_compatible ? "true" : "false", readback.policy_digest);
        return written > 0 && fflush(stdout) == 0 ? 0 : 74;
    }
    static const struct backend_command commands[] = {
        {"install-root-hook", veyra_pf_install_root_hook},
        {"validate-root-hook", veyra_pf_validate_root_hook},
        {"validate-composition", veyra_pf_validate_composition},
        {"validate-interface-filtering", veyra_pf_validate_interface_filtering},
        {"remove-root-hook", veyra_pf_remove_root_hook},
        {"claim-child-rules", veyra_pf_claim_child_rules},
        {"prune-owned-states", veyra_pf_prune_owned_states},
        {"prune-owned-states-for-unlock", veyra_pf_prune_owned_states_preserving_foreign},
        {"validate-owned-states", veyra_pf_validate_owned_states},
        {"check-guest-authority", veyra_pf_check_guest_authority}
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        if (strcmp(argv[1], commands[i].name) == 0) {
            int result = commands[i].perform();
            if (result != 0 && *veyra_pf_last_error()) fprintf(stderr, "%s\n", veyra_pf_last_error());
            return emit_result(result, NULL, result == 0 ? 0 : 1);
        }
    }
    return emit_result(EINVAL, NULL, 64);
}
