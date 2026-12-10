#ifndef VEYRA_SYSTEM_TUN_H
#define VEYRA_SYSTEM_TUN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <SystemConfiguration/SCDynamicStoreCopyDHCPInfo.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Darwin only. All functions return 0 or an errno value; never call exit().
 * This is NOT an authorization/IPC boundary. Only a root service with its own
 * validated, fixed policy may call mutating functions. No PF or DNS changes.
 * FDs are real native utun kernel-control sockets, including the four-byte
 * Darwin AF header expected by the pinned sing-tun implementation.
 */
#define VEYRATUN_CORE_FD 3
#define VEYRATUN_IFNAME_SIZE 16

/* requested_unit=0 asks the kernel to allocate; otherwise unit=utun index+1.
 * Returns a CLOEXEC FD owned by the root controller. It must stay open until
 * route/PF rollback and child termination have completed. No routes/addresses.
 */
/* Root + VirtualMac + fixed root-owned guest-authority marker; read-only. */
int veyratun_require_guest_authority(void);
int veyratun_create(uint32_t requested_unit, int *fd_out,
                   char *name_out, size_t name_capacity);
int veyratun_name(int fd, char *name_out, size_t name_capacity);

/* Configure only the interface identified by a validated utun FD. Prefix 0
 * means 'not supplied' when the corresponding address pointer is NULL.
 * IPv4 peer is the same address (matching sing-tun Darwin native create).
 * IPv6 is optional; absence does NOT block IPv6 egress: root policy must.
 * Partial failure requires caller to close the interface during rollback.
 */
int veyratun_configure(int fd, uint32_t mtu,
                      const char *ipv4, uint8_t ipv4_prefix,
                      const char *ipv6, uint8_t ipv6_prefix);

/* Retained-FD live checkpoint: MTU ONLY, never re-adds either address.
 * Requires exact current MTU and complete configured address/mask/peer
 * readback before mutation, rechecks addresses + requested MTU afterwards.
 * IPv4 peer must equal ipv4; configured IPv6 has no peer. No extra configured
 * addresses accepted; one scoped fe80::/64 kernel-shaped link-local is allowed.
 * A post-write error is a possibly-changed MTU; keep the teardown/PF barrier.
 */
int veyratun_update_mtu(int fd, uint32_t expected_current_mtu, uint32_t new_mtu,
                        const char *ipv4, uint8_t ipv4_prefix,
                        const char *ipv6, uint8_t ipv6_prefix);

/* Explicit, canonical network prefix only. add=1 adds a direct interface
 * route; add=0 is ENOTSUP: snapshot+journal and use delete_owned below.
 * Checks the kernel RTM acknowledgement with a two-second deadline.
 * Never replaces an existing route. Caller journals intent BEFORE mutation,
 * reconciles uncertain ACK timeouts by kernel interface/gateway identity, and
 * deletes only its own exact routes while the utun FD is still alive.
 * No default routes are selected automatically. Family is AF_INET/AF_INET6.
 */
int veyratun_route_change(int fd, int family, const char *network,
                         uint8_t prefix_length, int add);

#define VEYRATUN_IP_TEXT_SIZE 46
struct veyratun_route_identity {
    int32_t family;
    uint32_t prefix_length;
    uint32_t interface_index;
    uint32_t flags;
    int32_t gateway_family; /* AF_LINK for direct utun routes; AF_INET/6 for physical gateways */
    char destination[VEYRATUN_IP_TEXT_SIZE];
    char gateway[VEYRATUN_IP_TEXT_SIZE]; /* empty for AF_LINK */
};

/* Guest-only read-only kernel RTM_GET; exact prefix or ENOENT. A broader
 * route is NOT returned as an exact identity. Identity is a value snapshot,
 * never an ownership claim; caller must bind it to its root-owned journal.
 */
int veyratun_route_snapshot(int family, const char *network, uint8_t prefix,
                            struct veyratun_route_identity *identity_out);
/* Exact table entry. Scope zero selects only an unscoped entry. */
int veyratun_route_snapshot_exact(int family, const char *network, uint8_t prefix,
                                  uint32_t scope, struct veyratun_route_identity *identity_out);

/* Must run BEFORE installing split-TUN routes. Exact physical default only,
 * requires a literal same-family gateway and non-utun UP interface. Refuses
 * ambiguous/nondefault/tunnel results rather than auto-selecting an uplink.
 */
int veyratun_physical_default(int family, struct veyratun_route_identity *identity_out);
/* A scoped physical sibling of a capture route, never an unscoped escape. */
int veyratun_scoped_egress_plan(int family, const char *network, uint8_t prefix,
                               uint32_t interface_index, const char *gateway,
                               struct veyratun_route_identity *plan_out);
/* A nonempty installed_out denotes a route read after a successful add ACK.
 * ESTALE can carry that readback for rollback when the flags fail validation. */
int veyratun_scoped_egress_add(const struct veyratun_route_identity *expected,
                              struct veyratun_route_identity *installed_out);

/* Read-only guest plan for /32 or /128 physical bypass. An exact kernel
 * AF_LINK connected-parent route plus matching physical address/netmask prove
 * on-link destination: plan uses gateway_family=AF_LINK and gateway="" (also
 * when DNS==physical gateway). Otherwise the literal gateway must itself be
 * proven connected. Never constructs a gateway route recursively to itself.
 * Persist this stable plan BEFORE add; add uses exactly this same planner.
 */
int veyratun_physical_host_route_plan(int family, const char *destination,
                                     const char *gateway, uint32_t interface_index,
                                     struct veyratun_route_identity *expected_out);
/* Pure comparison: exact address/prefix/interface/gateway + stable ownership
 * flags; permits only documented kernel bookkeeping flags on ACK/readback.
 * Returns 0 for a match, ESTALE otherwise. Record FULL actual identity after
 * ACK; delete_owned continues to compare that exact actual snapshot.
 */
int veyratun_route_matches_plan(const struct veyratun_route_identity *expected,
                                const struct veyratun_route_identity *actual);

/* Only a /32 or /128 physical host pin. Existing static/policy routes always
 * fail EEXIST. The sole permitted collision is a same-interface direct AF_LINK
 * UP|HOST|LLINFO|WASCLONED nonstatic cache. Only the kernel's RTM_ADD clone
 * supersession may replace it; adapter NEVER sends a foreign RTM_DELETE.
 * Kernel EEXIST is returned unchanged. Caller journals intent first; timeout
 * is UNKNOWN and requires snapshot reconcile. Successful return includes
 * kernel-confirmed installed identity matched to the stable plan above.
 */
int veyratun_physical_host_route_add(int family, const char *destination,
                                    const char *gateway, uint32_t interface_index,
                                    struct veyratun_route_identity *installed_out);
/* Service journal path: recomputes the plan and requires exact equality with
 * persisted expected BEFORE sending RTM_ADD. ESTALE means no mutation when
 * the connected-network/gateway expectation changed since journal planning.
 */
int veyratun_physical_host_route_add_planned(int family, const char *destination,
                                            const char *gateway, uint32_t interface_index,
                                            const struct veyratun_route_identity *expected,
                                            struct veyratun_route_identity *installed_out);

/* Requery and compare destination/prefix/gateway/interface/ALL flags before
 * delete. ESTALE means another actor changed the route; do not delete it.
 * Kernel route sockets have no atomic compare-delete: caller serializes owned
 * changes and treats ACK timeout/races as uncertain, reconciling again.
 */
int veyratun_route_delete_owned(const struct veyratun_route_identity *expected);

/* Fixed _veyra_engine user AND group, both numeric IDs 200...499, primary GID
 * match, /var/empty home, /usr/bin/false or /sbin/nologin shell. No creation.
 */
int veyratun_validate_identity(uid_t uid, gid_t gid);

#define VEYRATUN_INSTALL_ROOT "/Library/PrivilegedHelperTools/org.networkclient.system"
#define VEYRATUN_LAUNCHER_PATH VEYRATUN_INSTALL_ROOT "/veyra-engine-launcher"
#define VEYRATUN_MIHOMO_PATH VEYRATUN_INSTALL_ROOT "/mihomo"
#define VEYRATUN_COREDNS_PATH VEYRATUN_INSTALL_ROOT "/coredns"

enum veyratun_engine_role {
    VEYRATUN_ROLE_MIHOMO = 1,
    VEYRATUN_ROLE_COREDNS = 2
};

struct veyratun_spawn_options {
    enum veyratun_engine_role role; /* fixed executable allowlist, no arbitrary commands */
    const char *home_path;     /* private runtime directory, service-owned */
    const char *config_path;   /* immutable generated config, root:engine 0640 in root-only parent */
    uid_t uid;
    gid_t gid;
    int tun_fd;
    int log_fd;               /* writable verified /dev/null character FD ONLY */
    const char *egress_interface; /* root-selected enN; REQUIRED for CoreDNS role */
};

/* Validates paths/identity, then posix_spawn with CLOEXEC_DEFAULT and a clean
 * environment. Only stdin=/dev/null, stdout/stderr=log_fd, utun=3 survive
 * the first exec (CoreDNS gets no utun). Trampoline opens config read-only as
 * root, validates it, passes only descriptor 4, then uses -f/-conf /dev/fd/4.
 * Core has no ability to traverse or alter the root generation directory.
 * The native trampoline drops groups, GID, UID BEFORE executing any core code.
 * Success means trampoline spawned, NOT core ready: service must validate
 * child liveness, UID and authenticated controller readiness before routes.
 * Caller MUST verify installed launcher/core code identity+digest first;
 * CoreDNS must be the approved root variant advertising the system capability,
 * never the original local binary that would silently ignore the binding env.
 * CoreDNS receives only fixed VEYRA_EGRESS_INTERFACE=enN after credential drop;
 * parent+launcher validate enN, kernel index, UP and nonloopback status.
 * No arbitrary environment or external-IPC interface choice is accepted.
 * Root trust requires an ownership-enforcing filesystem (NOT Forge).
 */
/* Immediate spawn is deliberately disabled (ENOTSUP). Use the durable gate
 * transaction below so daemon death cannot leave an unjournaled live engine.
 */
int veyratun_spawn(const struct veyratun_spawn_options *options, pid_t *pid_out);

struct veyratun_launch_receipt {
    int32_t pid;
    uint32_t engine_uid;
    uint32_t engine_gid;
    int32_t role;
    uint64_t unique_id;
    int32_t launcher_pid_version;
    uint8_t launcher_executable_uuid[16];
    uint64_t start_seconds;
    uint64_t start_microseconds;
};
/* FD5 is a read-only pipe gate in the root launcher. Only parent owns the
 * CLOEXEC writer. Persist+fsync launch_receipt in root journal BEFORE commit.
 * EOF, malformed byte or 30-second deadline exits without core execution.
 */
int veyratun_prepare_spawn(const struct veyratun_spawn_options *options,
                           struct veyratun_launch_receipt *receipt_out,
                           int *gate_writer_out);
int veyratun_commit_spawn(int gate_writer); /* guarded write1byte+close, may EPIPE */
int veyratun_abort_spawn(int gate_writer);  /* close only, caller reaps child */
/* Stable launch uniqueid/start time permits only its root fixed-launcher ->
 * dedicated fixed-engine transition (pidversion changes on exec). Recovery
 * rechecks fresh identity and TASK_AUDIT_TOKEN around stable task acquisition.
 * No arbitrary PID/role/identity supplied through external IPC.
 */
int veyratun_terminate_launch(const struct veyratun_launch_receipt *receipt);
/* Read-only guest kernel presence proof for releasing teardown barriers.
 * present=0 only on ESRCH or a different kernel uniqueid (PID reused).
 * Same recorded launch in an unexpected state returns an error, not absent.
 */
int veyratun_launch_presence(const struct veyratun_launch_receipt *receipt,
                             int *present_out);

/* Read-only OS task proof, not a controller self-report: checks real/effective/
 * saved UID/GID, executable allowlist path and direct child parentage. The
 * service must retain/reap its child (prevent PID reuse), combine this with
 * authenticated readiness, and perform the check again before route commit.
 */
int veyratun_child_matches(pid_t pid, uid_t uid, gid_t gid,
                          enum veyratun_engine_role role);

/* Stable journal receipt; capture only after authenticated readiness and
 * child_matches, immediately persist in root-owned journal. All fields are
 * values obtained from the kernel, not claims supplied by a client/core.
 */
struct veyratun_process_receipt {
    int32_t pid;
    uint32_t uid;
    uint32_t gid;
    int32_t role;
    uint64_t unique_id;
    int32_t pid_version;
    uint8_t executable_uuid[16];
    uint64_t start_seconds;
    uint64_t start_microseconds;
};
int veyratun_capture_process_receipt(pid_t pid, uid_t uid, gid_t gid,
                                    enum veyratun_engine_role role,
                                    struct veyratun_process_receipt *receipt_out);

/* Guest-only internal recovery primitive, NEVER expose over generic IPC.
 * Revalidates fixed role/path, principal, uniqueid/pidversion/start time,
 * acquires stable Mach task port, checks TASK_AUDIT_TOKEN before+after identity
 * revalidation, then task_terminate (never kill(pid)). Returns EACCES if Mach
 * access is denied; service MUST retain PF and report recovery error rather
 * than disable SIP, weaken policy, or terminate by PID alone. Requires libbsm.
 */
int veyratun_terminate_orphan(const struct veyratun_process_receipt *receipt);

/* Entry point for tools/SystemTunCoreLauncher.c only. Never IPC-dispatch this
 * function or mark the launcher setuid. It exits/execs and does not return.
 */
_Noreturn void veyratun_core_launcher_main(int argc, char *argv[]);

#ifdef __cplusplus
}
#endif
#endif
