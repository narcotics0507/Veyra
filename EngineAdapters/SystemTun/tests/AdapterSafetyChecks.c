/* No network socket creation, no privilege request, no TUN, no route/PF/DNS.
 * Include implementation in this test TU to exercise private pure parsers.
 */
#include "../SystemTun.c"
#include <assert.h>

static void check_mtu_address_invariants(void) {
    struct tun_addresses wanted;
    assert(tun_address_request("198.18.0.1", 30, "fd7a:115c:a1e0::1", 126, &wanted) == 0);
    struct sockaddr_in ip4 = { .sin_len = sizeof(ip4), .sin_family = AF_INET, .sin_addr = wanted.ipv4 };
    struct sockaddr_in mask4 = { .sin_len = sizeof(mask4), .sin_family = AF_INET, .sin_addr = wanted.mask4 };
    struct sockaddr_in peer4 = ip4;
    struct sockaddr_in6 ip6 = { .sin6_len = sizeof(ip6), .sin6_family = AF_INET6, .sin6_addr = wanted.ipv6 };
    struct sockaddr_in6 mask6 = { .sin6_len = sizeof(mask6), .sin6_family = AF_INET6, .sin6_addr = wanted.mask6 };
    struct sockaddr_in6 peer6 = { .sin6_len = sizeof(peer6), .sin6_family = AF_INET6 };
    struct ifaddrs a6 = { .ifa_name = "utun42", .ifa_flags = IFF_UP | IFF_POINTOPOINT,
        .ifa_addr = (struct sockaddr *)&ip6, .ifa_netmask = (struct sockaddr *)&mask6, .ifa_dstaddr = (struct sockaddr *)&peer6 };
    struct ifaddrs a4 = { .ifa_next = &a6, .ifa_name = "utun42", .ifa_flags = IFF_UP | IFF_POINTOPOINT,
        .ifa_addr = (struct sockaddr *)&ip4, .ifa_netmask = (struct sockaddr *)&mask4, .ifa_dstaddr = (struct sockaddr *)&peer4 };
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == 0);
    peer4.sin_addr.s_addr ^= 1;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    peer4.sin_addr = wanted.ipv4;
    mask6.sin6_addr.s6_addr[15] ^= 1;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    mask6.sin6_addr = wanted.mask6;
    peer6.sin6_addr = wanted.ipv6;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    memset(&peer6.sin6_addr, 0, sizeof(peer6.sin6_addr));
    a6.ifa_flags = IFF_POINTOPOINT;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    a6.ifa_flags |= IFF_UP;
    struct sockaddr_in6 local6 = { .sin6_len = sizeof(local6), .sin6_family = AF_INET6, .sin6_scope_id = 42 };
    struct sockaddr_in6 local_mask = { .sin6_len = sizeof(local_mask), .sin6_family = AF_INET6 };
    assert(inet_pton(AF_INET6, "fe80::1234", &local6.sin6_addr) == 1);
    prefix_mask(local_mask.sin6_addr.s6_addr, 16, 64);
    struct ifaddrs local = { .ifa_name = "utun42", .ifa_flags = IFF_UP | IFF_POINTOPOINT,
        .ifa_addr = (struct sockaddr *)&local6, .ifa_netmask = (struct sockaddr *)&local_mask };
    a6.ifa_next = &local;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == 0);
    local6.sin6_scope_id = 99;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    local6.sin6_scope_id = 42;
    struct ifaddrs duplicate = a4;
    duplicate.ifa_next = NULL; local.ifa_next = &duplicate;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    local.ifa_next = NULL;
    assert(tun_address_request("198.18.0.1", 30, NULL, 0, &wanted) == 0);
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == ESTALE);
    a4.ifa_next = &local;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == 0);
    /* Compressed masks are zero-extended only within actual sa_len. */
    mask4.sin_len = 8;
    assert(check_tun_addresses(&a4, "utun42", 42, &wanted) == 0);
    for (uint32_t mtu = 1280; mtu <= 1500; ++mtu)
        assert(veyratun_update_mtu(-1, 1500, mtu, "198.18.0.1", 30, NULL, 0) == EPERM);
    assert(veyratun_update_mtu(-1, 1500, 1279, "198.18.0.1", 30, NULL, 0) == EINVAL);
}
static void check_host_route_plans(void) {
    struct veyratun_route_identity plan, actual, cache;
    assert(make_host_plan(AF_INET, "192.168.64.1", "192.168.64.1", 4, true, true, &plan) == 0);
    assert(plan.gateway_family == AF_LINK && !*plan.gateway && !(plan.flags & RTF_GATEWAY));
    assert(make_host_plan(AF_INET, "192.168.64.1", "192.168.64.1", 4, false, true, &actual) == ENETUNREACH);
    assert(make_host_plan(AF_INET, "192.168.64.53", "192.168.64.1", 4, true, false, &actual) == 0);
    assert(actual.gateway_family == AF_LINK);
    assert(make_host_plan(AF_INET6, "2001:db8::1", "2001:db8::1", 4, true, true, &actual) == 0);
    assert(actual.gateway_family == AF_LINK && actual.prefix_length == 128);
    assert(make_host_plan(AF_INET, "203.0.113.53", "192.168.64.1", 4, false, true, &actual) == 0);
    assert(actual.gateway_family == AF_INET && (actual.flags & RTF_GATEWAY));
    assert(make_host_plan(AF_INET, "203.0.113.53", "192.168.64.1", 4, false, false, &actual) == ENETUNREACH);
    actual = plan; actual.flags |= RTF_DONE | RTF_LLINFO | RTF_IFREF;
    assert(veyratun_route_matches_plan(&plan, &actual) == 0);
    actual.flags |= RTF_WASCLONED;
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);
    actual = plan; actual.flags &= ~RTF_STATIC;
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);
    actual = plan; actual.interface_index++;
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);
    cache = plan; cache.flags = RTF_UP | RTF_HOST | RTF_LLINFO | RTF_WASCLONED | RTF_IFSCOPE | RTF_IFREF;
    assert(replaceable_neighbor_cache(&cache, &plan));
    cache.flags |= RTF_STATIC;
    assert(!replaceable_neighbor_cache(&cache, &plan));
    cache.flags &= ~RTF_STATIC; cache.flags |= RTF_PROTO1;
    assert(!replaceable_neighbor_cache(&cache, &plan));
    cache.flags &= ~RTF_PROTO1; cache.flags &= ~RTF_WASCLONED;
    assert(!replaceable_neighbor_cache(&cache, &plan));
    cache.flags |= RTF_WASCLONED; cache.interface_index++;
    assert(!replaceable_neighbor_cache(&cache, &plan));
    cache.interface_index--; cache.gateway_family = AF_INET;
    strlcpy(cache.gateway, "192.168.64.254", sizeof(cache.gateway));
    assert(!replaceable_neighbor_cache(&cache, &plan));
    assert(veyratun_physical_host_route_plan(AF_INET, "192.168.64.1", "192.168.64.1", 4, &actual) == EPERM);
    assert(veyratun_physical_host_route_add_planned(AF_INET, "192.168.64.1", "192.168.64.1", 4, &plan, &actual) == EPERM);
    struct sockaddr_in ip = { .sin_len = sizeof(ip), .sin_family = AF_INET };
    struct sockaddr_in mask = { .sin_len = sizeof(mask), .sin_family = AF_INET };
    assert(inet_pton(AF_INET, "192.168.64.2", &ip.sin_addr) == 1);
    assert(inet_pton(AF_INET, "255.255.255.0", &mask.sin_addr) == 1);
    struct ifaddrs a = { .ifa_name = "en0", .ifa_flags = IFF_UP,
        .ifa_addr = (struct sockaddr *)&ip, .ifa_netmask = (struct sockaddr *)&mask };
    unsigned char target[16];
    char network[VEYRATUN_IP_TEXT_SIZE]; uint8_t prefix;
    assert(inet_pton(AF_INET, "192.168.64.1", target) == 1);
    assert(physical_subnet(&a, AF_INET, target, network, &prefix) == 0 && prefix == 24 && !strcmp(network, "192.168.64.0"));
    assert(inet_pton(AF_INET, "203.0.113.53", target) == 1);
    assert(physical_subnet(&a, AF_INET, target, network, &prefix) == ENOENT);
}

static void check_scoped_route_readback(void) {
    struct veyratun_route_identity plan = {
        .family = AF_INET, .prefix_length = 1, .interface_index = 5,
        .flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE,
        .gateway_family = AF_INET, .destination = "0.0.0.0", .gateway = "192.168.64.1"
    };
    struct veyratun_route_identity actual = plan;
    actual.flags |= RTF_GLOBAL | RTF_PRCLONING | RTF_DONE;
    assert(veyratun_route_matches_plan(&plan, &actual) == 0);
    actual.flags |= RTF_BLACKHOLE;
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);
    actual.flags &= ~(RTF_BLACKHOLE | RTF_IFSCOPE);
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);

    plan.prefix_length = 25;
    plan.flags &= ~RTF_GATEWAY;
    plan.gateway_family = AF_LINK;
    strlcpy(plan.destination, "192.168.64.0", sizeof(plan.destination));
    plan.gateway[0] = '\0';
    actual = plan;
    actual.flags |= RTF_CLONING | RTF_PRCLONING;
    assert(veyratun_route_matches_plan(&plan, &actual) == 0);
    actual.flags |= RTF_WASCLONED;
    assert(veyratun_route_matches_plan(&plan, &actual) == ESTALE);
}

int main(void) {
    if (getuid() == 0 || geteuid() == 0) {
        fputs("Refusing safety checks as root.\n", stderr);
        return 77;
    }
    check_mtu_address_invariants();
    check_host_route_plans();
    check_scoped_route_readback();
    assert(physical_interface_name("en0") && physical_interface_name("en12"));
    assert(!physical_interface_name(NULL) && !physical_interface_name("") && !physical_interface_name("en"));
    assert(!physical_interface_name("utun0") && !physical_interface_name("lo0") && !physical_interface_name("bridge0"));
    assert(!physical_interface_name("en0\nPATH=bad") && !physical_interface_name("en0;bad") && !physical_interface_name("en-1"));
    assert(!physical_interface_name("en000000000000000000000"));
    assert(validate_egress_interface(NULL, true) == EINVAL && validate_egress_interface("", true) == EINVAL);
    assert(validate_egress_interface(NULL, false) == 0 && validate_egress_interface("", false) == 0);
    assert(validate_egress_interface("utun0", true) == EINVAL && validate_egress_interface("lo0", true) == EINVAL);
    assert(authority_json("{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\"}"));
    assert(authority_json(" \n{ \"guestOnly\" : true, \"labID\":\"VeyraLab-34qbp4i8\",\"schemaVersion\":1 }\n"));
    assert(!authority_json("{\"schemaVersion\":1,\"guestOnly\":false,\"labID\":\"VeyraLab-34qbp4i8\"}"));
    assert(!authority_json("{\"schemaVersion\":10,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\"}"));
    assert(!authority_json("{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"other\"}"));
    assert(!authority_json("{\"schemaVersion\":1,\"schemaVersion\":1,\"labID\":\"VeyraLab-34qbp4i8\"}"));
    assert(!authority_json("{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\",\"extra\":true}"));
    assert(!authority_json("{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\"} trailing"));
    assert(!authority_json("{}"));
    assert(!authority_json("null"));
    unsigned char mask[16];
    prefix_mask(mask, 16, 65);
    for (int i = 0; i < 8; ++i) assert(mask[i] == 255);
    assert(mask[8] == 128 && mask[9] == 0 && mask[15] == 0);
    prefix_mask(mask, 4, 0);
    assert(!mask[0] && !mask[1] && !mask[2] && !mask[3]);
    prefix_mask(mask, 4, 32);
    assert(mask[0] == 255 && mask[3] == 255);
    assert(engine_path((enum veyratun_engine_role)0) == NULL);
    assert(!strcmp(engine_path(VEYRATUN_ROLE_MIHOMO), VEYRATUN_MIHOMO_PATH));
    assert(!strcmp(engine_path(VEYRATUN_ROLE_COREDNS), VEYRATUN_COREDNS_PATH));
    assert(veyratun_validate_identity(0, 0) == EINVAL);
    assert(veyratun_validate_identity(501, 20) == EINVAL);
    assert(veyratun_validate_identity(499, 0) == EINVAL);
    assert(veyratun_require_guest_authority() == EPERM);
    int fd = 99;
    char name[IFNAMSIZ] = {0};
    assert(veyratun_create(0, &fd, name, sizeof(name)) == EPERM && fd == -1);
    assert(veyratun_configure(-1, 1500, "198.18.0.1", 30, NULL, 0) == EPERM);
    assert(veyratun_configure(-1, 0, "198.18.0.1", 30, NULL, 0) == EINVAL);
    assert(veyratun_route_change(-1, AF_INET, "0.0.0.0", 1, 1) == EPERM);
    assert(veyratun_route_change(-1, AF_INET, "1.2.3.4", 1, 1) == EINVAL);
    struct veyratun_spawn_options o = { .role = VEYRATUN_ROLE_MIHOMO };
    pid_t pid = 99;
    assert(veyratun_spawn(&o, &pid) == ENOTSUP && pid == -1);
    struct veyratun_launch_receipt launch;
    int writer = 99;
    assert(veyratun_prepare_spawn(&o, &launch, &writer) == EPERM && writer == -1);
    assert(veyratun_commit_spawn(-1) == EPERM);
    int local_gate[2];
    assert(pipe(local_gate) == 0);
    assert(veyratun_abort_spawn(local_gate[1]) == 0);
    char ignored;
    assert(read(local_gate[0], &ignored, 1) == 0);
    close(local_gate[0]);
    assert(veyratun_child_matches(getpid(), 0, 0, VEYRATUN_ROLE_MIHOMO) == EINVAL);
    assert(veyratun_route_change(-1, AF_INET, "0.0.0.0", 1, 0) == ENOTSUP);
    struct veyratun_route_identity route = { .family = AF_INET, .prefix_length = 32,
        .interface_index = 4, .flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_HOST, .gateway_family = AF_INET };
    strlcpy(route.destination, "203.0.113.53", sizeof(route.destination));
    strlcpy(route.gateway, "192.0.2.1", sizeof(route.gateway));
    union { struct rt_msghdr alignment; unsigned char bytes[512]; } message;
    size_t length;
    assert(route_message(&route, RTM_GET, message.bytes, &length) == 0);
    assert(route_message(&route, RTM_ADD, message.bytes, &length) == 0);
    struct rt_msghdr *header = (struct rt_msghdr *)(void *)message.bytes;
    header->rtm_version = RTM_VERSION; header->rtm_msglen = (unsigned short)length;
    struct veyratun_route_identity parsed;
    assert(parse_route_reply(message.bytes, length, &parsed) == 0 && same_route(&route, &parsed));
    parsed.flags ^= RTF_STATIC;
    assert(!same_route(&route, &parsed));
    header->rtm_msglen = 600;
    assert(parse_route_reply(message.bytes, length, &parsed) == EPROTO);
    route.family = AF_INET6; route.prefix_length = 128; route.gateway_family = AF_INET6;
    strlcpy(route.destination, "2001:db8::53", sizeof(route.destination));
    strlcpy(route.gateway, "fe80::1", sizeof(route.gateway));
    assert(route_message(&route, RTM_ADD, message.bytes, &length) == 0);
    header->rtm_version = RTM_VERSION; header->rtm_msglen = (unsigned short)length;
    assert(parse_route_reply(message.bytes, length, &parsed) == 0 && same_route(&route, &parsed));
    route.family = AF_INET; route.prefix_length = 24; route.gateway_family = AF_LINK;
    route.flags = RTF_UP | RTF_STATIC; route.gateway[0] = 0;
    strlcpy(route.destination, "198.18.0.0", sizeof(route.destination));
    assert(route_message(&route, RTM_ADD, message.bytes, &length) == 0);
    header->rtm_version = RTM_VERSION; header->rtm_msglen = (unsigned short)length;
    assert(parse_route_reply(message.bytes, length, &parsed) == 0 && same_route(&route, &parsed));
    size_t mask_offset = sizeof(*header) + sizeof(struct sockaddr_in) + sizeof(struct sockaddr_dl);
    message.bytes[mask_offset] = 8; /* compressed IPv4 mask, address starts byte4 */
    length -= 8; header->rtm_msglen = (unsigned short)length;
    assert(parse_route_reply(message.bytes, length, &parsed) == 0 && same_route(&route, &parsed));
    message.bytes[mask_offset + 5] = 0; /* noncontiguous 255.0.255.0 mask */
    assert(parse_route_reply(message.bytes, length, &parsed) == EPROTO);
    assert(veyratun_route_snapshot(AF_INET, "0.0.0.0", 0, &parsed) == EPERM);
    assert(veyratun_physical_default(AF_INET, &parsed) == EPERM);
    assert(veyratun_physical_host_route_add(AF_INET, "203.0.113.53", "192.0.2.1", 4, &parsed) == EPERM);
    assert(veyratun_route_delete_owned(&route) == EPERM);
    struct veyratun_process_receipt receipt = { .pid = 1002, .uid = 499, .gid = 499,
        .role = VEYRATUN_ROLE_MIHOMO, .unique_id = 1234, .pid_version = 1, .start_seconds = 1 };
    struct veyratun_process_receipt copied = receipt;
    assert(same_receipt(&receipt, &copied));
    copied.unique_id++;
    assert(!same_receipt(&receipt, &copied));
    assert(veyratun_terminate_orphan(&receipt) == EPERM);
    launch.pid = 1002; launch.engine_uid = 499; launch.engine_gid = 499;
    launch.role = VEYRATUN_ROLE_MIHOMO; launch.unique_id = 1234; launch.start_seconds = 1;
    assert(veyratun_terminate_launch(&launch) == EPERM);
    int present = 0;
    assert(veyratun_launch_presence(&launch, &present) == EPERM && present == 1);
    assert(veyratun_capture_process_receipt(1002, 499, 499, VEYRATUN_ROLE_MIHOMO, &copied) == EPERM);
    int null_write = open("/dev/null", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(null_write >= 0 && require_dev_null(null_write) == 0);
    close(null_write);
    int null_read = open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(null_read >= 0 && require_dev_null(null_read) == EPERM);
    close(null_read);
    puts("PASS: pure RTM/authority parsers, role/receipt identities, UID validation, null-only logs and unprivileged fail-closed guards; no networking activated.");
    return 0;
}
