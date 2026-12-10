/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Veyra contributors. Original standalone checks; see
 * ../Sources/CNetworkPF/LICENSE. Apple ABI excerpts remain separately licensed.
 */
/* Compile-only on the host. Run --guest-hook-roundtrip ONLY in the approved
 * root-authorized Darwin 25 VirtualMac guest with the fixed trusted marker.
 * This is a real ioctl smoke check, not a mocked kernel or enforcement proof.
 * It does not enable PF, load child rules, clear states, or create authority.
 * Build by compiling this file together with Sources/CNetworkPF/CNetworkPF.c
 * and adding Sources/CNetworkPF/include to the include search path. */
#ifdef VEYRA_PF_PURE_POLICY_CHECKS
/* Pure field-validation checks, not a fake ioctl backend or kernel proof.
 * Compile this translation unit alone in this mode (do not also link the C
 * object). The test main below never calls any PF, authority, or filesystem API. */
#include "../Sources/CNetworkPF/CNetworkPF.c"

static struct rule_image test_images[128];
static unsigned test_failures, test_cases;
static const char test_uuid[] = "00000000-0000-4000-8000-000000000001";

static void test_add(struct root_snapshot *policy, const char *suffix, int direction, int af,
                     int proto, const char *src, unsigned src_prefix, const char *dst,
                     unsigned dst_prefix, int sport, int dport, int uid, int icmp_type)
{
    struct rule_image *image = &test_images[policy->count++];
    struct pf_rule *r = &image->rule;
    memset(image, 0, sizeof(*image));
    r->quick = 1;
    r->action = PF_PASS;
    r->direction = (uint8_t)direction;
    r->af = (sa_family_t)af;
    r->rpool.af = r->af;
    r->proto = (uint8_t)proto;
    strlcpy(r->owner, VEYRA_PF_OWNER_ANCHOR, sizeof(r->owner));
    snprintf(r->label, sizeof(r->label), "veyra:%s:%s", test_uuid, suffix);
    if (src) r->src.addr = literal_address(af, src, src_prefix);
    if (dst) r->dst.addr = literal_address(af, dst, dst_prefix);
    if (sport) exact_port(&r->src.xport, (uint16_t)sport);
    if (dport) exact_port(&r->dst.xport, (uint16_t)dport);
    if (uid >= 0) { r->uid.op = PF_OP_EQ; r->uid.uid[0] = (uid_t)uid; }
    if (proto == IPPROTO_ICMPV6) { r->type = (uint8_t)(icmp_type + 1); r->code = 1; }
    if (strcmp(suffix, "lo") == 0) strlcpy(r->ifname, "lo0", sizeof(r->ifname));
    else if (strcmp(suffix, "tun") == 0) strlcpy(r->ifname, "utun9", sizeof(r->ifname));
    else if (strcmp(suffix, "deny") == 0) r->action = PF_DROP;
    else if (strcmp(suffix, "tcp") == 0 || strcmp(suffix, "udp") == 0) {
        r->keep_state = PF_STATE_NORMAL;
        r->rule_flag = PFRULE_IFBOUND;
        if (proto == IPPROTO_TCP) { r->flags = 2; r->flagset = 18; }
    } else strlcpy(r->ifname, "en0", sizeof(r->ifname));
}

static struct root_snapshot test_policy(int physical, unsigned globals, int engine)
{
    struct root_snapshot p = { .images = test_images };
    memset(test_images, 0, sizeof(test_images));
    test_add(&p, "lo", PF_INOUT, 0, 0, NULL, 0, NULL, 0, 0, 0, -1, 0);
    if (physical) {
        struct row { const char *label; int direction, af, proto; const char *src; unsigned sp;
                     const char *dst; unsigned dp; int sport, dport, uid, type; };
        static const struct row rows[] = {
            {"d4bo",PF_OUT,AF_INET,IPPROTO_UDP,"0.0.0.0",32,"255.255.255.255",32,68,67,0,0},
            {"d4bi",PF_IN,AF_INET,IPPROTO_UDP,NULL,0,"255.255.255.255",32,67,68,-1,0},
            {"d4uo",PF_OUT,AF_INET,IPPROTO_UDP,"192.0.2.8",32,"192.0.2.1",32,68,67,0,0},
            {"d4ui",PF_IN,AF_INET,IPPROTO_UDP,"192.0.2.1",32,"192.0.2.8",32,67,68,-1,0},
            {"d6o",PF_OUT,AF_INET6,IPPROTO_UDP,"fe80::",10,"ff02::1:2",128,546,547,0,0},
            {"d6i",PF_IN,AF_INET6,IPPROTO_UDP,"fe80::",10,"fe80::",10,547,546,-1,0},
            {"rs0",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"::",128,"ff02::2",128,0,0,-1,133},
            {"rs6",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::2",128,0,0,-1,133},
            {"ram",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::1",128,0,0,-1,134},
            {"rau",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"fe80::",10,0,0,-1,134},
            {"ns0",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"::",128,"ff02::1:ff00:0",104,0,0,-1,135},
            {"nso",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::1:ff00:0",104,0,0,-1,135},
            {"nsw",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"fe80::",10,0,0,-1,135},
            {"nsi",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::1:ff00:0",104,0,0,-1,135},
            {"nsd",PF_IN,AF_INET6,IPPROTO_ICMPV6,"::",128,"ff02::1:ff00:0",104,0,0,-1,135},
            {"nsu",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"fe80::",10,0,0,-1,135},
            {"nao",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"fe80::",10,0,0,-1,136},
            {"nam",PF_OUT,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::1",128,0,0,-1,136},
            {"nai",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"fe80::",10,0,0,-1,136},
            {"nan",PF_IN,AF_INET6,IPPROTO_ICMPV6,"fe80::",10,"ff02::1",128,0,0,-1,136}
        };
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
            const struct row *r = &rows[i];
            test_add(&p,r->label,r->direction,r->af,r->proto,r->src,r->sp,r->dst,r->dp,r->sport,r->dport,r->uid,r->type);
        }
        for (unsigned i = 0; i < globals; ++i) {
            char local[64], network[64], solicited[64], label[8];
            snprintf(local,sizeof(local),"2001:db8:100:%x::%x",i,0x1234+i);
            snprintf(network,sizeof(network),"2001:db8:100:%x::",i);
            snprintf(solicited,sizeof(solicited),"ff02::1:ff00:%x",0x1234+i);
            const char *names[] = {"go","gu","gl","ni","nl","nm","ao","al","am","ai","il","im"};
            const char *sources[] = {local,local,local,network,"fe80::",network,local,local,local,network,"fe80::",network};
            unsigned sp[] = {128,128,128,64,10,64,128,128,128,64,10,64};
            const char *destinations[] = {"ff02::1:ff00:0",network,"fe80::",local,local,solicited,network,"fe80::","ff02::1",local,local,"ff02::1"};
            unsigned dp[] = {104,64,10,128,128,128,64,10,128,128,128,128};
            int directions[] = {PF_OUT,PF_OUT,PF_OUT,PF_IN,PF_IN,PF_IN,PF_OUT,PF_OUT,PF_OUT,PF_IN,PF_IN,PF_IN};
            for (unsigned j = 0; j < 12; ++j) {
                snprintf(label,sizeof(label),"%s%u",names[j],i);
                test_add(&p,label,directions[j],AF_INET6,IPPROTO_ICMPV6,sources[j],sp[j],destinations[j],dp[j],0,0,-1,j < 6 ? 135 : 136);
            }
        }
    }
    if (engine) {
        test_add(&p,"tcp",PF_OUT,0,IPPROTO_TCP,NULL,0,NULL,0,0,0,250,0);
        test_add(&p,"udp",PF_OUT,0,IPPROTO_UDP,NULL,0,NULL,0,0,0,250,0);
        test_add(&p,"tun",PF_INOUT,0,0,NULL,0,NULL,0,0,0,-1,0);
    }
    test_add(&p,"deny",PF_INOUT,0,0,NULL,0,NULL,0,0,0,-1,0);
    return p;
}

static void check_policy(struct root_snapshot *p, int accepted, const char *name)
{
    ++test_cases;
    int result = validate_child_policy(p, 1);
    if ((result == 0) != accepted) {
        fprintf(stderr,"FAIL %s: errno=%d %s\n",name,result,error_message);
        ++test_failures;
    }
}

int main(void)
{
    struct root_snapshot p = test_policy(0,0,0);
    check_policy(&p,1,"legacy locked");
    p = test_policy(0,0,1); check_policy(&p,1,"legacy engine+tunnel");
    test_images[2].rule.extfilter = VEYRA_PF_EXTFILTER_APD;
    check_policy(&p,1,"physical pfctl default address-port-dependent UDP filtering");
    test_images[2].rule.extfilter = 2;
    check_policy(&p,0,"UDP address-dependent filtering must not be admitted");
    test_images[2].rule.extfilter = 3;
    check_policy(&p,0,"UDP endpoint-independent filtering must not be admitted");
    test_images[2].rule.extfilter = VEYRA_PF_EXTFILTER_APD;
    test_images[2].rule.extmap = 1;
    check_policy(&p,0,"UDP mapping option must not be admitted");
    test_images[2].rule.extmap = 0;
    test_images[1].rule.extfilter = VEYRA_PF_EXTFILTER_APD;
    check_policy(&p,0,"UDP default must not broaden TCP rule validation");
    p = test_policy(1,0,0); check_policy(&p,1,"physical locked maintenance");
    p = test_policy(1,1,1); check_policy(&p,1,"one exact global IPv6 block");
    p = test_policy(1,8,1);
    if (p.count != 121) { fprintf(stderr,"FAIL maximum policy fixture count\n"); ++test_failures; }
    check_policy(&p,1,"maximum complete policy");
    struct rule_image saved[128];
    memcpy(saved,test_images,sizeof(saved));
#define RESET() do { memcpy(test_images,saved,sizeof(saved)); p.count=121; } while(0)
#define BAD(expr,name) do { RESET(); expr; check_policy(&p,0,name); } while(0)
    BAD(test_images[1].rule.uid.op=PF_OP_NONE,"no root DHCP4 uid proof");
    BAD(test_images[1].rule.uid.uid[0]=250,"wrong DHCP4 client uid");
    BAD(test_images[1].rule.src.xport.range.port[0]=htons(69),"wrong DHCP4 source port");
    BAD(test_images[2].rule.dst.addr=literal_address(AF_INET,"0.0.0.0",0),"broad DHCP4 reply destination");
    BAD(test_images[4].rule.dst.addr=literal_address(AF_INET,"192.0.2.9",32),"renewal pair not inverse");
    BAD(test_images[5].rule.dst.addr=literal_address(AF_INET6,"ff02::1",128),"wrong DHCP6 group");
    BAD(test_images[6].rule.keep_state=PF_STATE_NORMAL,"DHCP6 not stateless");
    BAD(test_images[7].rule.type=138,"redirect masquerading as router solicitation");
    BAD(test_images[7].rule.code=0,"ND code wildcard");
    BAD(test_images[7].rule.min_ttl=255,"forbidden minimum-TTL rewrite field");
    BAD(strlcpy(test_images[8].rule.ifname,"en1",IFNAMSIZ),"mixed physical interface");
    BAD(test_images[8].rule.src.addr=literal_address(AF_INET6,"::",0),"broad ND source");
    BAD(test_images[8].rule.rpool.af=0,"wrong kernel-normalized family");
    BAD(test_images[8].rule.rt=1,"hidden routing action");
    BAD(test_images[8].pool_count=1,"hidden address pool");
    BAD(test_images[21].rule.src.addr=literal_address(AF_INET6,"fe80::1",128),"non-global typed local");
    BAD(test_images[22].rule.dst.addr=literal_address(AF_INET6,"::",0),"global ND prefix broadened");
    BAD(test_images[26].rule.dst.addr=literal_address(AF_INET6,"ff02::1:ff00:4321",128),"wrong derived solicited-node address");
    BAD(test_images[117].rule.uid.uid[0]=0,"broad root engine bypass");
    BAD(test_images[118].rule.rule_flag=0,"engine state not interface-bound");
    BAD(test_images[8].rule.label[6]='1',"mixed root UUID");
    BAD(strlcpy(test_images[8].rule.owner,"foreign",PF_OWNER_NAME_SIZE),"foreign kernel owner");
    BAD(test_images[8].rule.owner[0]=0,"unstamped child");
    BAD(memmove(&test_images[4],&test_images[5],(p.count-- - 5)*sizeof(test_images[0])),"missing half renewal pair");
    RESET();
    memmove(&test_images[3],&test_images[5],(p.count-5)*sizeof(test_images[0])); p.count-=2;
    check_policy(&p,1,"DHCP4 renewal pair omitted together");
#undef BAD
#undef RESET
    printf("%s: %u pure policy-field checks; not live PF evidence\n",test_failures ? "FAIL" : "PASS",test_cases);
    return test_failures ? 1 : 0;
}

#else
#include "CNetworkPF.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int report(const char *operation, int result)
{
    if (result == 0) return 0;
    fprintf(stderr, "%s failed (%d): %s\n", operation, result, veyra_pf_last_error());
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "--guest-hook-roundtrip") != 0) {
        fprintf(stderr, "usage: check-system-pf-shim --guest-hook-roundtrip\n"
                "No checks run without this explicit guest-only action.\n");
        return 64;
    }
    if (report("fixed guest authority", veyra_pf_check_guest_authority())) return 1;
    int result = veyra_pf_validate_root_hook();
    if (result != ENOENT) {
        if (result == 0) fprintf(stderr, "Refusing to adopt/remove a preexisting owned hook.\n");
        else report("fresh guest root preflight", result);
        return 1;
    }
    if (report("additive root hook install", veyra_pf_install_root_hook())) return 1;
    struct veyra_pf_inspection inspection;
    if (report("exact root hook inspection", veyra_pf_inspect_root_hook(&inspection))) return 1;
    if (inspection.owner_reference_count != 1 || !inspection.owned_hook_exact ||
        !inspection.owned_hook_first || inspection.owner_rule_number != 0) {
        fprintf(stderr, "Installed hook is not unique, exact, and first; leaving it unmodified.\n");
        return 1;
    }
    if (report("idempotent exact hook install", veyra_pf_install_root_hook())) return 1;
    if (report("selective owned hook removal", veyra_pf_remove_root_hook())) return 1;
    result = veyra_pf_validate_root_hook();
    if (result != ENOENT) {
        if (result == 0) fprintf(stderr, "Owned hook unexpectedly remains after removal.\n");
        else report("post-removal absence", result);
        return 1;
    }
    puts("PASS: guest additive hook roundtrip; no PF enable/disable/flush performed.");
    return 0;
}
#endif
