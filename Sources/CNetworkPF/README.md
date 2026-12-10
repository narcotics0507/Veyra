# VeyraPFBackend

An independently usable native administrative CLI for a deliberately finite
Darwin PF profile. It is built from `main.c` and `CNetworkPF.c`, without Swift,
GPL service code, a policy-language parser, or a linked GPL library. External
clients exchange only the command names and JSON protocol below; the private
Darwin structures are internal to this executable.

This component is an isolated-lab implementation, **not a claim of installed,
live-tested, production-ready, or legally cleared enforcement**.

## Authority and supported environment

Every valid operation, including inspection, requires all of the following:

- Effective uid 0 and `hw.model` beginning with `VirtualMac`.
- Darwin major version 25, matching the reviewed private PF ABI.
- The fixed guest-system-disk file
  `/Library/Application Support/VeyraSystemLab/guest-authority.json`, containing
  exactly `{"schemaVersion":1,"guestOnly":true,"labID":"VeyraLab-34qbp4i8"}`,
  with at most one final LF.
- That marker must be root:wheel, mode 0600, a regular single-link file. Its
  directory chain must be root-owned, not group/other-writable, and traversable
  without symlinks. There is no alternate path or environment override.

The backend serializes its callers with a trusted `pf-shim.lock` in that same
directory. Do not create root-trust fixtures on an ownership-ignoring shared
volume. In particular, the Forge lab volume is not suitable for these fixtures.
Do not run PF operations on the host.

## Build independently

On a compatible macOS SDK, from this component directory:

```sh
xcrun clang -std=c11 -Wall -Wextra -Werror -mmacosx-version-min=14.0 \
  main.c CNetworkPF.c -o /path/to/owned-build-directory/VeyraPFBackend
```

No Swift package or other project source is needed. The reviewed private ABI is
vendored from Apple XNU commit
`ac9718fb1af618d5ce8678d0dc6e8a58f252216f` (`xnu-12377.121.6`), with original
notices intact. Structures, selected offsets and ioctl numbers have compile-time
checks; the declarations were also compared with pfctl-rs 0.7.0 bindings at
`273e96bec0f5b983f16cfd43b6512f4c97a3f848`. Compilation is not live ABI validation.

An integrating privileged service uses only the fixed, root-owned installation
path `/Library/PrivilegedHelperTools/org.networkclient.system/VeyraPFBackend`.
Installation, signing, executable/ancestor trust, and lifecycle supervision are
separate responsibilities; the backend does not install itself.

## Commands and protocol

Exactly one command argument is accepted. No policy, path, uid, anchor, stdin
JSON, YAML, or additional command options are accepted.

| Command | Operation |
| --- | --- |
| `check-guest-authority` | Check authority without opening `/dev/pf`. |
| `install-root-hook` | Add the exact first root FILTER hook, or validate an already exact unique hook. |
| `validate-root-hook` | Validate the exact unique first hook and conservative composition. |
| `validate-composition` | Validate the hook and foreign FILTER/SCRUB composition. |
| `inspect-root-hook` | Validate and return root-rule inspection counts. |
| `claim-child-rules` | Atomically stamp the finite child profile with the fixed kernel owner. |
| `validate-owned-states` | Read-only proof that every current state maps to a current stamped engine rule, or that no states exist. |
| `prune-owned-states` | Prove ownership and kill only fixed-owner engine states, then require zero states. |
| `remove-root-hook` | Remove only the exact owned hook, requiring an empty child/descendant set and zero states. |

Standard output is one JSON line, bounded to 511 bytes. Ordinary results are:

```json
{"schemaVersion":1,"errno":0}
```

Only a successful `inspect-root-hook` adds `inspection`:

```json
{"schemaVersion":1,"errno":0,"inspection":{"rootRuleCount":2,"rootQuickRuleCount":1,"ownerReferenceCount":1,"ownerRuleNumber":0,"rootTicket":4,"ownedHookExact":true,"ownedHookFirst":true}}
```

Counts and ticket are unsigned 32-bit integers; the two ownership fields are
JSON booleans. `errno` is a signed 32-bit Darwin errno, not a negated errno.
Failed inspection omits the object rather than fabricating counts. No dynamic
errors, file paths, policy text, or secrets are printed. Exit status is 0 for
success, 1 for a refused/failed operation, 64 for malformed arguments, and
70/74 for an output construction/I/O failure. Never infer success from stdout
alone when the exit status or protocol is invalid.

## Fixed profile

The only anchor is `com.veyra.networkclient`. The owned root rule is an
unconditional quick FILTER anchor call labeled `veyra-owned-root-v1`, with
kernel owner `com.veyra.networkclient`. Duplicate references, modified
semantics, a different position, or conflicting ownership are refused.

All child labels are `veyra:<one lowercase UUID>:<suffix>`, with one UUID and
strict ordering throughout. A profile contains at most 121 rules. No unknown
labels, routing actions, address pools, tables, descendants, non-filter rules,
TTL rewriting, or other unlisted options are accepted.

The order is `lo`, an optional **complete** physical maintenance block, optional
complete global IPv6 blocks, optional paired `tcp`/`udp`, optional `tun`, `deny`.
A profile without the physical block is deliberately offline with respect to
DHCP/ND; it is not a functional physical IPv6/DHCP policy.

- `lo`: `pass quick on lo0 all no state`.
- `tcp`: outbound quick TCP, any-to-any, exact dedicated uid 200..499,
  `flags S/SA keep state (if-bound)`.
- `udp`: outbound quick UDP, any-to-any, the same dedicated uid,
  `keep state (if-bound)`.
- `tun`: `pass quick on <one canonical utunN> all no state`; requires the engine pair.
- `deny`: `block drop quick all`.

There is **no broad root pass**. The native validator checks the numeric daemon
range and paired UID, not account-database dedication or exclusive process
ownership. Before authorizing the engine pair, the operator/service must prove
that uid is the dedicated `_veyra_engine` account and matching primary group,
with `/var/empty`, a non-login shell, no extra group memberships, and no unrelated
processes. It must independently prove engine quiescence before policy reloads.
CLI success does not replace those checks or prove end-to-end networking.

### Physical maintenance block

Every row is a separate `pass in/out quick on <the same canonical enN> ... no
state` rule. They appear in this exact order. UDP ports are exact singleton
ports. Only the explicitly marked DHCP client rows require `user = 0`; no other
row permits a general root exception.

| Suffix | Direction/family/protocol | Source | Destination | UID |
| --- | --- | --- | --- | --- |
| `d4bo` | out inet UDP | `0.0.0.0:68` | `255.255.255.255:67` | 0 |
| `d4bi` | in inet UDP | any, port 67 | `255.255.255.255:68` | no UID match |
| `d4uo` | out inet UDP, optional pair | exact local IPv4:68 | exact DHCP server IPv4:67 | 0 |
| `d4ui` | in inet UDP, optional pair | that same server:67 | that same local:68 | no UID match |
| `d6o` | out inet6 UDP | `fe80::/10`, port 546 | `ff02::1:2`, port 547 | 0 |
| `d6i` | in inet6 UDP | `fe80::/10`, port 547 | `fe80::/10`, port 546 | no UID match |

`d4uo` and `d4ui` are both present or both absent; they must be exact inverse
unicast address pairs. The operator must obtain and verify local/server values
from the actual authorized guest configuration, not an untrusted caller.

The following mandatory NDP rows are inet6 ICMPv6, exactly code 0, no UID match,
and no state. `LL` means `fe80::/10`, `SN` means `ff02::1:ff00:0/104`.

| Suffix | Direction | Source → destination | Type |
| --- | --- | --- | --- |
| `rs0` | out | `::` → `ff02::2` | 133 |
| `rs6` | out | LL → `ff02::2` | 133 |
| `ram` | in | LL → `ff02::1` | 134 |
| `rau` | in | LL → LL | 134 |
| `ns0` | out | `::` → SN | 135 |
| `nso` | out | LL → SN | 135 |
| `nsw` | out | LL → LL | 135 |
| `nsi` | in | LL → SN | 135 |
| `nsd` | in | `::` → SN | 135 |
| `nsu` | in | LL → LL | 135 |
| `nao` | out | LL → LL | 136 |
| `nam` | out | LL → `ff02::1` | 136 |
| `nai` | in | LL → LL | 136 |
| `nan` | in | LL → `ff02::1` | 136 |

The backend checks Darwin's type+1/code+1 representation; an unspecified code
wildcard is not exact code 0. `min_ttl` must be zero. PF does **not** enforce an
ND hop-limit match here: reviewed XNU `nd6_ns_input`, `nd6_na_input`,
`nd6_rs_input`, and `nd6_ra_input` reject hop limits other than 255 before relevant
neighbor/router updates. Earlier foreign SCRUB rewriting would invalidate that
composition. The backend accepts plain fragment reassembly and the observed
Darwin PFM IPv4 DF-clearing rule, which runs before filtering. TTL, MSS and
other normalization changes are rejected.

### Optional exact-local IPv6 NDP blocks

After `nan`, contiguous indices 0..7 may each add this complete 12-rule block.
For index `i`, use actual labels `go0`, `gu0`, etc. `LOCAL` is one exact global
or ULA `/128`; `NETWORK` is one canonical prefix wholly inside `2000::/3` or
`fc00::/7`, containing LOCAL. Locals must differ between indices.
`LOCAL-SN` is the exact solicited-node multicast address derived from LOCAL's
low 24 bits. Every rule is stateless ICMPv6 code 0 on the same physical enN.

| Label prefix + index | Direction | Source → destination | Type |
| --- | --- | --- | --- |
| `go` | out | LOCAL → SN | 135 |
| `gu` | out | LOCAL → NETWORK | 135 |
| `gl` | out | LOCAL → LL | 135 |
| `ni` | in | NETWORK → LOCAL | 135 |
| `nl` | in | LL → LOCAL | 135 |
| `nm` | in | NETWORK → LOCAL-SN | 135 |
| `ao` | out | LOCAL → NETWORK | 136 |
| `al` | out | LOCAL → LL | 136 |
| `am` | out | LOCAL → `ff02::1` | 136 |
| `ai` | in | NETWORK → LOCAL | 136 |
| `il` | in | LL → LOCAL | 136 |
| `im` | in | NETWORK → `ff02::1` | 136 |

## Standalone administrative workflow

Run these steps **only inside the authorized guest**, after proving principal,
interface/address configuration and engine quiescence. Choose one UUID and
prepare a root-owned local profile using the finite grammar above. A minimal
offline-locked profile, requiring no engine principal, is:

```pf
pass quick on lo0 all no state label "veyra:00000000-0000-4000-8000-000000000001:lo"
block drop quick all label "veyra:00000000-0000-4000-8000-000000000001:deny"
```

For functional physical DHCP/IPv6, include the complete maintenance block and
any required verified exact-local IPv6 blocks; do not broaden the final deny.

1. Use `check-guest-authority`, inspect the current PF status/rules, and ensure
   there are zero preexisting states. Do not flush foreign states to make this pass.
2. `validate-root-hook` must report ENOENT for a fresh unowned installation.
   A preexisting hook must not be adopted without independent ownership evidence.
3. Run `install-root-hook` and `validate-composition`.
4. Parse and load **only the child anchor**, e.g. as the guest administrator:
   `/sbin/pfctl -n -o none -a com.veyra.networkclient -f <trusted-profile>` and
   `/sbin/pfctl -o none -a com.veyra.networkclient -f <trusted-profile>`.
   The profile path is an administrator's pfctl argument, never a backend argument.
5. Verify child rule readback, then run `claim-child-rules`, verify readback again,
   and verify PF is enabled under independently owned/reference-counted enable
   authority. The backend does not enable PF or manage `pfctl -E` tokens.
6. Only then start/resume the verified dedicated engine. Use
   `validate-owned-states` for active-state proof; positive owned state counts
   are valid, while foreign/orphan/unstamped states are not adopted.
7. For a transition, stop and independently verify quiescence of the dedicated
   principal, run `prune-owned-states` **before** replacing child rules, then load,
   read back and claim the next finite profile. Retain physical maintenance
   explicitly if the locked state must retain address configuration.
8. For explicit cleanup, prove quiescence, prune, clear only this child anchor's
   filter rules, verify it and descendants are empty, then `remove-root-hook`.
   Do not disable PF or release somebody else's enable reference.

A failed operation is not an enforcement receipt. A completed ioctl followed by
failed post-verification can leave the hook/profile changed but unverified;
there is deliberately no blind root rollback. Deleted rule numbers become
unprovable orphan identities, so reload-before-prune is refused, not guessed.

Root hook changes use GET_TICKET plus ADD_HEAD/REMOVE with before/after rule
images and ticket comparisons. ADD_HEAD and child staging require
DIOCBEGINADDRS, which resets the **global uncommitted address-pool staging
area**, not active foreign rules. The advisory lock cannot exclude unrelated
root PF writers, and kernel tickets do not provide a global transaction lock.
Detected conflicts refuse the operation; coordinate exclusive PF writers in the
lab. The native classifier resolves reachable foreign anchors with bounded
depth and verifies their rule images and wildcard children. It accepts the
supported non-quick PASS and SCRUB patterns, including the observed Darwin PFM
forms. Unknown active translation/dummynet rules and PF rule changes fail
closed. Pre-existing connection states are checked independently.

The standalone check in `../../Scripts/check-system-pf-shim.c` has an explicit
real guest hook-roundtrip mode and a separately compiled pure policy-field test
mode. The unprivileged suite in `../../Scripts/check-system-components.sh` runs
the native foreign-rule field checks alongside the Swift component checks.

## Licensing boundary

`LICENSE` applies BSD-2-Clause only to newly authored wrapper/CLI/API/check and
original component documentation. Apple-derived ABI headers retain their
APSL-2.0/BSD notices and `APPLE_LICENSE`; they are not relicensed. No Mullvad GPL
implementation was copied into this wrapper. Process separation and these
notices are architectural/provenance facts, **not legal clearance**. Packaging,
project-wide notices, distribution compatibility and release approval still
require independent review.
