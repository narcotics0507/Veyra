# System-only CoreDNS egress adapter

This separate Darwin/arm64 variant binds **outbound forward sockets**, not listeners, to the physical interface selected by Veyra's root service. It needs no physical `/32` DNS escape route. It never changes system DNS, routes, TUN, PF, or interface configuration. The upstream prebuilt CoreDNS v1.15.0 used for local mode is not overwritten or modified.

## Exact source and patch

`UpstreamPin.json` pins the existing v1.15.0 source archive and matches its entry in `.build/engine-sources/SourceRecords.json`. Its archive SHA-256 is `2c938eb4f162a36a29a0e8b63f01afa624ede07b19428fd720bed056a18c564b`. This is the project's previously observed archive hash, **not** an independently authenticated upstream signature. The pinned `go.mod`, `go.sum`, and Apache-2.0 `LICENSE` hashes are checked before and after the build. No dependency version or checksum is changed.

The single documented patch, `coredns-v1.15.0-system-egress.patch`, makes these changes only in the isolated extracted source:

- `plugin/pkg/proxy/connect.go`: wrap the existing `recvErr` `net.Dialer.Control` in `Transport.dial`. All ordinary UDP/TCP and TLS (DoT) upstream connections, including cache-miss reconnects, use this dialer. Cached connections retain the binding they received before connect.
- `plugin/pkg/proxy/health.go`: apply the same wrapper to the initial DNS/DoT health-check dialer and its nil-dialer fallback. Transport/local-address changes preserve the wrapper.
- Add the small Darwin-only `plugin/pkg/veyraegress` package. The inherited control runs first; binding runs last. Both inherited and binding errors are fatal to the dial.
- `plugin/forward/setup.go`: reject nonnumeric upstreams, resolver-file inputs, IPv6 zone/suffix syntax, DoH, and DoQ **before** upstream expansion can resolve anything. This matches the existing compiler's numeric DNS/DoT subset and prevents unbound bootstrap paths. TLS authentication and server-name handling remain upstream code.
- `coredns.go`: enforce the dedicated-service identity and interface selection before `coremain.Run`, except for the static capability probe below.
- `core/plugin/zplugin.go` and `core/dnsserver/zdirectives.go`: reduce explicit imports and allow only the `bind`, `errors`, `rewrite`, `cache`, `template`, and `forward` directives, covering the existing compiler output in unchanged upstream relative order. The directive allowlist is necessary because `forward` transitively imports/registers `dnstap`; that registration must not make its unrelated outbound path configurable. Cloud/discovery/remote-control directives are unavailable. No upstream generator or archive script is executed.

The public APIs used are:

```go
net.Dialer.Control func(network, address string, c syscall.RawConn) error
syscall.RawConn.Control(func(fd uintptr)) error
syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifIndex)
syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, ifIndex)
```

Go passes the concrete `udp4`, `udp6`, `tcp4`, or `tcp6` network to the control after socket creation and before connect, including TLS's underlying TCP dial. Unsupported families, missing selection, vanished/reindexed/down interfaces, raw-control errors, and `setsockopt` errors fail closed. No `ControlContext` replaces/suppresses the composed `Control`. No socket interposition, DYLD hook, private API, certificate bypass, or listener binding is used.

## Root-service integration contract

The output basename is **`coredns-system`**. A root installer must stage it into the fixed **`coredns` system-service role** only; do not replace `.build/engines/.../coredns`, existing app helpers, or the local/release payload in this build step.

The root launcher must validate the `_veyra_engine` Directory Services account (name, non-login shell, home, primary and supplementary groups), clear its environment, discover/validate the active physical interface itself, and drop privileges before exec. Product startup requires real/effective UID and GID all equal in **200...499**, and supplementary groups either empty or containing only that primary GID. Root and normal login users are rejected. CGO-disabled Go does not claim to validate the Darwin Directory Services account name; that is the root launcher's mandatory job.

Pass exactly the fixed environment key `VEYRA_EGRESS_INTERFACE=enN`, where `N` is a canonical nonnegative decimal integer. Whitespace, alternate names (`lo0`, `utunN`, etc.), leading-zero indices, and absent values are rejected. The kernel's `net.InterfaceByName` must confirm a positive index, matching name, up flag, and non-loopback interface. Selection is snapshotted once; there is no live mutation, user-controlled IPC field, command-line override, or fallback to an unbound dial. Restart the worker under the root service when the physical interface changes.

Before accepting a staged executable the installer/service must invoke this **exact standalone, no-network** probe:

```sh
coredns-system --veyra-system-capabilities
```

It emits bounded static JSON before identity/environment startup checks:

```json
{"schema":1,"adapter":"veyra-system-dns","upstream":"coredns","upstreamVersion":"1.15.0","socketBinding":"darwin-bound-if","transports":["udp","tcp","tls"],"interfaceEnvironment":"VEYRA_EGRESS_INTERFACE","numericUpstreamsOnly":true,"dedicatedServiceAccount":true}
```

The raw upstream binary is not compatible with this capability contract merely because an environment variable is set. Check expected fields, normal exit, bounded output, and installer-recorded binary hash. The probe deliberately does not prove root ownership, physical routing, PF correctness, or account validity.

## Reproducible isolated build

Coordinate the heavy-build slot first, then run from any directory:

```sh
/absolute/path/to/NetworkClient/EngineAdapters/SystemDNS/build-system-dns.sh
```

The default toolchain is the installed Go 1.26.5 at `/opt/homebrew/Cellar/go/1.26.5/libexec`; `--goroot` may name another installation of that **exact** version. No Go toolchain is downloaded. Source extraction, build products, Go module/build caches, and temporary files stay in the ignored `.build/SystemDNS-lab` directory by default. Set `VEYRA_DNS_LAB_DIR` to use a separate lab volume. The checked-in patch records the source changes.

The builder rejects archive traversal/special files, omits only the three already-recorded documentation symlinks, verifies the archive and manifests, and applies the patch without offsets or fuzz. It runs with `CGO_ENABLED=0`, `GOMAXPROCS=2`, `-p=1`, `-mod=readonly`, explicit `GOMODCACHE`, `GOCACHE`, `GOTMPDIR`, `GOPATH`, and `TMPDIR`, `GOTOOLCHAIN=local`, `GOWORK=off`, and a clean Go environment. Modules are fetched via `proxy.golang.org` with `sum.golang.org`; `go mod verify` checks downloaded modules afterward. There is no unchecked `direct` fallback or dependency update.

Product compilation excludes the fixture build tag and uses `-trimpath -buildvcs=false -ldflags=-buildid=`. Two product invocations must produce byte-identical SHA-256 hashes. Each run records `provenance.json`, `build-info.txt`, patch/test/build/verification logs, capability output in provenance, and the actual binary hash. It also emits the fixed installer-sidecar basename `system-dns-provenance.json` with exactly these fields: `schemaVersion` (1), `upstreamVersion` (`1.15.0`), `upstreamSourceSHA256`, `adapterPatchSHA256`, `systemBinarySHA256`, `goToolchain` (`go1.26.5`), and `socketBinding` (`darwin-bound-if`). Stage that sidecar with the separate binary; its digest fields are lowercase SHA-256 hex. It measures the shared tools budget before large work and after each phase, requires under 8 GiB shared lab-tools use and under 2 GiB adapter-owned use, and treats the separately coordinated Apple restore-image pool separately. It does not install, sign, start a production process, or mutate existing binaries.

## Tests and proof boundary

Only tests named `TestVeyra*` run, not upstream tests that may contact external DNS. Random 128-bit nonce fixtures bind solely to IPv4/IPv6 loopback, use ephemeral ports, and exercise the **actual patched upstream transport** for UDP, TCP, and verified DoT. They read back `IP_BOUND_IF`/`IPV6_BOUND_IF` from each real socket, verify cached reuse and expired-cache redial, exercise both health-check dialer constructions, and reject wrong TLS identity/untrusted TLS roots. Socket-binding permission errors fail tests rather than silently skip. Unit checks also cover strict production selection, dropped identity, numeric-only bootstrap rejection, inherited-control composition, and raw/socket-option error propagation.

The `veyra_egress_fixture` tag adds a loopback selector only for these source-package tests. It is absent from both production builds, and the builder checks the product symbol table for its absence. Production selection never accepts `lo0`. The only executable product invocations on the host are the static capability query and a current-ordinary-user startup-denial check; no host root worker or production listeners are started.

**Pending:** root-controlled guest proof must verify the actual validated/dropped `_veyra_engine` worker can bind the discovered physical interface, forward only authorized nonce fixtures, and coexist with TUN/PF with no unscoped DNS host routes. Unprivileged loopback tests do not prove that policy or replace guest acceptance testing.

## Licensing

CoreDNS v1.15.0 and this adapter delta are Apache-2.0, not Mihomo's GPL license. The original upstream `LICENSE` is preserved and checksum-verified in every source extraction; its project copy is `LicenseTexts/coredns-v1.15.0/LICENSE`. Transitive packages keep their own licenses and notices; this variant does not relicense them. Build provenance/module metadata is evidence of the exact inputs, not a blanket claim that every dependency uses Apache-2.0 or that a standalone binary alone satisfies all distribution obligations. Packaging must include the existing upstream/source/dependency license materials and this patch.
