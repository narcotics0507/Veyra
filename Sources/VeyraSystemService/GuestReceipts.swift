import Foundation
import Darwin
import CSystemTun
import os

struct OwnedRoute: Codable, Sendable, Equatable {
    enum Kind: String, Codable { case physicalHost, physicalScoped, capture }
    enum Phase: String, Codable { case addIntent, installed, deleteIntent, removed, uncertain }
    let kind: Kind
    let family: Int32
    let destination: String
    let prefix: UInt32
    let interfaceIndex: UInt32
    let gatewayFamily: Int32
    let gateway: String
    var flags: UInt32?
    var plannedFlags: UInt32?
    var phase: Phase

    init(kind: Kind, family: Int32 = AF_INET, destination: String, prefix: UInt32, interfaceIndex: UInt32, gatewayFamily: Int32, gateway: String) {
        self.kind = kind; self.family = family; self.destination = destination; self.prefix = prefix
        self.interfaceIndex = interfaceIndex; self.gatewayFamily = gatewayFamily; self.gateway = gateway
        flags = nil; plannedFlags = nil; phase = .addIntent
    }
    func matches(_ identity: veyratun_route_identity, includeFlags: Bool) -> Bool {
        family == identity.family && prefix == identity.prefix_length && interfaceIndex == identity.interface_index &&
        gatewayFamily == identity.gateway_family && destination == Self.text(identity.destination) &&
        gateway == Self.text(identity.gateway) && (!includeFlags || flags == identity.flags)
    }
    static func text<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) }
    }
    func snapshot() throws -> veyratun_route_identity? {
        try GuestAuthority.require()
        var identity = veyratun_route_identity()
        let scope = kind == .physicalScoped || ((flags ?? 0) & UInt32(RTF_IFSCOPE)) != 0 ? interfaceIndex : 0
        let result = destination.withCString { veyratun_route_snapshot_exact(family, $0, UInt8(prefix), scope, &identity) }
        if result == ENOENT { return nil }
        guard result == 0 else { throw ServiceFailure.routeUncertain }
        return identity
    }
}

struct GuestDataPlaneRecord: Codable, Sendable {
    enum Phase: String, Codable { case preparing, locked, configuring, starting, active, stopping, retained, restored, unlocked, recoveryRequired }
    let schemaVersion: Int
    let labID: String
    let generationID: UUID
    let routeReceiptID: UUID
    let bootSessionID: UUID
    let mtu: Int
    var phase: Phase
    var pfOwnershipID: UUID?
    var tunName: String?
    var tunInterfaceIndex: UInt32?
    var engineUID: UInt32
    var engineGID: UInt32
    var mihomoPID: Int32?
    var coreDNSPID: Int32?
    var launchReceipts: [EngineLaunchReceipt]
    var processReceipts: [EngineProcessReceipt]
    var dnsReceiptID: UUID?
    var routes: [OwnedRoute]
    var generation: UUID?
    var allChildrenReaped: Bool
    var restorationVerified: Bool
    var firewallUnlocked: Bool

    init(generationID: UUID, identity: EngineIdentity, mtu: Int, bootSessionID: UUID) {
        schemaVersion = 1; labID = "VeyraLab-34qbp4i8"; self.generationID = generationID; routeReceiptID = UUID()
        self.mtu = mtu; self.bootSessionID = bootSessionID; phase = .preparing
        engineUID = identity.uid; engineGID = identity.gid; routes = []; launchReceipts = []; processReceipts = []
        allChildrenReaped = true; restorationVerified = false; firewallUnlocked = false
    }
    static func load() throws -> Self? {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base); defer { close(directory) }
        guard let data = try RootFiles.readOptional(directory, "data-plane.json", maximum: 262_144) else { return nil }
        let record: Self = try StrictJSON.decode(data)
        guard record.schemaVersion == 1, record.labID == "VeyraLab-34qbp4i8",
              (200...499).contains(record.engineUID), record.engineUID == record.engineGID,
              record.routes.count <= 80, (1280...1500).contains(record.mtu),
              record.launchReceipts.count <= 2, record.processReceipts.count <= 2 else { throw ServiceFailure.recoveryRequired }
        let launchIDs = Set(record.launchReceipts.map(\.uniqueID))
        guard launchIDs.count == record.launchReceipts.count,
              record.processReceipts.allSatisfy({ launchIDs.contains($0.uniqueID) && $0.uid == record.engineUID && $0.gid == record.engineGID }),
              record.launchReceipts.allSatisfy({ $0.uid == record.engineUID && $0.gid == record.engineGID }) else { throw ServiceFailure.recoveryRequired }
        for receipt in record.launchReceipts { _ = try receipt.native() }
        for receipt in record.processReceipts { _ = try receipt.native() }
        for route in record.routes {
            guard [AF_INET, AF_INET6].contains(route.family), route.interfaceIndex > 0,
                  route.prefix > 0, route.prefix <= (route.family == AF_INET ? 32 : 128),
                  (route.kind == .capture && route.gatewayFamily == AF_LINK && route.gateway.isEmpty) ||
                  (route.kind == .physicalScoped && (route.plannedFlags ?? 0) & UInt32(RTF_IFSCOPE) != 0 &&
                   (route.gatewayFamily == AF_LINK && route.gateway.isEmpty ||
                    route.prefix == 1 && route.gatewayFamily == route.family && !route.gateway.isEmpty)) ||
                  (route.kind == .physicalHost && route.family == AF_INET && route.prefix == 32 &&
                   (route.gatewayFamily == AF_INET || route.gatewayFamily == AF_LINK && route.gateway.isEmpty) && route.plannedFlags != nil) else { throw ServiceFailure.recoveryRequired }
            var bytes = in6_addr()
            guard route.destination.withCString({ inet_pton(route.family, $0, &bytes) }) == 1 else { throw ServiceFailure.recoveryRequired }
        }
        return record
    }
    func save() throws {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base); defer { close(directory) }
        try RootFiles.replace(self, directory: directory, name: "data-plane.json")
    }
}

/// Route additions are write-ahead and never replace foreign routes. Failed/timeout ACKs stay uncertain;
/// a same-looking post-failure route is NEVER adopted as successfully owned. No unscoped escape pins are created.
enum GuestRoutes {
    static func physicalDefault(plan: TrustedGuestPlan) throws -> veyratun_route_identity {
        try GuestAuthority.require()
        var identity = veyratun_route_identity()
        guard veyratun_physical_default(AF_INET, &identity) == 0,
              identity.interface_index == if_nametoindex(plan.physicalInterface),
              OwnedRoute.text(identity.gateway) == plan.physicalGatewayIPv4 else { throw ServiceFailure.backendProofUnavailable }
        return identity
    }
    static func preflight(plan: TrustedGuestPlan, capture: [GuestCaptureNetwork]) throws -> [OwnedRoute] {
        let physical = try physicalDefault(plan: plan)
        var physicalIPv6 = veyratun_route_identity()
        let ipv6Found = veyratun_physical_default(AF_INET6, &physicalIPv6) == 0 &&
            physicalIPv6.interface_index == physical.interface_index
        var scoped: [OwnedRoute] = []
        for network in capture {
            let route = OwnedRoute(kind: .capture, family: network.family, destination: network.destination, prefix: UInt32(network.prefix),
                                   interfaceIndex: physical.interface_index, gatewayFamily: AF_LINK, gateway: "")
            guard try route.snapshot() == nil else { throw ServiceFailure.routeUncertain }
            if network.prefix == 1, network.family == AF_INET6, !ipv6Found { continue }
            let gateway = network.prefix != 1 ? "" :
                OwnedRoute.text(network.family == AF_INET ? physical.gateway : physicalIPv6.gateway)
            var expected = veyratun_route_identity()
            let result = network.destination.withCString { destination in
                gateway.withCString { literalGateway in
                    veyratun_scoped_egress_plan(network.family, destination, network.prefix,
                                               physical.interface_index, literalGateway, &expected)
                }
            }
            guard result == 0 else {
                Logger(subsystem: "org.networkclient.system", category: "physical-capture")
                    .error("Scoped route planning failed for address family \(network.family) prefix \(network.prefix): errno \(result)")
                throw ServiceFailure.routeUncertain
            }
            var egress = OwnedRoute(kind: .physicalScoped, family: network.family, destination: network.destination,
                                    prefix: UInt32(network.prefix), interfaceIndex: physical.interface_index,
                                    gatewayFamily: expected.gateway_family, gateway: gateway)
            egress.plannedFlags = expected.flags
            if var existing = try egress.snapshot() {
                // A matching system route can be used. Only routes we insert
                // are journaled and removed on rollback.
                guard veyratun_route_matches_plan(&expected, &existing) == 0 else { throw ServiceFailure.routeUncertain }
            } else {
                scoped.append(egress)
            }
        }
        return scoped
    }
    static func addScoped(_ planned: OwnedRoute, record: inout GuestDataPlaneRecord) throws {
        var route = planned
        guard route.kind == .physicalScoped, let flags = route.plannedFlags,
              try route.snapshot() == nil else { throw ServiceFailure.routeUncertain }
        var expected = veyratun_route_identity()
        let planStatus = route.destination.withCString { destination in
            route.gateway.withCString { gateway in
                veyratun_scoped_egress_plan(route.family, destination, UInt8(route.prefix), route.interfaceIndex, gateway, &expected)
            }
        }
        guard planStatus == 0, route.matches(expected, includeFlags: false), expected.flags == flags else {
            throw ServiceFailure.routeUncertain
        }
        record.routes.append(route); try record.save()
        var installed = veyratun_route_identity()
        let result = veyratun_scoped_egress_add(&expected, &installed)
        if result == 0, route.matches(installed, includeFlags: false) {
            route.flags = installed.flags; route.phase = .installed
            record.routes[record.routes.count - 1] = route; try record.save(); return
        }
        Logger(subsystem: "org.networkclient.system", category: "physical-capture")
            .error("Scoped route insertion or readback failed for address family \(route.family) prefix \(route.prefix): errno \(result)")
        // The native adapter returns this readback only after a successful add ACK.
        // Retain its exact flags so failed policy validation can still remove the added route.
        if result == ESTALE, route.matches(installed, includeFlags: false) {
            route.flags = installed.flags
            route.phase = .installed
        } else {
            route.phase = result == EEXIST ? .removed : .uncertain
        }
        record.routes[record.routes.count - 1] = route
        record.phase = .recoveryRequired; try record.save(); throw ServiceFailure.routeUncertain
    }
    static func addCapture(_ network: GuestCaptureNetwork, tun: Int32, record: inout GuestDataPlaneRecord) throws {
        guard let index = record.tunInterfaceIndex else { throw ServiceFailure.recoveryRequired }
        var route = OwnedRoute(kind: .capture, family: network.family, destination: network.destination,
                               prefix: UInt32(network.prefix), interfaceIndex: index, gatewayFamily: AF_LINK, gateway: "")
        guard try route.snapshot() == nil else { throw ServiceFailure.routeUncertain }
        record.routes.append(route); try record.save()
        try GuestAuthority.require()
        let result = network.destination.withCString { veyratun_route_change(tun, network.family, $0, network.prefix, 1) }
        if result == 0, let snapshot = try route.snapshot(), route.matches(snapshot, includeFlags: false) {
            route.flags = snapshot.flags; route.phase = .installed
            record.routes[record.routes.count - 1] = route; try record.save(); return
        }
        route.phase = result == EEXIST ? .removed : .uncertain
        record.routes[record.routes.count - 1] = route
        record.phase = .recoveryRequired; try record.save(); throw ServiceFailure.routeUncertain
    }
    static func restore(record: inout GuestDataPlaneRecord) throws {
        if record.bootSessionID != (try GuestAuthority.bootSessionID()) {
            // Kernel routes never survive reboot. A same-looking route in the NEW boot is foreign;
            // do not delete/adopt it by recycled ifindex/gateway/flags from an old receipt.
            for index in record.routes.indices { record.routes[index].phase = .removed }
            try record.save(); return
        }
        for index in record.routes.indices.reversed() {
            var route = record.routes[index]
            if route.phase == .removed { continue }
            guard let snapshot = try route.snapshot() else {
                route.phase = .removed; record.routes[index] = route; try record.save(); continue
            }
            // An add intent without durable flags is not ownership evidence, even when superficially matching.
            guard route.flags != nil, route.matches(snapshot, includeFlags: true) else { throw ServiceFailure.routeUncertain }
            route.phase = .deleteIntent; record.routes[index] = route; try record.save()
            var expected = snapshot
            try GuestAuthority.require()
            let result = veyratun_route_delete_owned(&expected)
            // Timeout can mean mutation happened. Only a fresh absence proof permits completion.
            guard try route.snapshot() == nil else { throw ServiceFailure.routeUncertain }
            guard result == 0 || result == ETIMEDOUT || result == ESRCH || result == ENOENT else { throw ServiceFailure.routeUncertain }
            route.phase = .removed; record.routes[index] = route; try record.save()
        }
    }
}
