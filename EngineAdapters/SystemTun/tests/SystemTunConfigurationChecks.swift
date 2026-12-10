import Foundation

@main
struct SystemTunConfigurationChecks {
    static func main() throws {
        let tun = SystemTunConfiguration(interfaceName: "utun42", ipv6Address: "fd7a:115c:a1e0::1/126")
        try tun.validate()
        let yaml = try tun.mihomoYAMLLines().joined(separator: "\n")
        precondition(yaml.contains("file-descriptor: 3"))
        precondition(yaml.contains("stack: gvisor"))
        precondition(yaml.contains("auto-route: false"))
        precondition(yaml.contains("auto-redirect: false"))
        precondition(yaml.contains("auto-detect-interface: false"))
        precondition(yaml.contains("dns-mode: disabled"))
        precondition(yaml.contains("tcp://any:53"))
        precondition(yaml.contains("fd7a:115c:a1e0::1/126"))
        let repeatedLines = try tun.mihomoYAMLLines()
        precondition(yaml == repeatedLines.joined(separator: "\n"))
        let json = try JSONSerialization.data(withJSONObject: tun.mihomoTunObject(), options: .sortedKeys)
        precondition(!json.isEmpty)
        let roundTrip = try JSONDecoder().decode(SystemTunConfiguration.self, from: JSONEncoder().encode(tun))
        precondition(roundTrip == tun)
        let invalid = [
            SystemTunConfiguration(interfaceName: "en0"),
            SystemTunConfiguration(interfaceName: "utun"),
            SystemTunConfiguration(interfaceName: "utun42\nallow-lan: true"),
            SystemTunConfiguration(interfaceName: "utun4294967296"),
            SystemTunConfiguration(interfaceName: "utun1", fileDescriptor: 0),
            SystemTunConfiguration(interfaceName: "utun1", fileDescriptor: 4),
            SystemTunConfiguration(interfaceName: "utun1", mtu: 0),
            SystemTunConfiguration(interfaceName: "utun1", mtu: 9001),
            SystemTunConfiguration(interfaceName: "utun1", ipv4Address: "198.18.0.1/32"),
            SystemTunConfiguration(interfaceName: "utun1", ipv4Address: "198.18.0.1\u{0}/30"),
            SystemTunConfiguration(interfaceName: "utun1", ipv4Address: "198.18.0.1/30\nfoo"),
            SystemTunConfiguration(interfaceName: "utun1", ipv4Address: "bad/30"),
            SystemTunConfiguration(interfaceName: "utun1", ipv6Address: "fe80::1%en0/64"),
            SystemTunConfiguration(interfaceName: "utun1", ipv6Address: "::1/129"),
            SystemTunConfiguration(interfaceName: "utun1", ipv6Address: "bad/64"),
        ]
        for candidate in invalid {
            do {
                try candidate.validate()
                fatalError("Invalid TUN configuration accepted")
            } catch is SystemTunConfiguration.ValidationError {
                // Expected, no runtime or network operation.
            }
        }
        print("PASS: typed TUN rendering, route-disable invariants, CIDR/name/FD validation; no networking activated.")
    }
}
