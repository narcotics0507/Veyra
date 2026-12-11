import AppKit

@MainActor
enum VeyraIcons {
    private static let off = Bundle.main.object(forInfoDictionaryKey: "CFBundleIconFile")
        .flatMap { $0 as? String }
        .flatMap { Bundle.main.url(forResource: $0, withExtension: nil) }
        .flatMap(NSImage.init(contentsOf:))
    private static let on = Bundle.main.url(forResource: "VeyraProxyOn", withExtension: "icns")
        .flatMap(NSImage.init(contentsOf:))
    private static let menuOff = loadMenuArtwork(named: "VeyraMenuBarOff")
    private static let menuOn = loadMenuArtwork(named: "VeyraMenuBarOn")

    static func app(proxyEnabled: Bool) -> NSImage? { proxyEnabled ? (on ?? off) : off }
    static func menuBar(proxyEnabled: Bool) -> NSImage? { proxyEnabled ? menuOn : menuOff }

    private static func loadMenuArtwork(named name: String) -> NSImage? {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size)
        for suffix in ["", "@2x"] {
            guard let url = Bundle.main.url(forResource: name + suffix, withExtension: "png"),
                  let data = try? Data(contentsOf: url), let rep = NSBitmapImageRep(data: data) else { return nil }
            rep.size = size
            image.addRepresentation(rep)
        }
        image.isTemplate = false
        return image
    }
}
