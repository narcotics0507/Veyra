import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

struct IconError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}

func readPNG(_ path: String) throws -> CGImageSource {
    guard let source = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil),
          CGImageSourceGetType(source) as String? == UTType.png.identifier else {
        throw IconError("Could not read PNG icon source: \(path)")
    }
    return source
}

func exportPNG(from source: CGImageSource, pixels: Int, to url: URL) throws {
    guard let artwork = CGImageSourceCreateImageAtIndex(source, 0, nil),
          artwork.width == artwork.height, artwork.width >= pixels else {
        throw IconError("Expected a square icon source of at least \(pixels) pixels for \(url.lastPathComponent)")
    }
    // The artwork already fills 90% of its canvas. Centre it at 8/9 scale
    // to give its visible tile the same 80% footprint at every iconset size.
    guard let canvas = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
                                 bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                 bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
        throw IconError("Could not allocate icon canvas")
    }
    let side = CGFloat(pixels)
    let canvasRect = CGRect(x: 0, y: 0, width: side, height: side)
    canvas.clear(canvasRect)
    canvas.interpolationQuality = .high
    canvas.draw(artwork, in: canvasRect.insetBy(dx: side / 18, dy: side / 18))
    guard let image = canvas.makeImage() else { throw IconError("Could not render icon") }
    guard let destination = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw IconError("Could not create \(url.path)")
    }
    CGImageDestinationAddImage(destination, image, nil)
    guard CGImageDestinationFinalize(destination) else {
        throw IconError("Could not write \(url.path)")
    }
}

func generateIcons() throws {
    let arguments = CommandLine.arguments
    guard (3...4).contains(arguments.count) else {
        throw IconError("Usage: swift Scripts/GenerateIcon.swift <app.png> <AppIcon.iconset> [small-icon.png]")
    }
    let app = try readPNG(arguments[1])
    let small = arguments.count == 4 ? try readPNG(arguments[3]) : app
    let directory = URL(fileURLWithPath: arguments[2], isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

    for points in [16, 32, 128, 256, 512] {
        let source = points <= 32 ? small : app
        let name = "icon_\(points)x\(points)"
        try exportPNG(from: source, pixels: points, to: directory.appendingPathComponent("\(name).png"))
        try exportPNG(from: source, pixels: points * 2, to: directory.appendingPathComponent("\(name)@2x.png"))
    }
}

do {
    try generateIcons()
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
