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
    let options = [
        kCGImageSourceCreateThumbnailFromImageAlways: true,
        kCGImageSourceThumbnailMaxPixelSize: pixels
    ] as CFDictionary
    guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options),
          image.width == pixels, image.height == pixels else {
        throw IconError("Expected a square icon source of at least \(pixels) pixels for \(url.lastPathComponent)")
    }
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
