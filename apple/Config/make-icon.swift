// Draws Nutus's app icon at 1024×1024: a white shield with a check mark on deep teal.
// Usage: swift make-icon.swift <output.png> [--mac]
// --mac draws the rounded-square plate with margins that macOS icons use; iOS icons are
// full-bleed squares (the system applies the rounded mask).
import AppKit
import CoreGraphics

let args = CommandLine.arguments
guard args.count >= 2 else { fatalError("usage: make-icon.swift <output.png> [--mac]") }
let output = args[1]
let mac = args.contains("--mac")
let size: CGFloat = 1024

let space = CGColorSpace(name: CGColorSpace.sRGB)!
guard let ctx = CGContext(data: nil, width: Int(size), height: Int(size), bitsPerComponent: 8, bytesPerRow: 0,
                          space: space, bitmapInfo: (mac ? CGImageAlphaInfo.premultipliedLast : CGImageAlphaInfo.noneSkipLast).rawValue) else { fatalError("no context") }

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor { CGColor(colorSpace: space, components: [r, g, b, a])! }

let teal = color(0.06, 0.43, 0.36)
let tealDeep = color(0.03, 0.31, 0.26)

// Background plate.
let plate: CGRect = mac ? CGRect(x: 100, y: 100, width: 824, height: 824) : CGRect(x: 0, y: 0, width: size, height: size)
ctx.saveGState()
if mac {
    let path = CGPath(roundedRect: plate, cornerWidth: 185, cornerHeight: 185, transform: nil)
    // Soft drop shadow, as macOS icons have.
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: color(0, 0, 0, 0.28))
    ctx.addPath(path)
    ctx.setFillColor(teal)
    ctx.fillPath()
    ctx.setShadow(offset: .zero, blur: 0, color: nil)
    ctx.addPath(path)
    ctx.clip()
}
// A gentle top-to-bottom shade gives depth without looking like a gradient wash.
let gradient = CGGradient(colorsSpace: space, colors: [teal, tealDeep] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(gradient, start: CGPoint(x: plate.midX, y: plate.maxY), end: CGPoint(x: plate.midX, y: plate.minY), options: [])
ctx.restoreGState()

// Shield, centred on the plate. Coordinates are in a 100-unit box, then scaled.
let s = plate.width / 100
let ox = plate.minX
let oy = plate.minY
func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: ox + x * s, y: oy + (100 - y) * s) } // y measured from the top

let shield = CGMutablePath()
shield.move(to: p(50, 16))
shield.addCurve(to: p(77, 26), control1: p(59, 22), control2: p(68, 25))
shield.addLine(to: p(77, 48))
shield.addCurve(to: p(50, 85), control1: p(77, 66), control2: p(66, 78))
shield.addCurve(to: p(23, 48), control1: p(34, 78), control2: p(23, 66))
shield.addLine(to: p(23, 26))
shield.addCurve(to: p(50, 16), control1: p(32, 25), control2: p(41, 22))
shield.closeSubpath()

ctx.addPath(shield)
ctx.setFillColor(color(1, 1, 1))
ctx.fillPath()

// Check mark, cut in teal.
let check = CGMutablePath()
check.move(to: p(37, 50))
check.addLine(to: p(46, 59))
check.addLine(to: p(64, 39))
ctx.addPath(check)
ctx.setStrokeColor(teal)
ctx.setLineWidth(7.5 * s)
ctx.setLineCap(.round)
ctx.setLineJoin(.round)
ctx.strokePath()

guard let image = ctx.makeImage() else { fatalError("no image") }
let rep = NSBitmapImageRep(cgImage: image)
// iOS rejects icons with transparency; the full-bleed iPhone icon has none.
guard let data = rep.representation(using: .png, properties: [:]) else { fatalError("no png") }
try! data.write(to: URL(fileURLWithPath: output))
print("wrote \(output)")
