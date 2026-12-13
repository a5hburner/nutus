import AppKit
import CoreImage.CIFilterBuiltins
import SwiftUI

enum QRCode {
    static func image(for text: String, size: CGFloat = 240) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scale = size / output.extent.width
        let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return NSImage(cgImage: cg, size: NSSize(width: size, height: size))
    }
}

struct PairView: View {
    @EnvironmentObject private var engine: Engine
    @State private var pairing: PairingInfo?
    @State private var devices: [PairedDevice] = []
    @State private var error: String?
    @State private var now = Date()
    @State private var loadedOnce = false
    private let tick = Timer.publish(every: 2, on: .main, in: .common).autoconnect()

    private var expiresAt: Date? { pairing.flatMap { Wording.parseDate($0.expiresAt) } }
    private var expired: Bool { expiresAt.map { $0 < now } ?? true }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Approve from your iPhone").font(.title2.bold())
            Text("Open Nutus on your iPhone and scan this code. The phone must be on the same Wi-Fi as this Mac.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(alignment: .top, spacing: 20) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12).fill(.white)
                    if let pairing, !expired, let img = QRCode.image(for: pairing.link) {
                        Image(nsImage: img).interpolation(.none).accessibilityLabel("Pairing QR code")
                    } else {
                        Button("Show a new code") { Task { await open() } }
                    }
                }
                .frame(width: 260, height: 260)

                VStack(alignment: .leading, spacing: 10) {
                    if let expiresAt, !expired {
                        Label {
                            Text("Code works once, until \(expiresAt.formatted(date: .omitted, time: .shortened))")
                        } icon: { Image(systemName: "clock") }
                        .font(.callout)
                        Button("Copy pairing link") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(pairing?.link ?? "", forType: .string)
                        }
                        .help("For the iPhone Simulator, or to paste into the phone instead of scanning")
                    }
                    if let error { Text(error).foregroundStyle(Brand.bad).fixedSize(horizontal: false, vertical: true) }
                    Spacer(minLength: 0)
                    Text("Paired phones").font(.headline)
                    if devices.isEmpty {
                        Text("None yet.").foregroundStyle(.secondary)
                    }
                    ForEach(devices) { d in
                        HStack {
                            Image(systemName: "iphone")
                            VStack(alignment: .leading) {
                                Text(d.name)
                                if let seen = d.lastSeen.flatMap(Wording.parseDate) {
                                    Text("Last seen \(seen.formatted(.relative(presentation: .named)))").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button("Remove") { Task { try? await engine.api?.removeDevice(d.id); await loadDevices() } }
                        }
                    }
                }
                .frame(width: 280)
            }
        }
        .padding(24)
        .task { await open() }
        .onReceive(tick) { date in
            now = date
            Task { await loadDevices() }
        }
    }

    private func open() async {
        guard let api = engine.api else {
            error = "Nutus is still starting."
            return
        }
        do {
            pairing = try await api.openPairing()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
        await loadDevices()
    }

    private func loadDevices() async {
        guard let latest = try? await engine.api?.devices() else { return }
        let before = Set(devices.map(\.id))
        devices = latest
        // A new phone appeared: the one-time code is used up, so stop showing it.
        if loadedOnce, !Set(latest.map(\.id)).subtracting(before).isEmpty { pairing = nil }
        loadedOnce = true
    }
}
