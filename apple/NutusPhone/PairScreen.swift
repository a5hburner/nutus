import AVFoundation
import SwiftUI

struct PairScreen: View {
    @EnvironmentObject private var store: PhoneStore
    var onFamilyOnly: (() -> Void)?
    @State private var pasted = ""
    @State private var showPaste = false
    @State private var cameraState: CameraState = .unknown

    enum CameraState { case unknown, ready, denied, unavailable }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text("Approve AI actions from your phone")
                        .font(.title2.bold())
                    Text("On your Mac, open Nutus in the menu bar and choose **Pair iPhone**. Then scan the code it shows.")
                        .foregroundStyle(.secondary)

                    scanner
                        .frame(height: 300)
                        .clipShape(RoundedRectangle(cornerRadius: 18))

                    if store.isPairing {
                        ProgressView("Pairing…").frame(maxWidth: .infinity)
                    }
                    if let error = store.pairingError {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(Brand.bad)
                    }

                    Button("Paste a pairing link instead") { showPaste = true }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity)

                    Text("Your phone and Mac need to be on the same Wi-Fi. The connection is encrypted and only works with the Mac you scanned.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    if let onFamilyOnly {
                        Button("I only want family checks") { onFamilyOnly() }
                            .frame(maxWidth: .infinity)
                    }

                    Button("Try a demo with sample data") { store.startDemo() }
                        .frame(maxWidth: .infinity)
                        .accessibilityHint("Shows Nutus with made-up approvals. Nothing is sent anywhere.")
                }
                .padding()
            }
            .navigationTitle("Nutus")
            .task { await checkCamera() }
            .alert("Paste pairing link", isPresented: $showPaste) {
                TextField("nutus://pair?…", text: $pasted)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Pair") { Task { await store.pair(with: pasted) } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("On the Mac, choose Copy pairing link in the Pair window.")
            }
        }
    }

    @ViewBuilder private var scanner: some View {
        switch cameraState {
        case .ready:
            QRScannerView { code in
                guard !store.isPairing else { return }
                Task { await store.pair(with: code) }
            }
        case .denied:
            placeholder("Camera access is off. Turn it on in Settings › Nutus, or paste the pairing link.")
        case .unavailable:
            placeholder("No camera here (for example, in the Simulator). Paste the pairing link instead.")
        case .unknown:
            placeholder("Starting camera…")
        }
    }

    private func placeholder(_ text: String) -> some View {
        ZStack {
            Color(.secondarySystemBackground)
            VStack(spacing: 10) {
                Image(systemName: "qrcode.viewfinder").font(.system(size: 48)).foregroundStyle(.secondary)
                Text(text).multilineTextAlignment(.center).foregroundStyle(.secondary).padding(.horizontal)
            }
        }
    }

    private func checkCamera() async {
        guard AVCaptureDevice.default(for: .video) != nil else {
            cameraState = .unavailable
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: cameraState = .ready
        case .notDetermined: cameraState = await AVCaptureDevice.requestAccess(for: .video) ? .ready : .denied
        default: cameraState = .denied
        }
    }
}

/// Live camera preview that reports the first QR code that is a Nutus pairing link.
struct QRScannerView: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.onCode = onCode
        return c
    }

    func updateUIViewController(_ controller: ScannerController, context: Context) {}

    final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onCode: ((String) -> Void)?
        private let session = AVCaptureSession()
        private var preview: AVCaptureVideoPreviewLayer?
        private var lastCode: String?

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input) else { return }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            view.layer.addSublayer(layer)
            preview = layer
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            preview?.frame = view.bounds
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            let s = session
            DispatchQueue.global(qos: .userInitiated).async { if !s.isRunning { s.startRunning() } }
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            let s = session
            DispatchQueue.global(qos: .userInitiated).async { if s.isRunning { s.stopRunning() } }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard let code = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue,
                  code.hasPrefix("nutus://pair"), code != lastCode else { return }
            lastCode = code
            onCode?(code)
        }
    }
}
