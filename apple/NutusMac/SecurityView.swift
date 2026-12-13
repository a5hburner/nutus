import AppKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

/// Add-ons, settings changes, AI purchases and the weekly summary, in one window.
struct SecurityView: View {
    enum Tab: Hashable { case addons, changes, purchases, week }

    @EnvironmentObject private var engine: Engine
    @State private var tab: Tab = .addons
    @State private var problem: String?

    private var watch: WatchState? { engine.state?.watch }

    var body: some View {
        VStack(spacing: 0) {
            TabView(selection: $tab) {
                AddonsTab(problem: $problem)
                    .tabItem { Text(label("Skills & plug-ins", watch?.flaggedAddons.count ?? 0)) }
                    .tag(Tab.addons)
                ChangesTab(problem: $problem)
                    .tabItem { Text(label("Settings changes", watch?.pendingChanges.count ?? 0)) }
                    .tag(Tab.changes)
                PurchasesTab(problem: $problem)
                    .tabItem { Text("AI purchases") }
                    .tag(Tab.purchases)
                WeekTab(problem: $problem)
                    .tabItem { Text("Your week") }
                    .tag(Tab.week)
            }
            .padding(12)
            if let problem {
                Text(problem)
                    .font(.callout)
                    .foregroundStyle(Brand.bad)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)
            }
        }
        .frame(width: 680, height: 560)
    }

    private func label(_ title: String, _ count: Int) -> String { count > 0 ? "\(title) (\(count))" : title }
}

// MARK: - Skills and plug-ins

private struct AddonsTab: View {
    @EnvironmentObject private var engine: Engine
    @Binding var problem: String?

    var body: some View {
        let addons = engine.state?.watch?.addons ?? []
        let quarantine = engine.state?.watch?.quarantine ?? []
        VStack(alignment: .leading, spacing: 10) {
            Text("Add-ons for AI apps are checked the moment they appear or change: hidden instructions, download-and-run code, password theft and copycat names.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if addons.isEmpty && quarantine.isEmpty {
                Empty(text: "No AI skills or plug-ins installed.")
            } else {
                List {
                    ForEach(addons) { a in
                        AddonRow(addon: a, onTrust: { act("trust", path: a.path) }, onQuarantine: { askQuarantine(a) })
                    }
                    ForEach(quarantine) { q in
                        HStack {
                            Pill(text: "Quarantined", tone: .bad)
                            Text(q.name).font(.headline)
                            Spacer()
                            Button("Put back") { act("restore", id: q.id) }
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button("Check now") { act("check") }
            }
        }
    }

    private func askQuarantine(_ a: Addon) {
        let alert = NSAlert()
        alert.messageText = "Move “\(a.name)” to quarantine?"
        alert.informativeText = "AI apps stop loading it. Its files move to Nutus's quarantine folder, and you can put it back at any time."
        alert.addButton(withTitle: "Quarantine")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn { act("quarantine", path: a.path) }
    }

    private func act(_ action: String, path: String? = nil, id: String? = nil) {
        Task {
            do {
                try await engine.api?.addon(action, path: path, id: id)
                problem = nil
            } catch {
                problem = error.localizedDescription
            }
            await engine.refresh()
        }
    }
}

private struct AddonRow: View {
    let addon: Addon
    let onTrust: () -> Void
    let onQuarantine: () -> Void

    private var flagged: Bool { addon.status == "flagged" }
    private var statusText: String {
        switch addon.status {
        case "flagged": return "Needs a look"
        case "trusted": return "Trusted"
        default: return "No problems"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Pill(text: statusText, tone: flagged ? .bad : .good)
                Text(addon.name).font(.headline)
                Text("\(addon.app) \(addon.kind)").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if flagged {
                    Button("Trust", action: onTrust)
                    Button("Quarantine…", role: .destructive, action: onQuarantine)
                }
            }
            ForEach(Array(addon.findings.prefix(4)), id: \.self) { f in
                Text("• " + f.message).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Text(addon.path).font(.caption2).foregroundStyle(.tertiary).textSelection(.enabled)
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Settings changes

private struct ChangesTab: View {
    @EnvironmentObject private var engine: Engine
    @Binding var problem: String?

    var body: some View {
        let changes = engine.state?.watch?.changes ?? []
        let pending = changes.filter { $0.status == "pending" }
        let past = changes.filter { $0.status != "pending" }.prefix(10)
        VStack(alignment: .leading, spacing: 10) {
            Text("Nutus watches AI apps' settings and tells you about changes you didn't make through Nutus, such as a new tool server or hook. Undo puts the last approved copy back; the changed file is saved in Nutus's backups first.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if changes.isEmpty {
                Empty(text: "No changes noticed.")
            } else {
                List {
                    if !pending.isEmpty {
                        Section("Waiting for you") {
                            ForEach(pending) { c in
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack {
                                        Pill(text: c.serious ? "Risky change" : "Change", tone: c.serious ? .bad : .good)
                                        Text(c.app).font(.headline)
                                        Spacer()
                                        Button("Keep it") { act(c, "keep") }
                                        Button("Undo…", role: .destructive) { undo(c) }
                                    }
                                    ForEach(c.summary, id: \.self) { Text("• \($0)").font(.callout) }
                                    Text(c.file).font(.caption2).foregroundStyle(.tertiary).textSelection(.enabled)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                    if !past.isEmpty {
                        Section("Earlier") {
                            ForEach(Array(past)) { c in
                                HStack(alignment: .firstTextBaseline) {
                                    Text(c.status == "undone" ? "Undone" : "Kept").font(.caption.weight(.semibold)).frame(width: 60, alignment: .leading)
                                    Text("\(c.app): \(c.summary.first ?? "")").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func undo(_ c: ConfigChange) {
        let alert = NSAlert()
        alert.messageText = "Undo this change to \(c.app)?"
        alert.informativeText = "Nutus puts back the last approved copy of \(c.file). The file as it is now is saved in Nutus's backups."
        alert.addButton(withTitle: "Undo change")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn { act(c, "undo") }
    }

    private func act(_ c: ConfigChange, _ action: String) {
        Task {
            do {
                try await engine.api?.configChange(c.id, action: action)
                problem = nil
            } catch {
                problem = error.localizedDescription
            }
            await engine.refresh()
        }
    }
}

// MARK: - AI purchases

private struct PurchasesTab: View {
    @EnvironmentObject private var engine: Engine
    @Binding var problem: String?

    var body: some View {
        let receipts = engine.state?.watch?.receipts ?? []
        VStack(alignment: .leading, spacing: 10) {
            Text("A receipt for every payment an AI made through Nutus: what was approved, by whom, how much and where. Keep them in case you need to dispute a charge. Payments to brand-new store websites always ask you first.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if receipts.isEmpty {
                Empty(text: "No AI purchases yet.")
            } else {
                Table(receipts) {
                    TableColumn("When") { r in Text(Wording.parseDate(r.ts)?.formatted(date: .abbreviated, time: .shortened) ?? r.ts) }
                    TableColumn("Amount") { r in Text(r.amountText).monospacedDigit() }
                    TableColumn("Store") { r in
                        VStack(alignment: .leading) {
                            Text(r.storeText)
                            if let age = r.storeAgeDays { Text("website \(age) days old").font(.caption2).foregroundStyle(age < 90 ? Brand.bad : .secondary) }
                        }
                    }
                    TableColumn("Approved by") { r in Text(r.approvedByText) }
                    TableColumn("AI tool") { r in Text("\(r.server) · \(r.tool)").foregroundStyle(.secondary) }
                }
            }
            HStack {
                Spacer()
                Button("Save receipts as CSV…") { save() }.disabled(receipts.isEmpty)
            }
        }
    }

    private func save() {
        let panel = NSSavePanel()
        panel.title = "Save AI purchase receipts"
        panel.nameFieldStringValue = "Nutus AI purchases \(Date().formatted(.iso8601.year().month().day())).csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        guard panel.runModal() == .OK, let url = panel.url, let api = engine.api else { return }
        Task {
            do {
                try await api.receiptsCSV().write(to: url, options: .atomic)
                NSWorkspace.shared.activateFileViewerSelecting([url])
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}

// MARK: - Your week and the scan report

private struct WeekTab: View {
    @EnvironmentObject private var engine: Engine
    @Binding var problem: String?
    @State private var summary: WeeklySummary?
    @State private var preparedFor = ""
    @State private var saving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("The last 7 days") {
                Text(summary?.text ?? "Loading…")
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                    .padding(6)
            }
            GroupBox("AI exposure scan") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("A one-page PDF listing the AI tools on this Mac, what each can reach, flagged add-ons and what to do next. Useful for an IT provider, an insurer or a client.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        TextField("Prepared for (optional)", text: $preparedFor).frame(maxWidth: 260)
                        Spacer()
                        Button(saving ? "Saving…" : "Save as PDF…") { savePDF() }.disabled(saving)
                    }
                }
                .padding(6)
            }
            Spacer()
        }
        .task { await load() }
    }

    private func load() async {
        summary = try? await engine.api?.summary(days: 7)
    }

    private func savePDF() {
        let panel = NSSavePanel()
        panel.title = "Save AI exposure scan"
        panel.nameFieldStringValue = "AI exposure scan \(Date().formatted(.iso8601.year().month().day())).pdf"
        panel.allowedContentTypes = [.pdf]
        guard panel.runModal() == .OK, let url = panel.url, let api = engine.api else { return }
        saving = true
        Task {
            defer { saving = false }
            do {
                let html = try await api.reportHTML(preparedFor: preparedFor)
                try await PDFMaker.write(html: html, to: url)
                problem = nil
                NSWorkspace.shared.activateFileViewerSelecting([url])
            } catch {
                problem = "Couldn't save the PDF: \(error.localizedDescription)"
            }
        }
    }
}

private struct Empty: View {
    let text: String
    var body: some View {
        Text(text).foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - HTML to paginated PDF

/// Renders HTML in an off-screen web view and prints it to a PDF file, page by page.
@MainActor
enum PDFMaker {
    static func write(html: String, to url: URL) async throws {
        let loader = Loader()
        let webView = try await loader.load(html)
        let info = NSPrintInfo()
        info.paperSize = NSSize(width: 612, height: 792) // US Letter, in points
        info.topMargin = 36; info.bottomMargin = 36; info.leftMargin = 36; info.rightMargin = 36
        info.horizontalPagination = .fit
        info.verticalPagination = .automatic
        info.jobDisposition = .save
        info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = url
        let op = webView.printOperation(with: info)
        op.showsPrintPanel = false
        op.showsProgressPanel = false
        op.view?.frame = NSRect(x: 0, y: 0, width: 540, height: 720)
        // An off-screen window gives the web view somewhere to lay out. WebKit prints
        // asynchronously, so the operation must run modally for the window, not with run().
        let window = NSWindow(contentRect: NSRect(x: -10000, y: -10000, width: 540, height: 720), styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = webView
        let finished = PrintDone()
        let ok: Bool = await withCheckedContinuation { cont in
            finished.continuation = cont
            op.runModal(for: window, delegate: finished, didRun: #selector(PrintDone.printOperationDidRun(_:success:contextInfo:)), contextInfo: nil)
        }
        window.contentView = nil
        guard ok, FileManager.default.fileExists(atPath: url.path) else { throw CocoaError(.fileWriteUnknown) }
        _ = loader
    }

    private final class PrintDone: NSObject {
        var continuation: CheckedContinuation<Bool, Never>?
        @objc func printOperationDidRun(_ op: NSPrintOperation, success: Bool, contextInfo: UnsafeMutableRawPointer?) {
            continuation?.resume(returning: success)
            continuation = nil
        }
    }

    private final class Loader: NSObject, WKNavigationDelegate {
        private var continuation: CheckedContinuation<WKWebView, Error>?
        private var webView: WKWebView?

        func load(_ html: String) async throws -> WKWebView {
            let config = WKWebViewConfiguration()
            config.defaultWebpagePreferences.allowsContentJavaScript = false
            let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 540, height: 720), configuration: config)
            view.navigationDelegate = self
            webView = view
            return try await withCheckedThrowingContinuation { cont in
                continuation = cont
                view.loadHTMLString(html, baseURL: nil)
            }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            continuation?.resume(returning: webView)
            continuation = nil
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            continuation?.resume(throwing: error)
            continuation = nil
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            continuation?.resume(throwing: error)
            continuation = nil
        }
    }
}
