import SwiftUI

struct MenuContent: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var settings: AppSettings
    @EnvironmentObject private var updater: Updater
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openURL) private var openURL

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            if let release = updater.available {
                HStack {
                    Label("Nutus \(release.version) is available", systemImage: "arrow.down.circle")
                    Spacer()
                    Button("Download") { updater.download() }
                }
                .padding(8)
                .background(Brand.goodSoft, in: RoundedRectangle(cornerRadius: 8))
            }
            if let note = settings.loginNote {
                Button(note) { settings.openLoginItemsSettings() }
                    .buttonStyle(.link)
                    .font(.caption)
            }

            switch engine.status {
            case .starting:
                ProgressView("Starting Nutus…").frame(maxWidth: .infinity)
            case .failed(let message):
                Text(message).foregroundStyle(Brand.bad).fixedSize(horizontal: false, vertical: true)
                Button("Try again") { Task { await engine.start() } }
            case .running:
                running
            }

            Divider()
            HStack {
                Button("Protect AI apps…") { open("protect") }
                Button("Rules & limits…") { open("rules") }
                Button("Pair iPhone…") { open("pair") }
                Spacer()
                Menu {
                    Button("Scan again") { engine.rescan() }
                    Button("Export activity…") { ActivityExport.run(engine: engine) }
                    Toggle("Start at login", isOn: Binding(get: { settings.startsAtLogin }, set: { settings.setStartsAtLogin($0) }))
                    Button("Check for updates") { Task { await updater.check(force: true) } }
                    if let message = updater.message { Text(message) }
                    Button("Open full dashboard") { openDashboard() }
                    Divider()
                    Button("Quit Nutus") { NSApp.terminate(nil) }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel("More")
            }
        }
        .padding(14)
        .frame(width: 460)
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Nutus").font(.title3.bold())
                Text("Risky AI actions wait here for your yes.").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let error = engine.lastError {
                Text(error).font(.caption).foregroundStyle(Brand.bad)
            }
        }
    }

    @ViewBuilder private var running: some View {
        let pending = engine.state?.pending ?? []
        let attention = engine.state?.watch?.attentionCount ?? 0
        if pending.isEmpty {
            Label("Nothing needs you right now.", systemImage: "checkmark.circle")
                .foregroundStyle(Brand.accent)
        } else {
            ScrollView {
                VStack(spacing: 10) {
                    ForEach(pending) { item in
                        ApprovalCard(item: item, compact: true) { decision, remember, minutes in
                            engine.decide(item.id, decision, remember: remember, forMinutes: minutes)
                        }
                    }
                }
            }
            .frame(maxHeight: 420)
        }

        Button { open("security") } label: {
            HStack {
                Image(systemName: attention > 0 ? "exclamationmark.shield" : "checkmark.shield")
                    .foregroundStyle(attention > 0 ? Brand.bad : Brand.accent)
                Text(attention > 0 ? "\(attention) add-on or settings change\(attention == 1 ? "" : "s") need\(attention == 1 ? "s" : "") a look" : "Add-ons, settings changes and AI purchases")
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(8)
        .background((attention > 0 ? Brand.bad : Brand.accent).opacity(0.08), in: RoundedRectangle(cornerRadius: 8))

        if let s = engine.state?.inventory.summary {
            HStack(spacing: 8) {
                stat(s.servers, "tools found")
                stat(s.unprotected, "not protected", alarm: s.unprotected > 0)
                stat(s.highRisk, "high risk", alarm: s.highRisk > 0)
            }
        }

        let recent = (engine.state?.activity ?? []).prefix(4)
        if !recent.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text("Recent").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(Array(recent)) { ActivityRow(entry: $0) }
            }
        }
    }

    private func stat(_ n: Int, _ label: String, alarm: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("\(n)").font(.title2.bold()).foregroundStyle(alarm ? Brand.bad : .primary)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private func open(_ id: String) {
        openWindow(id: id)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func openDashboard() {
        guard let api = engine.api, let url = URL(string: "http://127.0.0.1:\(api.port)/#token=\(api.token)") else { return }
        openURL(url)
    }
}
