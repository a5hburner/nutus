import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Rules and limits: what needs your OK, spending caps, and your own rules.
struct RulesView: View {
    @EnvironmentObject private var engine: Engine
    @State private var categories: [String: String] = [:]
    @State private var limits: [SpendingLimit] = []
    @State private var failClosed = true
    @State private var checkNewStores = true
    @State private var loaded = false
    @State private var saving = false
    @State private var message: String?
    @State private var newRule = PolicyRule(decision: "allow")

    private let kinds: [(String, String)] = [
        ("money", "Spend or move money"), ("message", "Send something to other people"), ("destructive", "Delete or undo something"),
        ("execute", "Run commands or code"), ("secrets", "Open files with keys or passwords"), ("changed-tool", "Use a tool that changed"),
        ("leak", "Send a password, key or card number"), ("write", "Change something"), ("read", "Read information"), ("unknown", "Anything else"),
    ]

    var body: some View {
        Form {
            Section("When an AI tries to…") {
                ForEach(kinds, id: \.0) { key, label in
                    Picker(label, selection: binding(key)) {
                        Text("Allow").tag("allow")
                        Text("Ask me").tag("ask")
                        Text("Block").tag("deny")
                    }
                }
                Toggle("If Nutus can't reach me, block the action", isOn: $failClosed)
                Toggle("Ask before an AI pays a brand-new store website", isOn: $checkNewStores)
                    .help("Looks up only the store's domain name in public registry records to see how old the website is.")
            }

            Section {
                ForEach(limits.indices, id: \.self) { i in limitRow(i) }
                Button("Add a spending limit") { limits.append(SpendingLimit(perDay: 100)) }
            } header: {
                Text("Spending limits")
            } footer: {
                Text("Money actions over a limit need your OK (or are blocked), even when you've allowed them. Leave the tool server empty to cover all of them.")
            }

            HStack {
                Spacer()
                if let message { Text(message).foregroundStyle(.secondary) }
                Button("Save") { Task { await save() } }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                    .disabled(saving || !loaded)
            }

            Section("Your rules (checked first, top to bottom)") {
                let rules = engine.state?.policy?.rules ?? []
                if rules.isEmpty { Text("No rules yet.").foregroundStyle(.secondary) }
                ForEach(Array(rules.enumerated()), id: \.offset) { index, rule in
                    HStack {
                        Pill(text: decisionLabel(rule.decision), tone: rule.decision == "allow" ? .good : rule.decision == "deny" ? .bad : .warn)
                        VStack(alignment: .leading) {
                            Text(rule.summary)
                            if let note = rule.note, !note.isEmpty { Text(note).font(.caption).foregroundStyle(.secondary) }
                        }
                        Spacer()
                        Button("Remove") { Task { try? await engine.api?.deleteRule(at: index); await engine.refresh() } }
                    }
                }
            }

            Section("Add a rule") {
                TextField("Tool server (e.g. gmail, or * for any)", text: optional(\.server))
                TextField("Action (e.g. send_*, or * for any)", text: optional(\.tool))
                TextField("Only when details contain (optional, e.g. @mycompany\\.com)", text: optional(\.argsMatch))
                Picker("Then", selection: $newRule.decision) {
                    Text("Always allow").tag("allow")
                    Text("Always ask me").tag("ask")
                    Text("Always block").tag("deny")
                }
                TextField("Note (optional)", text: optional(\.note))
                Button("Add rule") {
                    Task {
                        do {
                            try await engine.api?.addRule(newRule)
                            newRule = PolicyRule(decision: "allow")
                            message = "Rule added."
                            await engine.refresh()
                        } catch {
                            message = error.localizedDescription
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 620, height: 720)
        .task { load() }
    }

    private func limitRow(_ i: Int) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                TextField("Tool server (empty = all)", text: Binding(get: { limits[i].server ?? "" }, set: { limits[i].server = $0.isEmpty ? nil : $0 }))
                Button(role: .destructive) { limits.remove(at: i) } label: { Image(systemName: "trash") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove this limit")
            }
            HStack {
                TextField("Per payment $", value: Binding(get: { limits[i].perAction }, set: { limits[i].perAction = $0 }), format: .number)
                TextField("Per day $", value: Binding(get: { limits[i].perDay }, set: { limits[i].perDay = $0 }), format: .number)
                Picker("Over the limit", selection: Binding(get: { limits[i].overLimit ?? "ask" }, set: { limits[i].overLimit = $0 })) {
                    Text("Ask me").tag("ask")
                    Text("Block").tag("deny")
                }
                .fixedSize()
            }
            HStack {
                Toggle("Amounts are in cents (e.g. Stripe)", isOn: Binding(get: { limits[i].amountInCents ?? false }, set: { limits[i].amountInCents = $0 }))
                Spacer()
                if let spent = limits[i].spentToday {
                    Text("Spent today: \(spent, format: .currency(code: "USD"))").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func binding(_ key: String) -> Binding<String> {
        Binding(get: { categories[key] ?? "ask" }, set: { categories[key] = $0 })
    }

    private func optional(_ keyPath: WritableKeyPath<PolicyRule, String?>) -> Binding<String> {
        Binding(get: { newRule[keyPath: keyPath] ?? "" }, set: { newRule[keyPath: keyPath] = $0.isEmpty ? nil : $0 })
    }

    private func decisionLabel(_ d: String) -> String {
        d == "allow" ? "Always allow" : d == "deny" ? "Always block" : "Always ask"
    }

    private func load() {
        guard let policy = engine.state?.policy else { return }
        categories = policy.categories
        limits = policy.spendingLimits
        failClosed = policy.failClosed
        checkNewStores = policy.checkNewStores ?? true
        loaded = true
    }

    private func save() async {
        saving = true
        defer { saving = false }
        let valid = limits.filter { $0.perAction != nil || $0.perDay != nil }
        do {
            try await engine.api?.saveSettings(categories: categories, limits: valid, failClosed: failClosed, checkNewStores: checkNewStores)
            message = "Saved."
            await engine.refresh()
        } catch {
            message = error.localizedDescription
        }
    }
}

/// Saves the activity log where the person chooses.
@MainActor
enum ActivityExport {
    static func run(engine: Engine) {
        let panel = NSSavePanel()
        panel.title = "Export Nutus activity"
        panel.nameFieldStringValue = "Nutus activity \(Date().formatted(.iso8601.year().month().day())).csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        guard panel.runModal() == .OK, let url = panel.url, let api = engine.api else { return }
        Task {
            if let data = try? await api.export(days: 90, json: false) {
                try? data.write(to: url, options: .atomic)
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
        }
    }
}
