import SwiftUI

/// Shows exactly what "protect" would change, and applies it only when asked.
struct ProtectView: View {
    @EnvironmentObject private var engine: Engine
    @State private var plan = ""
    @State private var result = ""
    @State private var busy = false
    @State private var canApply = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Route AI apps through Nutus").font(.title2.bold())
            Text("Nutus changes each AI app's tool settings so its tools start through Nutus, which can then pause risky actions. Every file is backed up first, and you can undo it.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            ScrollView {
                Text(result.isEmpty ? (plan.isEmpty ? "Checking your AI apps…" : plan) : result)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(10)
            }
            .frame(height: 260)
            .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))

            HStack {
                Button("Apply changes") { Task { await apply(["protect", "--apply"]) } }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                    .disabled(busy || !canApply)
                Button("Undo protection") { Task { await apply(["unprotect", "--apply"]) } }
                    .disabled(busy)
                Spacer()
                Button("Add to Claude Code") { Task { await apply(["install-hook", "claude-code", "--apply"]) } }
                    .disabled(busy)
                    .help("Adds Nutus's check before Claude Code runs risky commands")
            }
            Text("Restart your AI apps after applying so they pick up the change.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 640)
        .task { await loadPlan() }
    }

    private func loadPlan() async {
        busy = true
        let r = await engine.runCommand(["protect"])
        plan = r.output
        canApply = r.ok && r.output.contains("--apply")
        busy = false
    }

    private func apply(_ args: [String]) async {
        busy = true
        let r = await engine.runCommand(args)
        result = r.output
        busy = false
        canApply = false
        engine.rescan()
    }
}
