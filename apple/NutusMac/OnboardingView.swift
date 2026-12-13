import SwiftUI

/// First-run setup: what Nutus does, what it found, protect, pair a phone, start at login.
struct OnboardingView: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var settings: AppSettings
    @Environment(\.openWindow) private var openWindow
    @State private var step = 0
    @State private var loginOn = true

    private let titles = ["Welcome", "What's on this Mac", "Protect", "Your iPhone", "Finish"]

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 6) {
                ForEach(titles.indices, id: \.self) { i in
                    Capsule().fill(i <= step ? Brand.accent : Color.secondary.opacity(0.25)).frame(height: 4)
                }
            }
            .accessibilityElement()
            .accessibilityLabel("Step \(step + 1) of \(titles.count): \(titles[step])")

            Group {
                switch step {
                case 0: welcome
                case 1: found
                case 2: protect
                case 3: phone
                default: finish
                }
            }
            .frame(maxWidth: .infinity, minHeight: 230, alignment: .topLeading)

            HStack {
                if step > 0 { Button("Back") { step -= 1 } }
                Spacer()
                if step < titles.count - 1 {
                    Button(step == 0 ? "Get started" : "Next") { step += 1 }
                        .buttonStyle(.borderedProminent)
                        .tint(Brand.accent)
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button("Finish") {
                        settings.setStartsAtLogin(loginOn)
                        Notifier.shared.setUp()
                        settings.onboarded = true
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(24)
        .frame(width: 520)
    }

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Nutus keeps an eye on your AI").font(.largeTitle.bold())
            Text("AI apps can now send email, spend money, delete files and run commands for you. Nutus makes the risky ones wait for your yes, and keeps a plain record of what your AI did.")
                .fixedSize(horizontal: false, vertical: true)
            Label("Everything stays on this Mac.", systemImage: "lock.shield")
            Label("Nothing changes until you say so.", systemImage: "hand.raised")
        }
    }

    @ViewBuilder private var found: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("What Nutus found").font(.title.bold())
            if let inv = engine.state?.inventory {
                if inv.summary.servers == 0 {
                    Text("No AI apps on this Mac are connected to tools yet. That's fine: when you connect tools in Claude, Cursor or similar apps, come back to Protect AI apps.")
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("\(inv.summary.servers) tool(s) your AI apps can use, \(inv.summary.highRisk) high risk, \(inv.summary.unprotected) not yet protected.")
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(inv.servers) { s in
                                HStack {
                                    Pill(text: s.risk, tone: s.risk == "high" ? .bad : s.risk == "medium" ? .warn : .good)
                                    Text(s.name).bold()
                                    Text("· \(s.client)").foregroundStyle(.secondary)
                                    Spacer()
                                    Text(s.capabilities.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 150)
                }
            } else {
                ProgressView("Looking…")
            }
        }
    }

    private var protect: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Route your AI tools through Nutus").font(.title.bold())
            Text("Nutus changes your AI apps' tool settings so each tool starts through Nutus. You'll see exactly what changes first, every file is backed up, and you can undo it.")
                .fixedSize(horizontal: false, vertical: true)
            Button("Review and protect…") { openWindow(id: "protect") }
            Text("You can also do this later from the Nutus window.").font(.caption).foregroundStyle(.secondary)
        }
    }

    private var phone: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Approve from your iPhone (optional)").font(.title.bold())
            Text("Install Nutus on your iPhone, then scan a code to pair it. Approvals will show on your phone while you're away from your desk.")
                .fixedSize(horizontal: false, vertical: true)
            Button("Pair iPhone…") { openWindow(id: "pair") }
        }
    }

    private var finish: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Last thing").font(.title.bold())
            Toggle("Start Nutus when I log in (recommended)", isOn: $loginOn)
            Text("If Nutus isn't running, protected AI actions wait until it is. Starting at login means they never get stuck.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text("Nutus will also ask to show notifications, so you see approvals even when its window is closed.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }
}
