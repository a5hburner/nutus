import SwiftUI
import UserNotifications

/// Push registration and notification buttons (Allow / Don't allow) live here.
final class PhoneAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor static weak var store: PhoneStore?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let allow = UNNotificationAction(identifier: "ALLOW", title: "Allow once", options: [.authenticationRequired])
        let deny = UNNotificationAction(identifier: "DENY", title: "Don't allow", options: [.destructive, .authenticationRequired])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: "APPROVAL", actions: [allow, deny], intentIdentifiers: []),
            UNNotificationCategory(identifier: "CHALLENGE", actions: [], intentIdentifiers: []),
        ])
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in PhoneAppDelegate.store?.didRegister(pushToken: deviceToken) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        // Expected without an Apple Developer push setup; approvals still work while the app is open.
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let approvalId = info["approvalId"] as? String else { return }
        let decision: Decision? = response.actionIdentifier == "ALLOW" ? .allow : response.actionIdentifier == "DENY" ? .deny : nil
        if let decision {
            await PhoneAppDelegate.store?.decide(approvalId: approvalId, decision)
        }
    }
}

@main
struct NutusPhoneApp: App {
    @UIApplicationDelegateAdaptor(PhoneAppDelegate.self) private var delegate
    @StateObject private var store = PhoneStore()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .tint(Brand.accent)
                // Tapping a nutus://pair link (or scanning it with the Camera app) pairs too.
                .onOpenURL { url in Task { await store.pair(with: url.absoluteString) } }
                .onAppear {
                    PhoneAppDelegate.store = store
                    // Notification permission is asked once there's something to notify about:
                    // after pairing or joining a family (see PhoneStore), not at first launch.
                    if store.pairing != nil || store.family != nil, !store.isDemo { store.requestPushPermission() }
                }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { store.startPolling() } else { store.stopPolling() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var store: PhoneStore
    @AppStorage("nutus.familyOnly") private var familyOnly = false

    var body: some View {
        if store.pairing == nil && store.family == nil && !familyOnly {
            PairScreen(onFamilyOnly: { familyOnly = true })
        } else {
            TabView {
                ApprovalsScreen()
                    .tabItem { Label("Approvals", systemImage: "checkmark.shield") }
                    .badge(store.pending.count)
                FamilyScreen()
                    .tabItem { Label("Family", systemImage: "person.2.badge.key") }
                    .badge(store.incomingChecks.count)
                ActivityScreen()
                    .tabItem { Label("Activity", systemImage: "list.bullet.rectangle") }
                SettingsScreen()
                    .tabItem { Label("Settings", systemImage: "gearshape") }
            }
        }
    }
}

struct ApprovalsScreen: View {
    @EnvironmentObject private var store: PhoneStore

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if store.isDemo {
                        Label("Demo with sample data. Nothing you tap here is sent anywhere.", systemImage: "play.rectangle")
                            .font(.subheadline)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Brand.goodSoft, in: RoundedRectangle(cornerRadius: 12))
                            .foregroundStyle(Brand.accent)
                    }
                    if let problem = store.connectionProblem {
                        Label(problem, systemImage: "wifi.exclamationmark")
                            .font(.subheadline)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Brand.warnSoft, in: RoundedRectangle(cornerRadius: 12))
                            .foregroundStyle(Brand.warn)
                    }
                    let pending = store.pending
                    if store.pairing == nil {
                        VStack(spacing: 10) {
                            Text("No computer paired").font(.title3.bold())
                            Text("Pair a Mac running Nutus to approve its AI actions here.").foregroundStyle(.secondary)
                            NavigationLink("Pair a computer") { PairScreen(onFamilyOnly: nil) }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.top, 40)
                    } else if store.state == nil && store.relayPending.isEmpty && store.connectionProblem == nil {
                        ProgressView("Connecting to \(store.pairing?.computerName ?? "your computer")…")
                            .frame(maxWidth: .infinity)
                            .padding(.top, 40)
                    } else if pending.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "checkmark.shield.fill").font(.system(size: 44)).foregroundStyle(Brand.accent)
                            Text("Nothing needs you").font(.title3.bold())
                            Text("When an AI tool on \(store.pairing?.computerName ?? "your computer") wants to spend money, send messages, delete things or run commands, it will wait here for your yes.")
                                .multilineTextAlignment(.center)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.top, 40)
                    }
                    ForEach(pending) { item in
                        ApprovalCard(item: item) { decision, remember, minutes in
                            Task { await store.decide(item, decision, remember: remember, forMinutes: minutes) }
                        }
                    }
                    if let s = store.state?.summary {
                        SummaryRow(summary: s)
                    }
                }
                .padding()
            }
            .background(Color(.systemGroupedBackground))
            .refreshable { await store.refresh() }
            .navigationTitle("Nutus")
        }
    }
}

struct SummaryRow: View {
    let summary: ScanSummary
    var body: some View {
        HStack(spacing: 10) {
            cell(summary.servers, "AI tools")
            cell(summary.unprotected, "not protected", alarm: summary.unprotected > 0)
            cell(summary.highRisk, "high risk", alarm: summary.highRisk > 0)
        }
        .padding(.top, 8)
    }

    private func cell(_ n: Int, _ label: String, alarm: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(n)").font(.title2.bold()).foregroundStyle(alarm ? Brand.bad : .primary)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct ActivityScreen: View {
    @EnvironmentObject private var store: PhoneStore

    var body: some View {
        NavigationStack {
            List(store.state?.activity ?? []) { ActivityRow(entry: $0) }
                .overlay {
                    if (store.state?.activity ?? []).isEmpty {
                        ContentUnavailableView("Nothing yet", systemImage: "list.bullet.rectangle", description: Text("What your AI tools do will show here."))
                    }
                }
                .refreshable { await store.refresh() }
                .navigationTitle("What happened")
        }
    }
}

struct SettingsScreen: View {
    @EnvironmentObject private var store: PhoneStore
    @State private var confirmUnpair = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Paired with") {
                    LabeledContent("Computer", value: store.pairing?.computerName ?? "None")
                    LabeledContent("Address", value: "\(store.pairing?.host ?? ""):\(store.pairing?.port ?? 0)")
                    LabeledContent("Security", value: "Encrypted, locked to this computer")
                    LabeledContent("Away from Wi-Fi", value: store.approvalsRelay == nil ? "Off (computer has no relay)" : "On, via \(store.approvalsRelay!.groupName)")
                }
                Section {
                    Button(store.isDemo ? "Leave the demo" : "Unpair this phone", role: .destructive) {
                        if store.isDemo { store.unpair() } else { confirmUnpair = true }
                    }
                } footer: {
                    Text("You can also remove this phone from Nutus on the computer.")
                }
                Section("How it works") {
                    Text("On the same Wi-Fi, this phone talks to Nutus on your computer directly. When the computer uses a Nutus relay, approvals also reach you anywhere, end-to-end encrypted: the relay can't read them.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Settings")
            .confirmationDialog("Unpair from \(store.pairing?.computerName ?? "this computer")?", isPresented: $confirmUnpair, titleVisibility: .visible) {
                Button("Unpair", role: .destructive) { store.unpair() }
            }
        }
    }
}
