import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    var engine: Engine?
    /// Opens the main window; set once SwiftUI's openWindow action is available.
    var showMainWindow: (() -> Void)?

    /// Clicking the Dock icon with no window open brings the main window back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { showMainWindow?() }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { engine?.stop() }
    }
}

@main
struct NutusMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var engine = Engine()
    @StateObject private var settings = AppSettings()
    @StateObject private var updater = Updater()

    var body: some Scene {
        // The main window opens at launch (and from the Dock icon), so the app is easy to find.
        // The menu bar icon stays available for quick approvals.
        Window("Nutus", id: "main") {
            MainWindowContent(delegate: delegate)
                .environmentObject(engine)
                .environmentObject(settings)
                .environmentObject(updater)
                .task { await startEngine() }
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.presented)

        MenuBarExtra {
            MenuContent()
                .environmentObject(engine)
                .environmentObject(settings)
                .environmentObject(updater)
        } label: {
            MenuBarLabel(count: engine.pendingCount)
                .task { await startEngine() }
        }
        .menuBarExtraStyle(.window)

        Window("Pair an iPhone", id: "pair") {
            PairView().environmentObject(engine)
        }
        .windowResizability(.contentSize)

        Window("Rules and limits", id: "rules") {
            RulesView().environmentObject(engine)
        }
        .windowResizability(.contentSize)

        Window("Protect AI apps", id: "protect") {
            ProtectView().environmentObject(engine)
        }
        .windowResizability(.contentSize)

        Window("Add-ons, changes and purchases", id: "security") {
            SecurityView().environmentObject(engine)
        }
        .windowResizability(.contentSize)
    }

    /// Starts the engine once, whichever of the window or menu bar icon appears first.
    @MainActor private func startEngine() async {
        guard engine.api == nil else { return }
        delegate.engine = engine
        Notifier.shared.engine = engine
        Notifier.shared.setUp()
        await engine.start()
        await updater.check()
    }
}

/// The main window. It also hands the app delegate a way to reopen it from the Dock icon.
struct MainWindowContent: View {
    let delegate: AppDelegate
    @EnvironmentObject private var settings: AppSettings
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Group {
            if settings.onboarded { MenuContent() } else { OnboardingView() }
        }
            .onAppear {
                delegate.showMainWindow = {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
    }
}

struct MenuBarLabel: View {
    let count: Int

    var body: some View {
        if count > 0 {
            Label("\(count)", systemImage: "exclamationmark.shield.fill")
                .labelStyle(.titleAndIcon)
                .accessibilityLabel("Nutus: \(count) waiting for approval")
        } else {
            Image(systemName: "checkmark.shield")
                .accessibilityLabel("Nutus")
        }
    }
}
