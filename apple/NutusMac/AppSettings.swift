import AppKit
import Foundation
import ServiceManagement

/// Start at login, and whether first-run setup has been done.
@MainActor
final class AppSettings: ObservableObject {
    @Published private(set) var startsAtLogin = SMAppService.mainApp.status == .enabled
    @Published private(set) var loginNote: String?
    @Published var onboarded: Bool {
        didSet { UserDefaults.standard.set(onboarded, forKey: "nutus.onboarded") }
    }

    init() {
        onboarded = UserDefaults.standard.bool(forKey: "nutus.onboarded")
        refreshLoginNote()
    }

    func setStartsAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            loginNote = "macOS didn't allow this: \(error.localizedDescription)"
        }
        startsAtLogin = SMAppService.mainApp.status == .enabled
        refreshLoginNote()
    }

    private func refreshLoginNote() {
        if SMAppService.mainApp.status == .requiresApproval {
            loginNote = "Allow Nutus in System Settings › General › Login Items."
        } else if loginNote?.hasPrefix("Allow") == true {
            loginNote = nil
        }
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }
}

/// Checks a small JSON feed for a newer version. The feed address is the app's
/// NutusUpdateFeedURL Info.plist value; it must be https, and so must the download.
/// Feed format: {"version": "0.2.0", "url": "https://…/Nutus-0.2.0.dmg", "notes": "…"}
@MainActor
final class Updater: ObservableObject {
    struct Release: Decodable, Equatable { let version: String; let url: String; let notes: String? }

    @Published private(set) var available: Release?
    @Published private(set) var lastChecked: Date?
    @Published private(set) var message: String?

    var currentVersion: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0" }

    private var feedURL: URL? {
        guard let s = Bundle.main.object(forInfoDictionaryKey: "NutusUpdateFeedURL") as? String,
              let url = URL(string: s), url.scheme == "https" else { return nil }
        return url
    }

    var isConfigured: Bool { feedURL != nil }

    /// Checks at most once every 12 hours unless asked.
    func check(force: Bool = false) async {
        if !force, let last = lastChecked, last.timeIntervalSinceNow > -12 * 3600 { return }
        guard let feedURL else {
            message = "Update checks aren't set up in this build."
            return
        }
        do {
            var req = URLRequest(url: feedURL)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            req.timeoutInterval = 15
            let (data, _) = try await URLSession.shared.data(for: req)
            let release = try JSONDecoder().decode(Release.self, from: data)
            lastChecked = Date()
            guard URL(string: release.url)?.scheme == "https" else {
                message = "The update feed gave an unsafe download address, so it was ignored."
                return
            }
            if Versions.isNewer(release.version, than: currentVersion) {
                available = release
                message = nil
            } else {
                available = nil
                message = "Nutus is up to date (\(currentVersion))."
            }
        } catch {
            message = "Couldn't check for updates."
        }
    }

    func download() {
        if let s = available?.url, let url = URL(string: s) { NSWorkspace.shared.open(url) }
    }

}
