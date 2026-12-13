import Foundation
import UserNotifications

/// Runs the Nutus engine (Node + the TypeScript sources bundled in the app) and keeps
/// the app's view of it fresh. If a daemon is already running, the app attaches to it.
@MainActor
final class Engine: ObservableObject {
    enum Status: Equatable {
        case starting
        case running
        case failed(String)
    }

    @Published private(set) var status: Status = .starting
    @Published private(set) var state: LocalState?
    @Published private(set) var lastError: String?

    private(set) var api: LocalAPI?
    private var process: Process?
    private var pollTask: Task<Void, Never>?
    private var announced = Set<String>()

    var pendingCount: Int { state?.pending.count ?? 0 }

    private var nutusHome: URL {
        if let custom = ProcessInfo.processInfo.environment["NUTUS_HOME"] { return URL(fileURLWithPath: custom) }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".nutus")
    }

    /// The bundled engine, or a development checkout named by NUTUS_ENGINE_DIR (+ NUTUS_NODE).
    private func engineLocation() -> (node: URL, bin: URL)? {
        let fm = FileManager.default
        if let res = Bundle.main.resourceURL {
            let node = res.appendingPathComponent("engine/node")
            let bin = res.appendingPathComponent("engine/bin/nutus.js")
            if fm.isExecutableFile(atPath: node.path), fm.fileExists(atPath: bin.path) { return (node, bin) }
        }
        let env = ProcessInfo.processInfo.environment
        if let dir = env["NUTUS_ENGINE_DIR"] {
            let bin = URL(fileURLWithPath: dir).appendingPathComponent("bin/nutus.js")
            let node = URL(fileURLWithPath: env["NUTUS_NODE"] ?? "/usr/local/bin/node")
            if fm.fileExists(atPath: bin.path), fm.isExecutableFile(atPath: node.path) { return (node, bin) }
        }
        return nil
    }

    private struct DaemonInfo: Decodable { let port: Int; let token: String; let pid: Int32 }

    private func readDaemonInfo() -> DaemonInfo? {
        guard let data = try? Data(contentsOf: nutusHome.appendingPathComponent("daemon.json")) else { return nil }
        return try? JSONDecoder().decode(DaemonInfo.self, from: data)
    }

    private func isAlive(_ pid: Int32) -> Bool { kill(pid, 0) == 0 || errno == EPERM }

    private var starting = false

    func start() async {
        guard !starting, status != .running else { return }
        failures = 0
        starting = true
        defer { starting = false }
        status = .starting
        if let info = readDaemonInfo(), isAlive(info.pid) {
            api = LocalAPI(port: info.port, token: info.token)
        } else {
            guard let loc = engineLocation() else {
                status = .failed("Nutus's engine is missing from the app. Reinstall Nutus.")
                return
            }
            let p = Process()
            p.executableURL = loc.node
            p.arguments = [loc.bin.path, "daemon", "--no-open", "--lan", "--no-notify"]
            p.standardOutput = FileHandle.nullDevice
            let errPipe = Pipe()
            p.standardError = errPipe
            do {
                try p.run()
            } catch {
                status = .failed("Couldn't start Nutus's engine: \(error.localizedDescription)")
                return
            }
            process = p
            // Wait for the daemon to write its address (it does so once listening).
            var found: DaemonInfo?
            for _ in 0..<80 {
                try? await Task.sleep(nanoseconds: 100_000_000)
                if let info = readDaemonInfo(), info.pid == p.processIdentifier { found = info; break }
                if !p.isRunning { break }
            }
            guard let info = found else {
                let detail = String(data: errPipe.fileHandleForReading.availableData, encoding: .utf8) ?? ""
                status = .failed("Nutus's engine didn't start. \(detail.prefix(200))")
                return
            }
            api = LocalAPI(port: info.port, token: info.token)
        }
        status = .running
        startPolling()
    }

    func stop() {
        pollTask?.cancel()
        if let p = process, p.isRunning { p.terminate() }
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    func refresh() async {
        guard let api else { return }
        do {
            let s = try await api.state()
            state = s
            lastError = nil
            for item in s.pending where !announced.contains(item.id) {
                announced.insert(item.id)
                Notifier.shared.announce(item)
            }
            let waiting = Set(s.pending.map(\.id))
            Notifier.shared.withdraw(except: waiting)
            announced.formIntersection(waiting)
            if let watch = s.watch { announceWatch(watch) }
            failures = 0
        } catch {
            lastError = "Lost touch with Nutus's engine."
            failures += 1
            // The engine stopped (crash, killed, Mac woke from sleep oddly): start it again.
            if failures >= 3 { await recover() }
        }
    }

    private var failures = 0
    private var restarts: [Date] = []
    private var seenWatch: Set<String>?
    private var summaryCheckedAt: Date?

    /// Tells the person about new flagged add-ons and settings changes (the engine runs with
    /// --no-notify, so the app shows these itself), and about the weekly summary.
    private func announceWatch(_ watch: WatchState) {
        let keys = Set(watch.flaggedAddons.map { "a:\($0.path):\($0.hash)" } + watch.pendingChanges.map { "c:\($0.id):\($0.afterSha ?? "")" })
        if let seen = seenWatch {
            for change in watch.pendingChanges where change.serious && !seen.contains("c:\(change.id):\(change.afterSha ?? "")") {
                Notifier.shared.alert(id: "alert-change-\(change.id)", title: "\(change.app) settings changed",
                                      body: "\(change.summary.first ?? "Something changed.") Keep or undo it in Nutus.")
            }
            for addon in watch.flaggedAddons where !seen.contains("a:\(addon.path):\(addon.hash)") {
                Notifier.shared.alert(id: "alert-addon-\(addon.hash.prefix(16))", title: "Add-on needs a look: \(addon.name)",
                                      body: addon.findings.first?.message ?? "It has warning signs.")
            }
        } else if watch.attentionCount > 0 {
            Notifier.shared.alert(id: "alert-start", title: "Nutus: \(watch.attentionCount) thing\(watch.attentionCount == 1 ? "" : "s") need\(watch.attentionCount == 1 ? "s" : "") a look",
                                  body: "Flagged add-ons or AI app settings changes. Open Nutus to review.")
        }
        seenWatch = keys

        // Weekly summary, at most one check an hour.
        if summaryCheckedAt.map({ $0.timeIntervalSinceNow < -3600 }) ?? true {
            summaryCheckedAt = Date()
            let key = "nutus.lastWeeklySummary"
            let last = UserDefaults.standard.object(forKey: key) as? Date
            if last == nil { UserDefaults.standard.set(Date(), forKey: key) }
            if let last, last.timeIntervalSinceNow < -7 * 86_400 {
                UserDefaults.standard.set(Date(), forKey: key)
                Task {
                    if let s = try? await api?.summary(days: 7) {
                        Notifier.shared.alert(id: "alert-week-\(Int(Date().timeIntervalSince1970))", title: "Nutus: your week",
                                              body: s.text.split(separator: "\n").prefix(2).joined(separator: " "))
                    }
                }
            }
        }
    }

    /// Restarts the engine, at most 5 times in 5 minutes so a broken install can't loop forever.
    private func recover() async {
        restarts = restarts.filter { $0.timeIntervalSinceNow > -300 }
        guard restarts.count < 5 else {
            pollTask?.cancel()
            status = .failed("Nutus's engine keeps stopping. Quit and reopen Nutus; if it continues, reinstall it.")
            return
        }
        restarts.append(Date())
        failures = 0
        pollTask?.cancel()
        if let p = process, p.isRunning { p.terminate() }
        process = nil
        api = nil
        status = .starting
        await start()
    }

    func decide(_ id: String, _ decision: Decision, remember: Bool = false, forMinutes: Int? = nil) {
        Task {
            try? await api?.decide(id, decision, remember: remember, forMinutes: forMinutes)
            await refresh()
        }
    }

    func rescan() {
        Task {
            try? await api?.rescan()
            await refresh()
        }
    }

    /// Runs a Nutus command (protect, unprotect, install-hook) and returns its output.
    func runCommand(_ args: [String]) async -> (ok: Bool, output: String) {
        guard let loc = engineLocation() else { return (false, "Nutus's engine is missing from the app.") }
        return await withCheckedContinuation { cont in
            let p = Process()
            p.executableURL = loc.node
            p.arguments = [loc.bin.path] + args
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            p.terminationHandler = { proc in
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                cont.resume(returning: (proc.terminationStatus == 0, String(data: data, encoding: .utf8) ?? ""))
            }
            do { try p.run() } catch { cont.resume(returning: (false, error.localizedDescription)) }
        }
    }
}

/// Mac notifications with Allow / Don't allow buttons, so approvals can be answered without opening anything.
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifier()
    weak var engine: Engine?
    private let center = UNUserNotificationCenter.current()

    func setUp() {
        center.delegate = self
        let allow = UNNotificationAction(identifier: "ALLOW", title: "Allow once")
        let deny = UNNotificationAction(identifier: "DENY", title: "Don't allow", options: [.destructive])
        center.setNotificationCategories([UNNotificationCategory(identifier: "APPROVAL", actions: [allow, deny], intentIdentifiers: [])])
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    func announce(_ item: PendingApproval) {
        let content = UNMutableNotificationContent()
        content.title = "\(item.headline)?"
        content.subtitle = "\(item.sourceLabel) wants to run \(item.tool)"
        content.body = item.reason
        content.sound = .default
        content.categoryIdentifier = "APPROVAL"
        content.userInfo = ["id": item.id]
        center.add(UNNotificationRequest(identifier: item.id, content: content, trigger: nil))
    }

    /// A notification that needs no answer (settings changes, add-ons, the weekly summary).
    /// Its id starts with "alert-" so withdraw() leaves it alone.
    func alert(id: String, title: String, body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    /// Clears notifications for approvals that were answered elsewhere (phone, dashboard) or expired.
    func withdraw(except waiting: Set<String>) {
        center.getDeliveredNotifications { delivered in
            let stale = delivered.map(\.request.identifier).filter { !waiting.contains($0) && !$0.hasPrefix("alert-") }
            if !stale.isEmpty { self.center.removeDeliveredNotifications(withIdentifiers: stale) }
        }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let id = response.notification.request.content.userInfo["id"] as? String
        let action = response.actionIdentifier
        Task { @MainActor in
            if let id, action == "ALLOW" { self.engine?.decide(id, .allow) }
            if let id, action == "DENY" { self.engine?.decide(id, .deny) }
            completionHandler()
        }
    }
}
