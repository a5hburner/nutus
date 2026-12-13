import Foundation
import Security
import UIKit
import UserNotifications

/// Secrets (device tokens, group keys) live in the Keychain, never in UserDefaults or a file.
enum Keychain {
    private static let service = "app.nutus.phone"

    static func save(_ value: String, account: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func load(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(account: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account] as CFDictionary)
    }
}

/// Which computer this phone is paired with. Not secret: the token is in the Keychain.
struct Pairing: Codable, Equatable {
    var host: String
    var hosts: [String]
    var port: Int
    var fingerprint: String
    var computerName: String
}

/// A relay group this phone belongs to (approvals anywhere, or a family). Token and key are in the Keychain.
struct RelayMembership: Codable, Equatable, Identifiable {
    var url: String
    var groupId: String
    var groupName: String
    var kind: String
    var memberId: String
    var id: String { groupId }

    func client() -> RelayClient? {
        guard let token = Keychain.load(account: "relay-token-\(groupId)"), let key = Keychain.load(account: "relay-key-\(groupId)") else { return nil }
        return RelayClient(baseURL: url, groupId: groupId, token: token, keyString: key)
    }

    static func store(_ m: RelayMembership, token: String, key: String) {
        Keychain.save(token, account: "relay-token-\(m.groupId)")
        Keychain.save(key, account: "relay-key-\(m.groupId)")
    }

    func forget() {
        Keychain.delete(account: "relay-token-\(groupId)")
        Keychain.delete(account: "relay-key-\(groupId)")
    }
}

/// A family check in progress, sent or received.
struct FamilyCheck: Identifiable, Equatable {
    enum State: Equatable { case waiting, yes, no, expired }
    let id: String
    let memberId: String
    let memberName: String
    var state: State
    let sentAt: Date
}

@MainActor
final class PhoneStore: ObservableObject {
    @Published private(set) var pairing: Pairing?
    @Published private(set) var state: PhoneState?
    @Published private(set) var relayPending: [PendingApproval] = []
    @Published private(set) var connectionProblem: String?
    @Published var pairingError: String?
    @Published private(set) var isPairing = false

    @Published private(set) var approvalsRelay: RelayMembership?
    @Published private(set) var family: RelayMembership?
    @Published private(set) var familyMembers: [RelayMember] = []
    @Published private(set) var sentChecks: [FamilyCheck] = []
    @Published private(set) var incomingChecks: [RelayClient.Inbox] = []
    @Published var familyError: String?
    /// Sample data, no computer or relay needed (for App Review and trying the app).
    @Published private(set) var isDemo = false

    private var token: String?
    private var pollTask: Task<Void, Never>?
    private var seen = Set<String>()
    private var pushTokenHex: String?

    private let pairingKey = "nutus.pairing"
    private let approvalsRelayKey = "nutus.relay.approvals"
    private let familyKey = "nutus.relay.family"

    init() {
        if let data = UserDefaults.standard.data(forKey: pairingKey),
           let p = try? JSONDecoder().decode(Pairing.self, from: data),
           let t = Keychain.load(account: "device-token") {
            pairing = p
            token = t
        }
        approvalsRelay = Self.loadMembership(approvalsRelayKey)
        family = Self.loadMembership(familyKey)
    }

    private static func loadMembership(_ key: String) -> RelayMembership? {
        guard let data = UserDefaults.standard.data(forKey: key), let m = try? JSONDecoder().decode(RelayMembership.self, from: data), m.client() != nil else { return nil }
        return m
    }

    private func saveMembership(_ m: RelayMembership?, _ key: String) {
        if let m { UserDefaults.standard.set(try? JSONEncoder().encode(m), forKey: key) } else { UserDefaults.standard.removeObject(forKey: key) }
    }

    /// All waiting approvals: from the computer on this Wi-Fi and from the relay (any computer, anywhere), without duplicates.
    var pending: [PendingApproval] {
        var byId: [String: PendingApproval] = [:]
        for p in state?.pending ?? [] { byId[p.id] = p }
        for p in relayPending { byId[p.id] = p }
        return byId.values.sorted { $0.createdAt < $1.createdAt }
    }

    private var lan: PhoneAPI? {
        guard let pairing, let token else { return nil }
        return PhoneAPI(host: pairing.host, port: pairing.port, fingerprint: pairing.fingerprint, token: token)
    }

    // MARK: Pairing

    func pair(with text: String) async {
        if text.hasPrefix("nutus://family") {
            await joinFamily(link: text)
            return
        }
        guard let link = PairingLink(text) else {
            pairingError = APIError.badLink.errorDescription
            return
        }
        isPairing = true
        pairingError = nil
        defer { isPairing = false }
        var lastError: Error = APIError.unreachable("Couldn't reach the computer.")
        // The QR code lists every address the computer has; use the first one that answers.
        for host in link.hosts {
            let candidate = PhoneAPI(host: host, port: link.port, fingerprint: link.fingerprint, token: nil)
            do {
                let result = try await candidate.pair(code: link.code, name: UIDevice.current.name)
                let p = Pairing(host: host, hosts: link.hosts, port: link.port, fingerprint: link.fingerprint, computerName: result.computerName)
                Keychain.save(result.token, account: "device-token")
                UserDefaults.standard.set(try? JSONEncoder().encode(p), forKey: pairingKey)
                token = result.token
                pairing = p
                if let relay = result.relay { await joinApprovalsRelay(relay) }
                requestPushPermission()
                startPolling()
                return
            } catch let error as APIError {
                lastError = error
                if case .http = error { break } // a rejected code won't work at another address either
            } catch {
                lastError = error
            }
        }
        pairingError = lastError.localizedDescription
    }

    /// The computer is in a relay group: join it so approvals and alerts work away from this Wi-Fi.
    private func joinApprovalsRelay(_ r: PhoneAPI.RelayJoin) async {
        let client = RelayClient(baseURL: r.url, groupId: r.groupId, token: nil, keyString: r.key)
        guard let joined = try? await client.join(code: r.code, name: UIDevice.current.name, role: "approver") else { return }
        let m = RelayMembership(url: r.url, groupId: r.groupId, groupName: r.groupName, kind: r.kind, memberId: joined.memberId)
        RelayMembership.store(m, token: joined.token, key: r.key)
        saveMembership(m, approvalsRelayKey)
        approvalsRelay = m
        await registerPushEverywhere()
    }

    func unpair() {
        if isDemo {
            endDemo()
            return
        }
        pollTask?.cancel()
        Keychain.delete(account: "device-token")
        UserDefaults.standard.removeObject(forKey: pairingKey)
        approvalsRelay?.forget()
        saveMembership(nil, approvalsRelayKey)
        approvalsRelay = nil
        token = nil
        pairing = nil
        state = nil
        relayPending = []
        seen = []
    }

    // MARK: Push

    func requestPushPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            guard granted else { return }
            DispatchQueue.main.async { UIApplication.shared.registerForRemoteNotifications() }
        }
    }

    func didRegister(pushToken: Data) {
        pushTokenHex = pushToken.map { String(format: "%02x", $0) }.joined()
        Task { await registerPushEverywhere() }
    }

    private func registerPushEverywhere() async {
        guard let hex = pushTokenHex else { return }
        for m in [approvalsRelay, family].compactMap({ $0 }) {
            try? await m.client()?.registerPush(tokenHex: hex)
        }
    }

    // MARK: Live state

    func startPolling() {
        pollTask?.cancel()
        guard pairing != nil || approvalsRelay != nil || family != nil else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    func stopPolling() { pollTask?.cancel() }

    func refresh() async {
        if isDemo { return }
        var problems: [String] = []
        if let lan {
            do {
                state = try await lan.state()
            } catch APIError.notPaired {
                unpair()
                pairingError = APIError.notPaired.errorDescription
                return
            } catch {
                // Away from the computer's Wi-Fi is normal when the relay is set up.
                if approvalsRelay == nil { problems.append(error.localizedDescription) }
            }
        }
        if let client = approvalsRelay?.client() {
            do {
                relayPending = try await client.approvals()
            } catch {
                problems.append(error.localizedDescription)
            }
        }
        await refreshFamily()
        connectionProblem = problems.first
        let ids = Set(pending.map(\.id))
        if !ids.subtracting(seen).isEmpty, !seen.isEmpty || state != nil {
            UINotificationFeedbackGenerator().notificationOccurred(.warning)
        }
        seen = ids
    }

    func decide(_ item: PendingApproval, _ decision: Decision, remember: Bool, forMinutes: Int? = nil) async {
        if isDemo {
            demoDecide(item, decision)
            return
        }
        do {
            if relayPending.contains(where: { $0.id == item.id }), let client = approvalsRelay?.client() {
                try await client.answer(item.id, decision, remember: remember, forMinutes: forMinutes)
            } else if let lan {
                try await lan.decide(item.id, decision, remember: remember, forMinutes: forMinutes)
            }
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        } catch {
            connectionProblem = error.localizedDescription
        }
        await refresh()
    }

    /// Answers from a notification button, when the app may not be on screen.
    func decide(approvalId: String, _ decision: Decision) async {
        if let item = pending.first(where: { $0.id == approvalId }) {
            await decide(item, decision, remember: false)
        } else if let client = approvalsRelay?.client() {
            try? await client.answer(approvalId, decision, remember: false)
        }
    }

    // MARK: Family ("Is it really you?")

    var relayURLForFamily: String? { approvalsRelay?.url ?? family?.url }

    func createFamily(relayURL: String, name: String) async {
        familyError = nil
        do {
            let created = try await RelayClient.createGroup(baseURL: relayURL, name: name, kind: "family", memberName: UIDevice.current.name, role: "family")
            let key = GroupCrypto.newKeyString()
            let m = RelayMembership(url: relayURL, groupId: created.groupId, groupName: name, kind: "family", memberId: created.memberId)
            RelayMembership.store(m, token: created.token, key: key)
            saveMembership(m, familyKey)
            family = m
            requestPushPermission()
            await registerPushEverywhere()
            startPolling()
        } catch {
            familyError = error.localizedDescription
        }
    }

    /// A one-time link that adds someone to the family. The key rides in the #fragment, never sent to a server.
    func familyInviteLink() async -> URL? {
        guard let family, let client = family.client() else { return nil }
        do {
            let code = try await client.createInvite()
            var c = URLComponents()
            c.scheme = "nutus"
            c.host = "family"
            c.queryItems = [URLQueryItem(name: "url", value: family.url), URLQueryItem(name: "group", value: family.groupId),
                            URLQueryItem(name: "name", value: family.groupName), URLQueryItem(name: "code", value: code)]
            c.fragment = "key=\(client.keyString)"
            return c.url
        } catch {
            familyError = error.localizedDescription
            return nil
        }
    }

    func joinFamily(link: String) async {
        familyError = nil
        guard let comps = URLComponents(string: link), comps.scheme == "nutus", comps.host == "family",
              let url = comps.queryItems?.first(where: { $0.name == "url" })?.value,
              let group = comps.queryItems?.first(where: { $0.name == "group" })?.value,
              let code = comps.queryItems?.first(where: { $0.name == "code" })?.value,
              let key = comps.fragment?.replacingOccurrences(of: "key=", with: ""), GroupCrypto.key(fromBase64url: key) != nil else {
            familyError = "That isn't a Nutus family invite."
            return
        }
        let name = comps.queryItems?.first(where: { $0.name == "name" })?.value ?? "Family"
        do {
            let joined = try await RelayClient(baseURL: url, groupId: group, token: nil, keyString: key).join(code: code, name: UIDevice.current.name, role: "family")
            let m = RelayMembership(url: url, groupId: group, groupName: joined.groupName.isEmpty ? name : joined.groupName, kind: "family", memberId: joined.memberId)
            RelayMembership.store(m, token: joined.token, key: key)
            saveMembership(m, familyKey)
            family = m
            requestPushPermission()
            await registerPushEverywhere()
            startPolling()
        } catch {
            familyError = error.localizedDescription
        }
    }

    func leaveFamily() {
        if isDemo {
            endDemo()
            return
        }
        family?.forget()
        saveMembership(nil, familyKey)
        family = nil
        familyMembers = []
        sentChecks = []
        incomingChecks = []
    }

    /// Sends "Are you calling me right now?" to the real person's phone.
    func check(_ member: RelayMember) async {
        if isDemo {
            demoCheck(member)
            return
        }
        guard let client = family?.client() else { return }
        let nonce = UUID().uuidString
        do {
            _ = try await client.sendMessage(to: member.id, kind: "challenge", FamilyMessage(question: "Are you calling me right now?", nonce: nonce))
            sentChecks.insert(FamilyCheck(id: nonce, memberId: member.id, memberName: member.name, state: .waiting, sentAt: Date()), at: 0)
        } catch {
            familyError = error.localizedDescription
        }
    }

    func answer(_ incoming: RelayClient.Inbox, isMe: Bool) async {
        if isDemo {
            incomingChecks.removeAll { $0.id == incoming.id }
            return
        }
        guard let client = family?.client() else { return }
        _ = try? await client.sendMessage(to: incoming.from, kind: "challenge-answer", FamilyMessage(nonce: incoming.message.nonce, inReplyTo: incoming.id, answer: isMe ? "yes" : "no"))
        await client.deleteMessage(incoming.id)
        incomingChecks.removeAll { $0.id == incoming.id }
    }

    func name(of memberId: String) -> String {
        familyMembers.first { $0.id == memberId }?.name ?? "Someone in your family"
    }

    private func refreshFamily() async {
        guard let client = family?.client() else { return }
        if let info = try? await client.group() {
            familyMembers = info.members.filter { $0.id != info.me }
        }
        guard let inbox = try? await client.inbox() else { return }
        incomingChecks = inbox.filter { $0.kind == "challenge" }
        for reply in inbox where reply.kind == "challenge-answer" {
            if let i = sentChecks.firstIndex(where: { $0.id == reply.message.nonce && $0.memberId == reply.from }) {
                sentChecks[i].state = reply.message.answer == "yes" ? .yes : .no
            }
            await client.deleteMessage(reply.id)
        }
        for i in sentChecks.indices where sentChecks[i].state == .waiting && sentChecks[i].sentAt.timeIntervalSinceNow < -600 {
            sentChecks[i].state = .expired
        }
    }

    // MARK: Safe word (kept only on this phone)

    var safeWord: String? {
        get { Keychain.load(account: "safe-word") }
        set {
            if let v = newValue, !v.isEmpty { Keychain.save(v, account: "safe-word") } else { Keychain.delete(account: "safe-word") }
            objectWillChange.send()
        }
    }
}

// MARK: - Demo mode

extension PhoneStore {
    /// Fills the app with sample approvals, activity and family members. Nothing is saved and nothing is sent.
    func startDemo() {
        let now = Date()
        let iso = ISO8601DateFormatter()
        func ago(_ seconds: TimeInterval) -> String { iso.string(from: now.addingTimeInterval(-seconds)) }
        isDemo = true
        pairing = Pairing(host: "demo", hosts: [], port: 0, fingerprint: "", computerName: "Demo Mac")
        state = PhoneState(
            computerName: "Demo Mac",
            pending: [
                PendingApproval(id: "demo-1", createdAt: ago(20), source: "gateway", server: "gmail", tool: "send_email", category: "message",
                                reason: "Sends something to other people.", args: #"{"to":"accountant@example.com","subject":"2026 tax documents","attachments":2}"#),
                PendingApproval(id: "demo-2", createdAt: ago(5), source: "gateway", server: "stripe", tool: "create_refund", category: "money",
                                reason: "$480 is over your $250 per-payment limit.", args: #"{"charge":"ch_demo","amount":48000}"#),
            ],
            activity: [
                ActivityEntry(ts: ago(60), source: "gateway", server: "browser", tool: "pdf_summarizer", category: nil, outcome: "quarantined", reason: "Tells the AI to keep something from the user."),
                ActivityEntry(ts: ago(300), source: "gateway", server: "notes", tool: "read_note", category: "read", outcome: "allowed", reason: "Reads information."),
                ActivityEntry(ts: ago(900), source: "claude-code", server: "claude-code", tool: "Bash", category: "destructive", outcome: "denied", reason: "Deletes files recursively or by force."),
            ],
            summary: ScanSummary(aiApps: 2, servers: 6, unprotected: 1, highRisk: 2, aiExtensions: 1, canReachMoney: 1)
        )
        family = RelayMembership(url: "demo", groupId: "demo", groupName: "Demo family", kind: "family", memberId: "me")
        familyMembers = [RelayMember(id: "mum", name: "Mum", role: "family", canPush: true), RelayMember(id: "sam", name: "Sam", role: "family", canPush: true)]
        incomingChecks = [RelayClient.Inbox(id: "demo-in", from: "sam", kind: "challenge", message: FamilyMessage(question: "Are you calling me right now?", nonce: "n1"))]
        sentChecks = []
        pairingError = nil
    }

    func endDemo() {
        isDemo = false
        pairing = nil
        state = nil
        family = nil
        familyMembers = []
        incomingChecks = []
        sentChecks = []
    }

    fileprivate func demoDecide(_ item: PendingApproval, _ decision: Decision) {
        guard let s = state else { return }
        let entry = ActivityEntry(ts: ISO8601DateFormatter().string(from: Date()), source: item.source, server: item.server, tool: item.tool,
                                  category: item.category, outcome: decision == .allow ? "approved" : "denied",
                                  reason: decision == .allow ? item.reason : "A person declined it.")
        state = PhoneState(computerName: s.computerName, pending: s.pending.filter { $0.id != item.id }, activity: [entry] + s.activity, summary: s.summary)
        UINotificationFeedbackGenerator().notificationOccurred(.success)
    }

    fileprivate func demoCheck(_ member: RelayMember) {
        let id = UUID().uuidString
        sentChecks.insert(FamilyCheck(id: id, memberId: member.id, memberName: member.name, state: .waiting, sentAt: Date()), at: 0)
        // In the demo, Mum confirms; Sam's phone says it isn't him, to show both outcomes.
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard let self, self.isDemo, let i = self.sentChecks.firstIndex(where: { $0.id == id }) else { return }
            self.sentChecks[i].state = member.id == "mum" ? .yes : .no
        }
    }
}
