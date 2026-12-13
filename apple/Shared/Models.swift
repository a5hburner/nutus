import Foundation

/// An action an AI agent wants to take, waiting for a person's yes.
struct PendingApproval: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let createdAt: String
    let source: String
    let server: String
    let tool: String
    let category: String
    let reason: String
    let args: String
    /// Which computer asked (set for approvals that came through the relay).
    var computer: String? = nil

    /// The action in plain words, e.g. "Send something to other people".
    var headline: String { Wording.category(category) }

    /// Arguments as indented JSON when they parse, else as sent.
    var prettyArgs: String {
        guard let data = args.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: pretty, encoding: .utf8) else { return args }
        return text
    }

    var sourceLabel: String {
        let what = source == "claude-code" ? "Claude Code" : server
        return computer.map { "\($0) · \(what)" } ?? what
    }
}

struct ActivityEntry: Codable, Identifiable, Hashable, Sendable {
    let ts: String
    let source: String
    let server: String?
    let tool: String?
    let category: String?
    let outcome: String
    let reason: String?

    var id: String { "\(ts)|\(server ?? "")|\(tool ?? "")|\(outcome)" }
    var title: String { [server, tool].compactMap { $0 }.joined(separator: " → ") }
    var outcomeLabel: String { Wording.outcome(outcome) }
    var date: Date? { Wording.parseDate(ts) }
}

struct ScanSummary: Codable, Hashable, Sendable {
    let aiApps: Int
    let servers: Int
    let unprotected: Int
    let highRisk: Int
    let aiExtensions: Int
    let canReachMoney: Int
}

struct Finding: Codable, Hashable, Sendable {
    let severity: String
    let code: String
    let message: String
}

struct ServerRow: Codable, Hashable, Identifiable, Sendable {
    let client: String
    let name: String
    let transport: String
    let `protected`: Bool
    let disabled: Bool
    let capabilities: [String]
    let risk: String
    let findings: [Finding]
    var id: String { "\(client)|\(name)" }
}

struct Inventory: Codable, Hashable, Sendable {
    let summary: ScanSummary
    let servers: [ServerRow]
}

struct PolicyRule: Codable, Hashable, Sendable {
    var server: String?
    var tool: String?
    var argsMatch: String?
    var decision: String
    var note: String?
    var addedAt: String?

    var summary: String {
        var s = "\(server ?? "Any tool server") → \(tool ?? "any action")"
        if let argsMatch { s += " when details match “\(argsMatch)”" }
        return s
    }
}

struct SpendingLimit: Codable, Hashable, Sendable {
    var server: String?
    var tool: String?
    var perAction: Double?
    var perDay: Double?
    var amountInCents: Bool?
    var overLimit: String?
    var spentToday: Double?
}

struct PolicyInfo: Codable, Sendable {
    let categories: [String: String]
    let rules: [PolicyRule]
    let spendingLimits: [SpendingLimit]
    let failClosed: Bool
    let checkNewStores: Bool?
    let warnings: [String]
}

/// What the Mac app reads from the local daemon.
struct LocalState: Codable, Sendable {
    let pending: [PendingApproval]
    let activity: [ActivityEntry]
    let inventory: Inventory
    let policy: PolicyInfo?
    let watch: WatchState?
}

/// Add-ons, settings changes and AI purchases, from the engine's watchers.
struct WatchState: Codable, Sendable {
    let addons: [Addon]
    let quarantine: [QuarantinedAddon]
    let changes: [ConfigChange]
    let receipts: [Receipt]

    var flaggedAddons: [Addon] { addons.filter { $0.status == "flagged" } }
    var pendingChanges: [ConfigChange] { changes.filter { $0.status == "pending" } }
    /// How many things need the person's attention.
    var attentionCount: Int { flaggedAddons.count + pendingChanges.count }
}

struct Addon: Codable, Identifiable, Hashable, Sendable {
    var id: String { path }
    let path: String
    let name: String
    let kind: String
    let app: String
    let hash: String
    let status: String
    let findings: [Finding]
    let lookalikeOf: String?
}

struct QuarantinedAddon: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let original: String
    let movedTo: String
    let at: String
}

struct ConfigChange: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let file: String
    let app: String
    let detectedAt: String
    let summary: [String]
    let serious: Bool
    let afterSha: String?
    let status: String
}

struct Receipt: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let ts: String
    let server: String
    let tool: String
    let amount: Double?
    let currency: String?
    let merchant: String?
    let domain: String?
    let storeAgeDays: Int?
    let approvedBy: String
    let reason: String
    let args: String

    var amountText: String {
        guard let amount else { return "Amount unknown" }
        return String(format: "%.2f", amount) + (currency.map { " \($0)" } ?? "")
    }
    var storeText: String { merchant ?? domain ?? "Store unknown" }
    var approvedByText: String {
        switch approvedBy {
        case "person": return "You"
        case "rule": return "Your rule"
        default: return "Your settings"
        }
    }
}

struct WeeklySummary: Codable, Sendable {
    let days: Int
    let checked: Int
    let text: String
}

/// What a paired phone reads.
struct PhoneState: Codable, Sendable {
    let computerName: String
    let pending: [PendingApproval]
    let activity: [ActivityEntry]
    let summary: ScanSummary
}

struct PairingInfo: Codable, Sendable {
    let code: String
    let expiresAt: String
    let link: String
}

struct PairedDevice: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let createdAt: String
    let lastSeen: String?
}

struct DevicesResponse: Codable, Sendable {
    let devices: [PairedDevice]
}

enum Decision: String, Sendable {
    case allow, deny
}

enum Wording {
    static func category(_ c: String) -> String {
        switch c {
        case "money": return "Spend or move money"
        case "message": return "Send something to other people"
        case "destructive": return "Delete or undo something"
        case "execute": return "Run commands or code"
        case "secrets": return "Open files with keys or passwords"
        case "changed-tool": return "Use a tool that changed"
        case "leak": return "Send a password, key or card number"
        case "write": return "Change something"
        case "read": return "Read information"
        default: return "Do something"
        }
    }

    static func outcome(_ o: String) -> String {
        switch o {
        case "allowed": return "Allowed"
        case "approved": return "You allowed"
        case "denied": return "Stopped"
        case "blocked": return "Blocked"
        case "timed-out": return "No answer"
        case "no-approver": return "Held"
        case "quarantined": return "Switched off"
        case "warned": return "Warning"
        case "changed": return "Changed"
        default: return "Note"
        }
    }

    /// Outcomes that mean something was stopped or needs a look.
    static func isAlarming(_ o: String) -> Bool {
        ["denied", "blocked", "quarantined", "warned", "changed", "no-approver", "timed-out"].contains(o)
    }

    static func parseDate(_ iso: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
    }
}

enum Versions {
    /// True when version a (like "0.10.2") is later than b. Missing parts count as 0.
    static func isNewer(_ a: String, than b: String) -> Bool {
        let pa = a.split(separator: ".").map { Int($0) ?? 0 }
        let pb = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0
            let y = i < pb.count ? pb[i] : 0
            if x != y { return x > y }
        }
        return false
    }
}
