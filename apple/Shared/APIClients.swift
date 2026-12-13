import CryptoKit
import Foundation

enum APIError: LocalizedError {
    case http(Int, String)
    case notPaired
    case badLink
    case unreachable(String)

    var errorDescription: String? {
        switch self {
        case .http(_, let message): return message
        case .notPaired: return "This phone is not paired, or was removed on the computer."
        case .badLink: return "That isn't a Nutus pairing code."
        case .unreachable(let detail): return detail
        }
    }
}

private struct ErrorBody: Decodable { let error: String }

private func decode<T: Decodable>(_ type: T.Type, _ data: Data, _ response: URLResponse) throws -> T {
    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
    guard (200..<300).contains(status) else {
        if status == 401 { throw APIError.notPaired }
        let message = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error ?? "The computer answered \(status)."
        throw APIError.http(status, message)
    }
    return try JSONDecoder().decode(T.self, from: data)
}

// MARK: - Local API (Mac app ↔ daemon on 127.0.0.1)

struct LocalAPI: Sendable {
    let port: Int
    let token: String

    private func request(_ method: String, _ path: String, body: [String: Any]? = nil) -> URLRequest {
        var r = URLRequest(url: URL(string: "http://127.0.0.1:\(port)\(path)")!)
        r.httpMethod = method
        r.timeoutInterval = 10
        r.setValue(token, forHTTPHeaderField: "x-nutus-token")
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "content-type")
            r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        return r
    }

    func state() async throws -> LocalState {
        let (data, res) = try await URLSession.shared.data(for: request("GET", "/api/state"))
        return try decode(LocalState.self, data, res)
    }

    func decide(_ id: String, _ decision: Decision, remember: Bool = false, forMinutes: Int? = nil) async throws {
        var body: [String: Any] = ["decision": decision.rawValue, "remember": remember]
        if let forMinutes { body["forMinutes"] = forMinutes }
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/approvals/\(id)", body: body))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }

    func openPairing() async throws -> PairingInfo {
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/pairing"))
        return try decode(PairingInfo.self, data, res)
    }

    func devices() async throws -> [PairedDevice] {
        let (data, res) = try await URLSession.shared.data(for: request("GET", "/api/devices"))
        return try decode(DevicesResponse.self, data, res).devices
    }

    func removeDevice(_ id: String) async throws {
        let (data, res) = try await URLSession.shared.data(for: request("DELETE", "/api/devices/\(id)"))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }

    func addRule(_ rule: PolicyRule) async throws {
        var body: [String: Any] = ["decision": rule.decision]
        if let v = rule.server, !v.isEmpty { body["server"] = v }
        if let v = rule.tool, !v.isEmpty { body["tool"] = v }
        if let v = rule.argsMatch, !v.isEmpty { body["argsMatch"] = v }
        if let v = rule.note, !v.isEmpty { body["note"] = v }
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/rules", body: body))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }

    func deleteRule(at index: Int) async throws {
        let (data, res) = try await URLSession.shared.data(for: request("DELETE", "/api/rules/\(index)"))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }

    /// Saves the kinds-of-action answers, spending limits and fail-closed setting.
    func saveSettings(categories: [String: String], limits: [SpendingLimit], failClosed: Bool, checkNewStores: Bool = true) async throws {
        let limitBodies: [[String: Any]] = limits.map { l in
            var d: [String: Any] = [:]
            if let v = l.server, !v.isEmpty { d["server"] = v }
            if let v = l.tool, !v.isEmpty { d["tool"] = v }
            if let v = l.perAction { d["perAction"] = v }
            if let v = l.perDay { d["perDay"] = v }
            if l.amountInCents == true { d["amountInCents"] = true }
            if let v = l.overLimit { d["overLimit"] = v }
            return d
        }
        let body: [String: Any] = ["categories": categories, "spendingLimits": limitBodies, "failClosed": failClosed, "checkNewStores": checkNewStores]
        let (data, res) = try await URLSession.shared.data(for: request("PUT", "/api/settings", body: body))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }

    /// The activity log as CSV or JSON, for an auditor or insurer.
    func export(days: Int, json: Bool) async throws -> Data {
        let (data, res) = try await URLSession.shared.data(for: request("GET", "/api/export?days=\(days)&format=\(json ? "json" : "csv")"))
        guard (res as? HTTPURLResponse)?.statusCode == 200 else { throw APIError.http(0, "Export failed.") }
        return data
    }

    func summary(days: Int = 7) async throws -> WeeklySummary {
        let (data, res) = try await URLSession.shared.data(for: request("GET", "/api/summary?days=\(days)"))
        return try decode(WeeklySummary.self, data, res)
    }

    /// trust / quarantine take an add-on's path; restore takes a quarantine id.
    func addon(_ action: String, path: String? = nil, id: String? = nil) async throws {
        var body: [String: Any] = [:]
        if let path { body["path"] = path }
        if let id { body["id"] = id }
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/addons/\(action)", body: body))
        struct Any_: Decodable {}
        _ = try decode(Any_.self, data, res)
    }

    /// action is "keep" or "undo".
    func configChange(_ id: String, action: String) async throws {
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/changes/\(id)", body: ["action": action]))
        struct Any_: Decodable {}
        _ = try decode(Any_.self, data, res)
    }

    func receiptsCSV() async throws -> Data {
        let (data, res) = try await URLSession.shared.data(for: request("GET", "/api/receipts?format=csv"))
        guard (res as? HTTPURLResponse)?.statusCode == 200 else { throw APIError.http(0, "Couldn't get the receipts.") }
        return data
    }

    func reportHTML(preparedFor: String? = nil) async throws -> String {
        var path = "/api/report"
        if let preparedFor, !preparedFor.isEmpty, let q = preparedFor.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) { path += "?for=\(q)" }
        var r = request("GET", path)
        r.timeoutInterval = 30
        let (data, res) = try await URLSession.shared.data(for: r)
        guard (res as? HTTPURLResponse)?.statusCode == 200, let html = String(data: data, encoding: .utf8) else { throw APIError.http(0, "Couldn't make the report.") }
        return html
    }

    func rescan() async throws {
        let (data, res) = try await URLSession.shared.data(for: request("POST", "/api/scan"))
        struct Any_: Decodable {}
        _ = try decode(Any_.self, data, res)
    }
}

// MARK: - Pairing link (shown as a QR code on the Mac)

/// nutus://pair?host=192.168.1.20&port=7802&code=ABCDEFGHJK&fp=<sha256 hex>&name=Office-Mac&alt=host2,host3
struct PairingLink: Equatable, Sendable {
    let hosts: [String]
    let port: Int
    let code: String
    let fingerprint: String
    let computerName: String

    init?(_ text: String) {
        guard let comps = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              comps.scheme == "nutus", comps.host == "pair" else { return nil }
        let q = Dictionary((comps.queryItems ?? []).map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
        guard let host = q["host"], !host.isEmpty,
              let port = Int(q["port"] ?? ""), (1...65535).contains(port),
              let code = q["code"], code.count >= 8,
              let fp = q["fp"]?.lowercased(), fp.count == 64, fp.allSatisfy({ $0.isHexDigit }) else { return nil }
        let alt = (q["alt"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
        self.hosts = [host] + alt
        self.port = port
        self.code = code
        self.fingerprint = fp
        self.computerName = q["name"].flatMap { $0.isEmpty ? nil : $0 } ?? "your computer"
    }
}

// MARK: - Phone API (phone ↔ computer over Wi-Fi, TLS with a pinned certificate)

/// Accepts the server only if its certificate's SHA-256 matches the fingerprint from the QR code.
/// The certificate is self-signed, so this pin, not a certificate authority, is what makes it trusted.
final class PinnedSessionDelegate: NSObject, URLSessionDelegate, Sendable {
    let fingerprint: String

    init(fingerprint: String) { self.fingerprint = fingerprint.lowercased() }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        if digest == fingerprint {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

struct PhoneAPI: Sendable {
    let host: String
    let port: Int
    let fingerprint: String
    let token: String?

    private var session: URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.waitsForConnectivity = false
        return URLSession(configuration: config, delegate: PinnedSessionDelegate(fingerprint: fingerprint), delegateQueue: nil)
    }

    private func request(_ method: String, _ path: String, body: [String: Any]? = nil) -> URLRequest {
        let hostPart = host.contains(":") ? "[\(host)]" : host
        var r = URLRequest(url: URL(string: "https://\(hostPart):\(port)\(path)")!)
        r.httpMethod = method
        if let token { r.setValue("Bearer \(token)", forHTTPHeaderField: "authorization") }
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "content-type")
            r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        return r
    }

    private func send(_ r: URLRequest) async throws -> (Data, URLResponse) {
        let s = session
        defer { s.finishTasksAndInvalidate() }
        do {
            return try await s.data(for: r)
        } catch let error as URLError where error.code == .cancelled {
            throw APIError.unreachable("The computer's security certificate doesn't match. Pair again from the Mac.")
        } catch let error as URLError {
            throw APIError.unreachable("Can't reach \(host). Is the phone on the same Wi-Fi as the computer? (\(error.localizedDescription))")
        }
    }

    /// Sent with pairing when the computer is in a relay group: lets the phone join it.
    struct RelayJoin: Decodable, Sendable { let url: String; let groupId: String; let groupName: String; let kind: String; let key: String; let code: String }
    struct PairResult: Decodable, Sendable { let token: String; let deviceId: String; let computerName: String; let relay: RelayJoin? }

    func pair(code: String, name: String) async throws -> PairResult {
        let (data, res) = try await send(request("POST", "/api/pair", body: ["code": code, "name": name]))
        return try decode(PairResult.self, data, res)
    }

    func state() async throws -> PhoneState {
        let (data, res) = try await send(request("GET", "/api/state"))
        return try decode(PhoneState.self, data, res)
    }

    func decide(_ id: String, _ decision: Decision, remember: Bool = false, forMinutes: Int? = nil) async throws {
        var body: [String: Any] = ["decision": decision.rawValue, "remember": remember]
        if let forMinutes { body["forMinutes"] = forMinutes }
        let (data, res) = try await send(request("POST", "/api/approvals/\(id)", body: body))
        struct OK: Decodable { let ok: Bool }
        _ = try decode(OK.self, data, res)
    }
}
