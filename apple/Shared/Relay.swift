import CryptoKit
import Foundation

/// Opens and seals the group's end-to-end encrypted boxes (same format as the engine's crypto.ts:
/// base64url of nonce | ciphertext | tag, with associated data naming the group and purpose).
enum GroupCrypto {
    static func key(fromBase64url s: String) -> SymmetricKey? {
        guard let data = Data(base64url: s), data.count == 32 else { return nil }
        return SymmetricKey(data: data)
    }

    static func newKeyString() -> String {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64urlEncoded()
    }

    static func aad(_ kind: String, _ groupId: String) -> Data { Data("nutus/v1/\(groupId)/\(kind)".utf8) }

    static func seal<T: Encodable>(_ value: T, key: SymmetricKey, kind: String, groupId: String) throws -> String {
        let plain = try JSONEncoder().encode(value)
        let box = try AES.GCM.seal(plain, using: key, authenticating: aad(kind, groupId))
        guard let combined = box.combined else { throw APIError.badLink }
        return combined.base64urlEncoded()
    }

    static func open<T: Decodable>(_ type: T.Type, box: String, key: SymmetricKey, kind: String, groupId: String) -> T? {
        guard let data = Data(base64url: box),
              let sealed = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(sealed, using: key, authenticating: aad(kind, groupId)) else { return nil }
        return try? JSONDecoder().decode(T.self, from: plain)
    }
}

extension Data {
    init?(base64url s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        self.init(base64Encoded: b)
    }

    func base64urlEncoded() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

/// What a computer seals for its approvers.
struct RelayedApproval: Codable, Sendable {
    let id: String
    let computer: String
    let createdAt: String
    let source: String
    let server: String
    let tool: String
    let category: String
    let reason: String
    let args: String

    var asPending: PendingApproval {
        PendingApproval(id: id, createdAt: createdAt, source: source, server: server, tool: tool, category: category, reason: reason, args: args, computer: computer)
    }
}

struct RelayAnswerBody: Codable, Sendable {
    let approvalId: String
    let decision: String
    let remember: Bool
    var forMinutes: Int? = nil
}

struct RelayMember: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let role: String
    let canPush: Bool?
}

struct RelayGroupInfo: Codable, Sendable {
    let id: String
    let name: String
    let kind: String
    let me: String
    let members: [RelayMember]
}

/// A family check and its answer, sealed between family members.
struct FamilyMessage: Codable, Sendable {
    var question: String?
    var nonce: String
    var inReplyTo: String?
    var answer: String?
}

private struct RelayErrorBody: Decodable { let error: String }

/// Talks to a Nutus Relay for one group. Everything sensitive is sealed with the group key first.
struct RelayClient: Sendable {
    let baseURL: String
    let groupId: String
    let token: String?
    let keyString: String

    var key: SymmetricKey? { GroupCrypto.key(fromBase64url: keyString) }

    private func request(_ method: String, _ path: String, body: [String: Any]? = nil) throws -> URLRequest {
        guard let url = URL(string: baseURL + path), url.scheme == "https" || ["127.0.0.1", "localhost"].contains(url.host ?? "") else {
            throw APIError.unreachable("The relay address must use https.")
        }
        var r = URLRequest(url: url)
        r.httpMethod = method
        r.timeoutInterval = 15
        if let token { r.setValue("Bearer \(token)", forHTTPHeaderField: "authorization") }
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "content-type")
            r.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        return r
    }

    private func send<T: Decodable>(_ r: URLRequest, as type: T.Type) async throws -> T {
        let (data, res): (Data, URLResponse)
        do {
            (data, res) = try await URLSession.shared.data(for: r)
        } catch {
            throw APIError.unreachable("Can't reach the Nutus relay. Check your internet connection.")
        }
        let status = (res as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            if status == 401 { throw APIError.notPaired }
            throw APIError.http(status, (try? JSONDecoder().decode(RelayErrorBody.self, from: data))?.error ?? "The relay answered \(status).")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    struct Joined: Decodable, Sendable { let memberId: String; let token: String; let groupName: String; let kind: String; let role: String }
    struct Created: Decodable, Sendable { let groupId: String; let memberId: String; let token: String }
    struct OK: Decodable, Sendable { let ok: Bool? }

    static func createGroup(baseURL: String, name: String, kind: String, memberName: String, role: String) async throws -> Created {
        let c = RelayClient(baseURL: baseURL, groupId: "", token: nil, keyString: "")
        return try await c.send(try c.request("POST", "/v1/groups", body: ["name": name, "kind": kind, "memberName": memberName, "role": role]), as: Created.self)
    }

    func join(code: String, name: String, role: String) async throws -> Joined {
        try await send(try request("POST", "/v1/groups/\(groupId)/join", body: ["code": code, "name": name, "role": role]), as: Joined.self)
    }

    func group() async throws -> RelayGroupInfo {
        try await send(try request("GET", "/v1/groups/\(groupId)"), as: RelayGroupInfo.self)
    }

    func createInvite() async throws -> String {
        struct R: Decodable { let code: String }
        return try await send(try request("POST", "/v1/groups/\(groupId)/invites", body: [:]), as: R.self).code
    }

    func registerPush(tokenHex: String) async throws {
        _ = try await send(try request("PUT", "/v1/groups/\(groupId)/members/me/push", body: ["apnsToken": tokenHex]), as: OK.self)
    }

    /// Waiting approvals from every computer in the group, opened with the group key. Boxes that don't open are skipped.
    func approvals() async throws -> [PendingApproval] {
        struct Item: Decodable { let id: String; let box: String }
        struct R: Decodable { let approvals: [Item] }
        guard let key else { return [] }
        let items = try await send(try request("GET", "/v1/groups/\(groupId)/approvals"), as: R.self).approvals
        return items.compactMap { item in
            guard let a = GroupCrypto.open(RelayedApproval.self, box: item.box, key: key, kind: "approval", groupId: groupId), a.id == item.id else { return nil }
            return a.asPending
        }
    }

    func answer(_ approvalId: String, _ decision: Decision, remember: Bool, forMinutes: Int? = nil) async throws {
        guard let key else { throw APIError.notPaired }
        let box = try GroupCrypto.seal(RelayAnswerBody(approvalId: approvalId, decision: decision.rawValue, remember: remember, forMinutes: forMinutes), key: key, kind: "answer", groupId: groupId)
        _ = try await send(try request("POST", "/v1/groups/\(groupId)/approvals/\(approvalId)/answer", body: ["box": box]), as: OK.self)
    }

    func sendMessage(to memberId: String, kind: String, _ message: FamilyMessage) async throws -> String {
        guard let key else { throw APIError.notPaired }
        struct R: Decodable { let id: String }
        let box = try GroupCrypto.seal(message, key: key, kind: "message", groupId: groupId)
        return try await send(try request("POST", "/v1/groups/\(groupId)/messages", body: ["to": memberId, "kind": kind, "box": box]), as: R.self).id
    }

    struct Inbox: Sendable { let id: String; let from: String; let kind: String; let message: FamilyMessage }

    func inbox() async throws -> [Inbox] {
        struct Item: Decodable { let id: String; let from: String; let kind: String; let box: String }
        struct R: Decodable { let messages: [Item] }
        guard let key else { return [] }
        return try await send(try request("GET", "/v1/groups/\(groupId)/messages"), as: R.self).messages.compactMap { m in
            GroupCrypto.open(FamilyMessage.self, box: m.box, key: key, kind: "message", groupId: groupId).map { Inbox(id: m.id, from: m.from, kind: m.kind, message: $0) }
        }
    }

    func deleteMessage(_ id: String) async {
        _ = try? await send(try request("DELETE", "/v1/groups/\(groupId)/messages/\(id)"), as: OK.self)
    }
}
