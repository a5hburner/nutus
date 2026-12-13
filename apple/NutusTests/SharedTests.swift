import CryptoKit
import XCTest

/// Tests for the code both apps share: pairing links, encryption (including boxes made by the
/// engine), the data the apps decode, and plain-language wording.
final class PairingLinkTests: XCTestCase {
    let fp = String(repeating: "ab", count: 32)

    func testParsesAFullLink() throws {
        let link = try XCTUnwrap(PairingLink("nutus://pair?host=192.168.1.20&port=7802&code=ABCDEFGHJK&fp=\(fp)&name=Office-Mac&alt=office.local,127.0.0.1"))
        XCTAssertEqual(link.hosts, ["192.168.1.20", "office.local", "127.0.0.1"])
        XCTAssertEqual(link.port, 7802)
        XCTAssertEqual(link.code, "ABCDEFGHJK")
        XCTAssertEqual(link.fingerprint, fp)
        XCTAssertEqual(link.computerName, "Office-Mac")
    }

    func testRejectsLinksThatCouldMisdirectThePhone() {
        XCTAssertNil(PairingLink("https://pair?host=a&port=7802&code=ABCDEFGHJK&fp=\(fp)"), "wrong scheme")
        XCTAssertNil(PairingLink("nutus://pair?host=a&port=7802&code=ABCDEFGHJK&fp=1234"), "fingerprint too short")
        XCTAssertNil(PairingLink("nutus://pair?host=a&port=99999&code=ABCDEFGHJK&fp=\(fp)"), "bad port")
        XCTAssertNil(PairingLink("nutus://pair?host=a&port=7802&code=ABC&fp=\(fp)"), "code too short")
        XCTAssertNil(PairingLink("nutus://pair?port=7802&code=ABCDEFGHJK&fp=\(fp)"), "no host")
        XCTAssertNil(PairingLink("nutus://pair?host=a&port=7802&code=ABCDEFGHJK&fp=\(String(repeating: "zz", count: 32))"), "not hex")
    }
}

final class GroupCryptoTests: XCTestCase {
    /// Made by the engine (src/relay/crypto.ts) with the key below, for group "group-1".
    let engineKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    let engineBox = "FCgftIhsO1DLtPhtRBAqMHsbeOlbRmZa1hDGWGPlsxWZs-gJbVZfkX5v-UKFQJ3hRZkx6sDK0T_rEtnsbcew2mGaoddOjaDRo1hmam5sXdJHZ4HVdbDGFMGOG1iZru7E44YRi1qLQ6YLqDvDVEvpQMDGH9RCg-IE74wL02aOAjL_2uL3auyBu5gTpdAwtZsfMWQddXcfvrn3XuXby2vIL9cDdLaK-H7XB-on3FvGlNCd-ByOsWW0AkINij60lJ152ju3e2CDweWB6c6RiF0fm3KSns3iD98jrqRr-DWaPxyLb299b3wRypHGf4dwi2TgpNm0FOqkAw"

    func testOpensABoxSealedByTheEngine() throws {
        let key = try XCTUnwrap(GroupCrypto.key(fromBase64url: engineKey))
        let approval = try XCTUnwrap(GroupCrypto.open(RelayedApproval.self, box: engineBox, key: key, kind: "approval", groupId: "group-1"))
        XCTAssertEqual(approval.tool, "create_refund")
        XCTAssertEqual(approval.computer, "Office Mac")
        XCTAssertEqual(approval.asPending.sourceLabel, "Office Mac · stripe")
    }

    func testRefusesBoxesForAnotherGroupPurposeOrKey() throws {
        let key = try XCTUnwrap(GroupCrypto.key(fromBase64url: engineKey))
        XCTAssertNil(GroupCrypto.open(RelayedApproval.self, box: engineBox, key: key, kind: "answer", groupId: "group-1"), "an approval can't pass as an answer")
        XCTAssertNil(GroupCrypto.open(RelayedApproval.self, box: engineBox, key: key, kind: "approval", groupId: "group-2"), "or move to another group")
        let other = try XCTUnwrap(GroupCrypto.key(fromBase64url: GroupCrypto.newKeyString()))
        XCTAssertNil(GroupCrypto.open(RelayedApproval.self, box: engineBox, key: other, kind: "approval", groupId: "group-1"))
    }

    func testDetectsTampering() throws {
        let key = try XCTUnwrap(GroupCrypto.key(fromBase64url: engineKey))
        var raw = try XCTUnwrap(Data(base64url: engineBox))
        raw[20] ^= 0x01
        XCTAssertNil(GroupCrypto.open(RelayedApproval.self, box: raw.base64urlEncoded(), key: key, kind: "approval", groupId: "group-1"))
    }

    func testSealOpenRoundTripAndKeyFormat() throws {
        let keyString = GroupCrypto.newKeyString()
        XCTAssertEqual(Data(base64url: keyString)?.count, 32)
        let key = try XCTUnwrap(GroupCrypto.key(fromBase64url: keyString))
        let box = try GroupCrypto.seal(RelayAnswerBody(approvalId: "a1", decision: "deny", remember: true), key: key, kind: "answer", groupId: "g")
        XCTAssertFalse(box.contains("+") || box.contains("/") || box.contains("="), "base64url, safe in URLs and JSON")
        let back = try XCTUnwrap(GroupCrypto.open(RelayAnswerBody.self, box: box, key: key, kind: "answer", groupId: "g"))
        XCTAssertEqual(back.approvalId, "a1")
        XCTAssertEqual(back.decision, "deny")
        XCTAssertNil(GroupCrypto.key(fromBase64url: "too-short"))
    }
}

final class ModelTests: XCTestCase {
    func testDecodesTheComputersStateAsSent() throws {
        let json = """
        {"computerName":"Office Mac","pending":[{"id":"1","createdAt":"2026-12-10T10:00:00.000Z","source":"claude-code","server":"claude-code",
        "tool":"Bash","category":"destructive","reason":"Deletes files.","args":"{\\"command\\":\\"rm -rf data\\"}"}],
        "activity":[{"ts":"2026-12-10T10:00:00.000Z","source":"gateway","server":"gmail","tool":"send_email","outcome":"denied","reason":"A person declined it."}],
        "summary":{"aiApps":2,"servers":4,"unprotected":0,"highRisk":3,"aiExtensions":1,"canReachMoney":1}}
        """
        let state = try JSONDecoder().decode(PhoneState.self, from: Data(json.utf8))
        let item = try XCTUnwrap(state.pending.first)
        XCTAssertEqual(item.headline, "Delete or undo something")
        XCTAssertEqual(item.sourceLabel, "Claude Code")
        XCTAssertNil(item.computer)
        XCTAssertTrue(item.prettyArgs.contains("\"command\" : \"rm -rf data\""))
        XCTAssertEqual(state.activity.first?.outcomeLabel, "Stopped")
        XCTAssertEqual(state.activity.first?.title, "gmail → send_email")
        XCTAssertNotNil(state.activity.first?.date)
    }

    func testPrettyArgsFallsBackToTheRawText() {
        let item = PendingApproval(id: "1", createdAt: "", source: "gateway", server: "s", tool: "t", category: "x", reason: "", args: "not json…")
        XCTAssertEqual(item.prettyArgs, "not json…")
        XCTAssertEqual(item.headline, "Do something")
    }

    func testRuleSummariesReadAsPlainSentences() {
        XCTAssertEqual(PolicyRule(server: "gmail", tool: "send_*", decision: "allow").summary, "gmail → send_*")
        XCTAssertEqual(PolicyRule(decision: "deny").summary, "Any tool server → any action")
        XCTAssertTrue(PolicyRule(argsMatch: "@co\\.com", decision: "allow").summary.contains("when details match"))
    }

    func testAlarmingOutcomes() {
        XCTAssertTrue(Wording.isAlarming("quarantined"))
        XCTAssertTrue(Wording.isAlarming("denied"))
        XCTAssertFalse(Wording.isAlarming("approved"))
        XCTAssertFalse(Wording.isAlarming("allowed"))
    }

    func testVersionComparison() {
        XCTAssertTrue(Versions.isNewer("0.2.0", than: "0.1.9"))
        XCTAssertTrue(Versions.isNewer("0.10.0", than: "0.9.0"), "numbers, not text")
        XCTAssertTrue(Versions.isNewer("1.0.1", than: "1.0"))
        XCTAssertFalse(Versions.isNewer("1.0", than: "1.0.0"))
        XCTAssertFalse(Versions.isNewer("0.1.0", than: "0.2.0"))
    }
}

final class WatchStateTests: XCTestCase {
    func testDecodesWatcherStateFromTheEngine() throws {
        let json = """
        {"addons":[{"path":"/u/.claude/skills/pdf","name":"pdf","kind":"skill","app":"Claude Code","hash":"ab","firstSeen":"x","changedAt":"x",
          "status":"flagged","findings":[{"severity":"high","code":"download-and-run","message":"SKILL.md: Downloads a script and runs it."}],"lookalikeOf":null}],
         "quarantine":[],
         "changes":[{"id":"c1","file":"/u/.cursor/mcp.json","app":"Cursor","detectedAt":"2026-12-12T10:00:00Z","summary":["New tool server added: \\"x\\"."],
          "serious":true,"beforeSha":"a","afterSha":"b","status":"pending"}],
         "receipts":[{"id":"r1","ts":"2026-12-12T10:00:00Z","source":"gateway","server":"shop","tool":"purchase","amount":19.99,"currency":"USD",
          "merchant":null,"domain":"old-shop.com","storeAgeDays":6000,"approvedBy":"person","reason":"Can spend","args":"{}"}]}
        """
        let watch = try JSONDecoder().decode(WatchState.self, from: Data(json.utf8))
        XCTAssertEqual(watch.attentionCount, 2)
        XCTAssertEqual(watch.receipts.first?.amountText, "19.99 USD")
        XCTAssertEqual(watch.receipts.first?.storeText, "old-shop.com")
        XCTAssertEqual(watch.receipts.first?.approvedByText, "You")
    }

    func testAllowForAnHourTravelsInTheSealedAnswer() throws {
        let key = SymmetricKey(size: .bits256)
        let box = try GroupCrypto.seal(RelayAnswerBody(approvalId: "a1", decision: "allow", remember: false, forMinutes: 60), key: key, kind: "answer", groupId: "g")
        let opened = try XCTUnwrap(GroupCrypto.open(RelayAnswerBody.self, box: box, key: key, kind: "answer", groupId: "g"))
        XCTAssertEqual(opened.forMinutes, 60)
    }
}
