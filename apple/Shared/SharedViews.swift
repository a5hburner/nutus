import SwiftUI

enum Brand {
    static let accent = Color(red: 0.06, green: 0.43, blue: 0.36)
    static let warn = Color(red: 0.54, green: 0.23, blue: 0.02)
    static let warnSoft = Color(red: 0.99, green: 0.95, blue: 0.89)
    static let bad = Color(red: 0.56, green: 0.11, blue: 0.08)
    static let badSoft = Color(red: 0.99, green: 0.89, blue: 0.88)
    static let goodSoft = Color(red: 0.89, green: 0.95, blue: 0.93)
}

struct Pill: View {
    let text: String
    var tone: Tone = .warn
    enum Tone { case good, warn, bad }

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(tone == .good ? Brand.accent : tone == .warn ? Brand.warn : Brand.bad)
            .background(tone == .good ? Brand.goodSoft : tone == .warn ? Brand.warnSoft : Brand.badSoft, in: Capsule())
    }
}

/// One waiting action with the four answers. Used by both the Mac and the phone.
struct ApprovalCard: View {
    let item: PendingApproval
    var compact = false
    /// decision, remember ("always"), and minutes for a temporary allow ("Allow for 1 hour").
    let onDecide: (Decision, Bool, Int?) -> Void
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Pill(text: item.sourceLabel)
                Spacer()
                if let date = Wording.parseDate(item.createdAt) {
                    Text(date, style: .relative).font(.caption).foregroundStyle(.secondary)
                }
            }
            Text("\(item.headline): \(item.tool)")
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
            Text(item.reason).font(.subheadline).foregroundStyle(.secondary)
            Text(item.prettyArgs)
                .font(.system(.caption, design: .monospaced))
                .lineLimit(compact ? 4 : 12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                .textSelection(.enabled)
            HStack(spacing: 8) {
                Button("Allow once") { decide(.allow, false) }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                Button("Don't allow", role: .destructive) { decide(.deny, false) }
                    .buttonStyle(.bordered)
                    .tint(Brand.bad)
                Spacer(minLength: 0)
                Menu("More") {
                    Button("Allow for 1 hour") { decide(.allow, false, minutes: 60) }
                    Button("Always allow \(item.tool)") { decide(.allow, true) }
                    Button("Always block \(item.tool)", role: .destructive) { decide(.deny, true) }
                }
                .fixedSize()
            }
            .disabled(busy)
        }
        .padding(compact ? 10 : 14)
        .background(RoundedRectangle(cornerRadius: 14).fill(.background))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(Brand.warn.opacity(0.35)))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Approval needed: \(item.headline), \(item.tool), from \(item.sourceLabel)")
    }

    private func decide(_ d: Decision, _ remember: Bool, minutes: Int? = nil) {
        busy = true
        onDecide(d, remember, minutes)
    }
}

struct ActivityRow: View {
    let entry: ActivityEntry

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Pill(text: entry.outcomeLabel, tone: Wording.isAlarming(entry.outcome) ? .bad : .good)
                .frame(width: 104, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title.isEmpty ? "Nutus" : entry.title).font(.subheadline.weight(.medium))
                if let reason = entry.reason { Text(reason).font(.caption).foregroundStyle(.secondary) }
            }
            Spacer(minLength: 0)
            if let date = entry.date {
                Text(date, style: .time).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}
