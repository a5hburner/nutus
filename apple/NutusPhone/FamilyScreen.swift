import SwiftUI

/// "Is it really you?": check a call or message with the real person, on their own phone.
struct FamilyScreen: View {
    @EnvironmentObject private var store: PhoneStore
    @State private var relayURL = ""
    @State private var familyName = "Our family"
    @State private var joinLink = ""
    @State private var invite: URL?
    @State private var safeWordDraft = ""
    @State private var showWord = false
    @State private var confirmLeave = false

    var body: some View {
        NavigationStack {
            Form {
                if let error = store.familyError {
                    Section { Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(Brand.bad) }
                }
                if store.family == nil { setup } else { group }
                safeWordSection
            }
            .navigationTitle("Family")
            .refreshable { await store.refresh() }
        }
    }

    // MARK: Not in a family yet

    @ViewBuilder private var setup: some View {
        Section {
            Text("Get a call that sounds like your son, your mum or your boss asking for money? Tap their name here. Nutus asks their real phone whether they're calling you.")
                .font(.callout)
        }
        Section("Start a family") {
            TextField("Family name", text: $familyName)
            TextField("Relay address (https://…)", text: $relayURL)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Create family") {
                Task { await store.createFamily(relayURL: relayURL.trimmingCharacters(in: .whitespaces), name: familyName) }
            }
            .disabled(relayURL.isEmpty || familyName.isEmpty)
        }
        Section("Or join one") {
            TextField("Paste an invite link", text: $joinLink)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Join") { Task { await store.joinFamily(link: joinLink) } }
                .disabled(joinLink.isEmpty)
        }
        .onAppear { if relayURL.isEmpty { relayURL = store.relayURLForFamily ?? "" } }
    }

    // MARK: In a family

    @ViewBuilder private var group: some View {
        if !store.incomingChecks.isEmpty {
            Section("Someone is checking it's you") {
                ForEach(store.incomingChecks, id: \.id) { check in
                    VStack(alignment: .leading, spacing: 10) {
                        Text("\(store.name(of: check.from)) asks: \(check.message.question ?? "Are you calling me right now?")")
                            .font(.headline)
                        HStack {
                            Button("Yes, it's me") { Task { await store.answer(check, isMe: true) } }
                                .buttonStyle(.borderedProminent)
                                .tint(Brand.accent)
                            Button("No, that's not me") { Task { await store.answer(check, isMe: false) } }
                                .buttonStyle(.bordered)
                                .tint(Brand.bad)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }

        Section {
            if store.familyMembers.isEmpty {
                Text("No one else yet. Invite your family below.").foregroundStyle(.secondary)
            }
            ForEach(store.familyMembers) { m in
                HStack {
                    Text(m.name)
                    Spacer()
                    Button("Is it really you?") { Task { await store.check(m) } }
                        .buttonStyle(.bordered)
                }
            }
        } header: {
            Text(store.family?.groupName ?? "Family")
        } footer: {
            Text("Stay on the call, but don't send money or share codes until they answer.")
        }

        if !store.sentChecks.isEmpty {
            Section("Your checks") {
                ForEach(store.sentChecks) { c in
                    HStack {
                        Text(c.memberName)
                        Spacer()
                        switch c.state {
                        case .waiting: Label("Waiting…", systemImage: "hourglass").foregroundStyle(.secondary)
                        case .yes: Pill(text: "It's really them", tone: .good)
                        case .no: Pill(text: "NOT them: hang up", tone: .bad)
                        case .expired: Pill(text: "No answer", tone: .warn)
                        }
                    }
                }
            }
        }

        Section {
            if let invite {
                ShareLink(item: invite, subject: Text("Join our Nutus family"), message: Text("Open this on your iPhone with Nutus installed. It works once, for 24 hours.")) {
                    Label("Send the invite", systemImage: "square.and.arrow.up")
                }
            } else {
                Button("Invite someone") { Task { invite = await store.familyInviteLink() } }
            }
            Button("Leave family", role: .destructive) { confirmLeave = true }
        } footer: {
            Text("Invites contain your family's private key. Send them only to the person you mean, in a private message.")
        }
        .confirmationDialog("Leave \(store.family?.groupName ?? "this family")?", isPresented: $confirmLeave, titleVisibility: .visible) {
            Button("Leave", role: .destructive) { store.leaveFamily() }
        }
    }

    // MARK: Safe word

    private var safeWordSection: some View {
        Section {
            if let word = store.safeWord {
                HStack {
                    Text(showWord ? word : String(repeating: "•", count: 8)).font(.title3.monospaced())
                    Spacer()
                    Button(showWord ? "Hide" : "Show") { showWord.toggle() }
                }
                Button("Change", role: .destructive) { store.safeWord = nil }
            } else {
                TextField("Choose a word only your family knows", text: $safeWordDraft)
                    .textInputAutocapitalization(.never)
                Button("Save safe word") { store.safeWord = safeWordDraft.trimmingCharacters(in: .whitespaces); safeWordDraft = "" }
                    .disabled(safeWordDraft.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        } header: {
            Text("Family safe word")
        } footer: {
            Text("If the app can't reach someone, ask the caller for this word. It stays on this phone only; agree on it in person.")
        }
    }
}
