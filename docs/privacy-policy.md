# Nutus privacy policy

*Draft for legal review. Effective date: [DATE]. Replace every [BRACKETED] item before publishing.*

Nutus is made by [COMPANY NAME] ("we"). It helps you see which AI tools on your computer can act for you, and makes risky actions wait for your approval. This policy explains what information Nutus handles, where it stays, and your choices.

**In short:** Nutus works on your own devices. We don't sell your data, show ads, or track you across apps or websites. The optional relay passes encrypted messages between your own devices, and we can't read them.

## 1. Information that stays on your devices

Nutus for Mac keeps everything below on your Mac, in a folder only your user account can read (`~/.nutus`). It's never sent to us.

- **What AI tools you have:** the AI apps on your Mac, the tools they connect to and your browser extensions, found by reading their settings files. Nutus records the *names* of stored passwords and keys (for example "STRIPE_SECRET_KEY") to warn you about them, but never their values.
- **What your AI tools try to do:** the actions they request and short previews of the details (for example the recipient of an email). Details that look like passwords, tokens or keys are replaced with "[redacted]" before anything is saved or shown.
- **Your rules, spending limits and activity log.**
- **Receipts for AI purchases:** the amount, store and store website, who approved it and when.
- **Copies of AI apps' settings files,** so Nutus can tell you when one changes and put the last approved copy back.
- **A list of the skills and plug-ins installed for your AI apps,** with fingerprints of their files and any warning signs found.
- **Pairing details for your iPhone,** and a security certificate unique to your Mac.

Nutus for iPhone keeps the following on your phone only:
- **Pairing details:** which Mac you paired with, plus your access keys, stored in the iOS Keychain.
- **Your family safe word,** stored in the iOS Keychain and never sent anywhere.

**One lookup goes out from your Mac.** Before an AI pays a store, Nutus asks the public domain registry records (RDAP, through rdap.org and the registry for that domain) when the store's website was registered. Only the website's domain name is sent, for example "example-shop.com": never what is being bought, the amount, or anything about you beyond what any website lookup reveals (your network address). Answers are kept on your Mac for a week. You can turn this off in Nutus's settings (`checkNewStores`).

## 2. Information shared between your own devices

When you pair your iPhone with your Mac, they talk directly over your local network. The connection is encrypted and locked to your Mac's certificate. Your phone receives the actions waiting for approval, recent activity and summary counts, and sends back your answers.

## 3. The Nutus relay (optional)

If you turn on the relay, your devices can reach each other when your phone isn't on the same Wi-Fi as your computer, and family members can send "Is it really you?" checks. The relay is run by [COMPANY NAME / "you, if you host your own"] at [RELAY ADDRESS].

**What the relay can't see:** the content of approvals, your answers and family check messages. These are encrypted on your device with a key that only your devices hold (AES-256-GCM, end-to-end), and the key is never sent to the relay.

**What the relay stores:**
- the name you give each device (for example "Ama's iPhone") and its role;
- a random identifier for your group;
- scrambled (hashed) versions of your devices' access keys;
- your phone's push notification token, if you allow notifications;
- encrypted messages, until they're answered or expire (approvals within an hour, family checks within 15 minutes).

We use this only to deliver messages between your devices. Push notifications go through Apple's Push Notification service and say only "Approval needed" or "Is it really you?", never the details. Server logs (IP address, time, request type) are kept for [30] days for security and abuse prevention, then deleted.

## 4. What we don't do

- We don't sell or rent personal information.
- We don't use your information for advertising or to build profiles about you.
- We don't track you across other companies' apps or websites.
- We don't include third-party analytics or advertising code.

## 5. Your choices

- **Remove a phone:** use "Remove" in Nutus for Mac, or "Unpair" on the phone.
- **Leave a family:** use "Leave family" on the phone. Your membership is deleted from the relay.
- **Stop using the relay:** run `nutus relay leave` or turn it off in settings. Encrypted messages already on the relay expire as described above.
- **Delete everything on your Mac:** "Undo protection" restores your AI apps' settings. Then delete the `~/.nutus` folder and the app.
- **Notifications:** turn them off at any time in System Settings or iOS Settings.

## 6. Children

Nutus isn't directed at children under 13, and we don't knowingly collect their information. A family group may include teenagers, with the account holder's consent.

## 7. Security

Nutus keeps data on your devices whenever possible. It encrypts connections between devices, encrypts relay messages end to end, stores secrets in the Keychain or in files only you can read, and stores device access keys on the relay only in hashed form. No system is perfectly secure; if we learn of a breach affecting you, we will tell you as the law requires.

## 8. Your rights

Depending on where you live (for example under the GDPR or CCPA), you may have the right to access, correct, delete or move your information, or to object to its use. Most Nutus data never reaches us. For relay data, contact us at [PRIVACY EMAIL]. You can also complain to your local data protection authority.

## 9. Changes

If we change this policy, we'll update the date above and, for significant changes, tell you in the app before they take effect.

## 10. Contact

[COMPANY NAME], [POSTAL ADDRESS], [PRIVACY EMAIL]
