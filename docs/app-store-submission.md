# App Store submission notes

These are drafts for App Store Connect, based on what the code does today. Check them again if the app changes.

## Distribution plan

| App | Where | Why |
| --- | --- | --- |
| Nutus for iPhone | App Store (TestFlight first) | Standard sandboxed app; fits App Store rules. |
| Nutus for Mac | Direct download, Developer ID signed and notarized (`scripts/release-mac.sh`) | The Mac App Store requires the App Sandbox. Nutus has to read and edit other apps' settings files, read browser profiles and run its engine, which the sandbox forbids. Security tools like this are commonly distributed outside the Mac App Store. |

## App Review notes (iPhone)

> Nutus for iPhone works together with Nutus for Mac. The Mac app pauses risky actions by AI tools (sending email, spending money, deleting files), and the iPhone app lets the user approve or decline them.
>
> To review without a Mac: on the first screen, tap **"Try a demo with sample data"**. It shows two sample approvals (Allow once or Don't allow updates the Activity tab) and a sample family on the Family tab (tap "Is it really you?" next to Mum or Sam to see both outcomes). Nothing in the demo is sent anywhere.
>
> Camera: used only to scan the pairing QR code shown by the Mac app.
> Local network: used only to connect to the user's own Mac running Nutus.
> Notifications: alert the user when an approval is waiting or a family member sends a check.
>
> To test with a real Mac: [link to a TestFlight-style Mac build or a short screen recording of pairing].

## Privacy "nutrition label" answers (iPhone)

This assumes the relay is run by you, the developer. If users host their own relay, revisit these answers.

| Data type | Collected? | Linked to the user? | Used for tracking? | Purpose |
| --- | --- | --- | --- | --- |
| Name ("Ama's iPhone", "Mum") | Yes, only if the relay is used | Yes | No | App functionality |
| Device ID (push token, member ID) | Yes, only if the relay is used | Yes | No | App functionality |
| Other user content (approvals, family checks) | No: end-to-end encrypted, the developer can't read it | — | — | — |
| Contacts, location, health, financial info, browsing history | No | — | — | — |
| Diagnostics or analytics | No | — | — | — |

Under Apple's definitions, end-to-end encrypted data that the developer can't decrypt doesn't need to be declared as collected. Confirm this against the current guidance when you submit.

## Export compliance

- The app uses encryption: HTTPS/TLS, and AES-256-GCM end-to-end encryption of relay messages using Apple CryptoKit.
- This is standard encryption from the operating system, used to protect user data. It's generally eligible for the exemption for apps whose encryption is limited to authentication and protecting user data, or for mass-market standard cryptography.
- Answer the questions in App Store Connect accordingly. If you're confident the exemption applies, add `ITSAppUsesNonExemptEncryption = NO` to the iPhone app's Info.plist. If unsure, ask your lawyer: the right answer can depend on where you're based and how you distribute.

## Account deletion (guideline 5.1.1(v))

Joining a relay group creates an account-like membership. Users can delete it in the app ("Unpair", "Leave family"), which removes the member from the relay. Mention this in the review notes if asked.

## Checklist before submitting

- [ ] Apple Developer account; Team ID set in both targets
- [ ] Push Notifications on for NutusPhone (`Config/Phone-Push.entitlements`, set to `production` for release)
- [ ] Relay hosted over HTTPS, with APNs configured (`APNS_*`); address added to this document and the privacy policy
- [ ] Privacy policy published at a public URL (draft: `docs/privacy-policy.md`, reviewed by a lawyer)
- [ ] Support URL and contact email
- [ ] Screenshots: 6.9" and 6.5" iPhone, taken from the demo
- [ ] App name, subtitle, description and keywords. Avoid absolute claims like "blocks all scams" (FTC and App Review)
- [ ] Age rating questionnaire (no objectionable content: 4+)
- [ ] TestFlight round with real users, on real devices
- [ ] Mac build signed, notarized and downloadable at the URL in `latest.json`
