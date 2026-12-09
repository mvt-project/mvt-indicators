# UltraMob spyware

UltraMob is an Android and iOS spyware framework linked to the Italian company RobCo, discovered by the Italian NGO Osservatorio Nessuno.

Its capabilities include abusing accessibility features, capturing notifications, collecting SMS, call logs and contacts, pairing additional messaging sessions, taking screenshots and recording audio and video. On iOS it relies on granted permissions for scheduled ambient microphone recording, location tracking, and exfiltration of contacts and media. On Android it is often staged through a multi-step dropper that installs a “Smart Scan” agent and later rebrands itself as a Settings lookalike.

The infection for the Android version was performed via social engineering, with targets persuaded to sideload fake network-support apps branded after Italian ISPs or MVNOs.
In the iOS version, the spyware was published on Apple's App Store and later removed by Apple.

Notably, this is the first public attribution of this spyware family to RobCo.

## Sources

- Osservatorio Nessuno: https://osservatorionessuno.org/blog/2026/11/ultramob-android-and-ios-spyware-framework/
- Media coverage: https://www.404media.co/government-malware-was-just-sitting-on-the-apple-app-store-for-months/

## Files

- **ultramob.stix2**: STIX2 indicators for use with MVT
- **domains.txt**:  C2 and delivery domains
- **ip-addresses.txt**:  C2 and infrastructure IPs
- **package_names.txt**: Android package names
- **package_cert_hashes.txt**: Android signing-certificate hashes
- **processes.txt**: Android process and service names
- **sha256.txt**: emptyApp.apk file hash