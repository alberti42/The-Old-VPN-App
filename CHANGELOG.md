# Changelog

All notable changes to this fork of WireGuard for macOS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) loosely. The fork starts from upstream WireGuard 1.0.16 (build 27), tag `1.0.16-27` of https://git.zx2c4.com/wireguard-apple; earlier versions are upstream's.

## [Unreleased]

## [2.3.1] - 2026-12-28

### Changed

- For a tunnel with on-demand rules, the button is called **Deactivate** instead of **Disable On-Demand and Deactivate**, **Pause On-Demand** instead of **Disable On-Demand**, and **Resume On-Demand** instead of **Enable On-Demand**. It does the same as before: the rules stay in the settings of the tunnel.

### Fixed

- On-demand activation works with a new or changed configuration. Before, macOS could not start such a tunnel until you had activated it once in the app, and kept trying many times a minute.

## [2.3.0] - 2026-12-28

### Added

- In the menu bar, **Activate Previous** switches on the tunnels that ran last, and names them. It is shown when no tunnel is on.
- In the Manage Tunnels window, **Activate Selected** and **Deactivate Selected** switch the selected tunnels on or off when you select more than one. For a tunnel with on-demand rules, they enable or disable on-demand activation.
- `Scripts/firewall-exception.sh` adds an exception for your tunnels to the firewall of another VPN, such as NordVPN, and loads it again at every start of the Mac. [docs/firewall-exception.md](docs/firewall-exception.md) explains how to use it.
- **Update keys from clipboard**, next to **Edit**: copy a new configuration from the same server, and the tunnel takes its private key, preshared keys and addresses, and keeps all other settings. It is meant for servers that issue a new configuration for each session, such as eduVPN. The app then clears the clipboard.
- `RenewalURL` in the new section `[Tunnel]`: the address of the web page where you get a new configuration. The tunnel then has the button **Get new configuration…**, which opens the page in the browser. The official WireGuard apps, `wg-quick` and earlier versions of this fork reject files that contain this section; the export option **Comment out settings that the official WireGuard rejects** covers it.
- The menu **Language** of the macOS app sets the language of the app without changing the language of the system ([#3](https://github.com/alberti42/The-Old-VPN-App/pull/3), by [@yoandysse](https://github.com/yoandysse)).

### Changed

- In the Manage Tunnels window, you can drag the divider next to the list of tunnels to make the list wider or narrower. The app remembers the width ([#3](https://github.com/alberti42/The-Old-VPN-App/pull/3), by [@yoandysse](https://github.com/yoandysse)).
- In the Manage Tunnels window, the button that activates a tunnel is at the bottom, next to the other buttons, instead of between the fields of the interface.
- Exported tunnels and logs are saved as `tunnels-export.zip` and `vpn-log-….txt` instead of `wireguard-export.zip` and `wireguard-log-….txt`.
- The keychain entries of the tunnels are called `The Old VPN App: ` plus the name of the tunnel, instead of `WireGuard Tunnel: ` plus the name. The app renames existing entries at its next launch.

### Fixed

- The Spanish translation is complete, and its wrong texts are corrected ([#3](https://github.com/alberti42/The-Old-VPN-App/pull/3), by [@yoandysse](https://github.com/yoandysse)).
- The app keeps the comments, the blank lines and the order of the lines in a configuration when you import, edit or export it, or update its keys. Before, it removed the comments. When a value changes, it rewrites only the lines of that value. If only comments change, an active tunnel keeps running.
- When several tunnels start or stop at the same moment, the extension no longer risks a crash that disconnects all of them. The tunnels shared data in the Go bridge without a lock, and wrote their log through an object that could be gone.
- Texts that this fork added, and that are not translated, appear in English instead of as internal names such as `tunnelInterfaceDNSMatchDomains`.
- A tunnel stays in the app, with its keys, when its VPN entry is deleted in System Settings. The app creates the entry again when you switch the tunnel on. Before, the app dropped the tunnel, and its next launch deleted the keys.
- A tunnel keeps its keys when macOS refuses to save a change to it, or to delete it. Before, the app deleted the old keychain entry first, and the tunnel was gone at the next launch.
- The app also deletes the keys of deleted tunnels, and replaced keys, from the keychain if it saved them under another file name, such as `WireGuard Fork.app`. Before, macOS refused to delete them, and they stayed there. The app deletes those that earlier versions left at its next launch.

### Security

- Sparkle, which installs the updates, is version 2.11.1 instead of 2.10.0. It fixes [GHSA-rw5q-p75w-q253](https://github.com/sparkle-project/Sparkle/security/advisories/GHSA-rw5q-p75w-q253): code already running inside the sandboxed app could use Sparkle to leave the sandbox.

## [2.2.0] - 2026-12-22

### Changed

- The app is called **The Old VPN App**, with the subtitle "Now Flapping Its Wings" in the About window. It was renamed at the request of the owner of the WireGuard trademark. The bundle ID is the same, so tunnels are kept. The update keeps the file name `WireGuard Fork.app`; to change it, quit the app and rename the file in Finder.
- The app has a new icon, a butterfly, in the Dock and in the menu bar.
- In the menu bar, the butterfly flaps its wings while a tunnel connects, and at least once, instead of the moving dots.
- The release ZIP is called `The-Old-VPN-App.zip`.
- The repository moved to https://github.com/alberti42/The-Old-VPN-App, and the app reads the update feed from there. GitHub redirects the earlier address, which installed copies use.
- Releases no longer have the beta label.

## [2.2.0-beta.1] - 2026-12-22

### Added

- `DNSMatchDomains` in the `[Interface]` section: macOS sends only queries for names under these domains to the tunnel's DNS servers ([#11](https://github.com/WireGuard/wireguard-apple/pull/11), by [@fhriley](https://github.com/fhriley), based on the work of [@slarew](https://github.com/slarew)). The official WireGuard apps, `wg-quick` and earlier versions of this fork reject files that contain it. Without a DNS server in `DNS` it has no effect, and the editor says so when you save the tunnel.
- The export dialog has the option **Comment out settings that the official WireGuard rejects**.

### Changed

- In tunnels without `DNSMatchDomains`, search domains in `DNS` are also passed to macOS as match domains, so that macOS completes short names with them ([#11](https://github.com/WireGuard/wireguard-apple/pull/11)).

### Removed

- The **Split DNS** checkbox; `DNSMatchDomains` replaces it. At launch, the app adds `DNSMatchDomains` to the tunnels that had the checkbox on. Start such a tunnel once from the app after the update: until then, a start by macOS, for example on demand, uses the extension's earlier copy of the configuration and sends all queries to the tunnel's DNS servers.

### Fixed

- A tunnel no longer stays connected without carrying traffic after the extension had run for several sessions: the extension no longer skips the utun device of a session because an earlier session left a claim on the same descriptor number.
- A tunnel stops within 15 seconds after a network change. The extension resolves the endpoint hostnames after a network change without delaying a stop. If a stop takes longer than 15 seconds, the extension reports the tunnel as stopped and, if no other tunnel is active, exits, which closes the utun devices of earlier sessions. A tunnel stopped while it is starting gives up its start once the endpoint hostname is resolved.
- The tunnel log keeps the lines of the Go bridge when one of several running tunnels stops. Until now, they were missing until the next tunnel started.

## [2.1.0-beta.1] - 2026-12-06

### Added

- The update window shows, above the release notes, a reminder to review the update before installing it, with links to its commits on GitHub, to the review issue, to its release page, and to "Verifying a download".
- The copyright notice in the About window and in COPYING adds "Copyright © 2026 Andrea Alberti." below WireGuard LLC's, for the changes of this fork; the MIT licence covers both.

### Changed

- The app no longer asks on its second launch whether it may check for updates automatically. Automatic checks are off until you turn on **Notify on New Updates** in the menu; a choice made in that prompt by an earlier beta is kept.
- The menu shows the first 3 allowed IPs of a tunnel, followed by "…" if there are more, so that it does not grow wide ([#20](https://github.com/WireGuard/wireguard-apple/pull/20), by [@rickythefox](https://github.com/rickythefox)).

## [2.0.0-beta.4] - 2026-12-05

### Added

- The About window links to this repository and names the project it continues.
- Automatic updates through Sparkle: on its second launch the app asks whether it may check the feed `Releases/appcast.xml` automatically, once a week, and the menu has **Check for Updates…**. Updates are verified with an EdDSA key; after an update the app replaces the system extension.

## [2.0.0-beta.3] - 2026-12-05

### Fixed

- A tunnel no longer stays connected without carrying traffic after the extension leaked the device of an earlier session: each tunnel takes the utun device of its own session ([#65](https://github.com/WireGuard/wireguard-apple/pull/65), by [@stevejmason](https://github.com/stevejmason), combined with [#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- When the extension fails to start a tunnel's backend, it closes the device instead of leaving it running ([#15](https://github.com/WireGuard/wireguard-apple/pull/15), by [@bakulf](https://github.com/bakulf)).
- The Edit button in the tunnel view shows its right and bottom borders ([#26](https://github.com/WireGuard/wireguard-apple/pull/26), by [@sebastianlivoni](https://github.com/sebastianlivoni)).

## [2.0.0-beta.2] - 2026-12-05

### Added

- Several tunnels can be active at the same time. Activating a tunnel no longer deactivates the active one, and each tunnel attaches to its own utun device ([#63](https://github.com/WireGuard/wireguard-apple/pull/63), by [@cremenescu](https://github.com/cremenescu)).
- Split DNS, a per-tunnel option: the tunnel's DNS servers answer only for the tunnel's search domains, so that simultaneous tunnels do not compete for the system resolver ([#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- Clicking the Dock icon opens the tunnel window ([#16](https://github.com/WireGuard/wireguard-apple/pull/16), by [@luckman212](https://github.com/luckman212)).

### Changed

- The menu lists up to 30 tunnels before it moves them to a submenu, instead of 10 ([#62](https://github.com/WireGuard/wireguard-apple/pull/62), by [@kyranjamie](https://github.com/kyranjamie)).
- The menu shows the first 3 allowed IPs of a tunnel, so that it does not grow wide ([#20](https://github.com/WireGuard/wireguard-apple/pull/20), by [@rickythefox](https://github.com/rickythefox)).
- Italian strings updated ([#45](https://github.com/WireGuard/wireguard-apple/pull/45), by [@eshiol](https://github.com/eshiol)); Russian typos fixed ([#5](https://github.com/WireGuard/wireguard-apple/pull/5), by [@r3code](https://github.com/r3code)).

### Fixed

- After a network change, the peer's endpoint is resolved again, instead of staying pinned to an address of the previous network ([#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- Opening the editor of a tunnel whose configuration cannot be read no longer crashes the app ([#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- An alert shown without a window brings the app to the front ([#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- Deactivating a tunnel that is restarting no longer starts it again ([#63](https://github.com/WireGuard/wireguard-apple/pull/63)).
- The app no longer forgets tunnels when macOS returns an error while it reloads them, which happened after OS upgrades ([#53](https://github.com/WireGuard/wireguard-apple/pull/53), by [@gtalusan](https://github.com/gtalusan)).
- The private key is generated outside `assert`, so that a build defining `NDEBUG` still generates it ([#55](https://github.com/WireGuard/wireguard-apple/pull/55), by [@robo5ive](https://github.com/robo5ive)).

## [2.0.0-beta.1] - 2026-12-05

### Added

- The tunnel's UDP socket follows the routing table. Before sending, the extension asks the kernel which interface the routing table chooses for the endpoint and binds the socket to that interface. A tunnel can then run inside another VPN, for example a WireGuard server that is reachable only through a full-tunnel eduVPN. Without this, macOS sends the packets of a VPN extension through the physical interface, past the other VPN.
- Releases are signed with Developer ID and notarized, built by GitHub Actions from a tag.

### Changed

- The app is `io.alberti42.wireguard.macos`, named "WireGuard Fork", and is distributed outside the App Store. It does not see the tunnels of the App Store's WireGuard: import them again.
- The network extension is a system extension, which Apple requires for a VPN distributed outside the App Store. The app installs it at launch; allow it once in System Settings → General → Login Items & Extensions → Network Extensions. macOS installs it only from an app in /Applications.
- The extension runs as root and cannot read the login keychain. The app keeps each configuration in the keychain as before and passes it to the extension when it starts the tunnel. The extension keeps a copy, readable only by root, for starts that do not come from the app.
- The extension writes its log to /Library/Logs/io.alberti42.wireguard.macos/. The log window shows it together with the app's log, and Save writes both.

[Unreleased]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.3.1...HEAD
[2.3.1]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.2.0-beta.1...v2.2.0
[2.2.0-beta.1]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.1.0-beta.1...v2.2.0-beta.1
[2.1.0-beta.1]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.0.0-beta.4...v2.1.0-beta.1
[2.0.0-beta.4]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.0.0-beta.3...v2.0.0-beta.4
[2.0.0-beta.3]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.0.0-beta.2...v2.0.0-beta.3
[2.0.0-beta.2]: https://github.com/alberti42/The-Old-VPN-App/compare/v2.0.0-beta.1...v2.0.0-beta.2
[2.0.0-beta.1]: https://github.com/alberti42/The-Old-VPN-App/compare/1.0.16-27...v2.0.0-beta.1
