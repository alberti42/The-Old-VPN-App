# Security Policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Report a vulnerability privately through GitHub: open the [Security tab](https://github.com/alberti42/The-Old-VPN-App/security) of this repository and choose **Report a vulnerability**. Do not open a public issue for a vulnerability.

Include the app version (The Old VPN App → About), the macOS version, and the steps to reproduce the problem.

A vulnerability in the WireGuard protocol or in `wireguard-go`, which this app uses unchanged, belongs to the WireGuard project: report it as described at https://www.wireguard.com.

## What the app does that matters for security

- **The network extension runs as root.** It is a system extension, installed by the app after you allow it in System Settings → General → Login Items & Extensions → Network Extensions. It is sandboxed, like the app.
- **Tunnel configurations, including private keys,** are stored in your login keychain by the app; only the app is on the keychain item's access list. When the app starts a tunnel, it passes the configuration to the extension. The extension keeps a copy in its sandbox container in root's home folder, in a folder of mode 700 and a file of mode 600, readable only by root, for tunnel starts that do not come from the app. Configurations are not stored in the VPN settings that macOS keeps in `/Library/Preferences/com.apple.networkextension.plist`, which every local user can read.
- **The extension's log** is written to `/Library/Logs/io.alberti42.wireguard.macos/`, mode 644, so that the app can show it. It contains tunnel names, endpoints, interface names and shortened public keys of peers, and no private keys. Every local user can read it.
- **The tunnel's UDP socket follows the routing table**: before sending, the extension binds the socket to the interface the routing table chooses for the endpoint. If that interface is another VPN, the tunnel's packets go through that VPN.
- **Releases** are built by GitHub Actions from the tagged source, signed with the Developer ID of team 9V3X7C8VCK, notarized by Apple, and carry a build provenance attestation. [README.md](README.md#verifying-a-download) explains how to check a download.
- **Updates** come through Sparkle from the feed `Releases/appcast.xml` in this repository, which lists the release ZIPs on GitHub. Sparkle installs an update only if its EdDSA signature matches the public key built into the app (`SUPublicEDKey`). If that key was replaced, the signature must match the key in the new app, and the new app must be signed with the same Developer ID as the installed one. The private key is used only by the workflow that publishes a release.
