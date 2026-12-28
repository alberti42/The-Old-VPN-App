# The Old VPN App, Now Flapping Its Wings

<img src="Sources/WireGuardApp/UI/macOS/Assets.xcassets/AppIcon.appiconset/WireGuardMacAppIcon256.png" width="128" alt="The icon of The Old VPN App, a white butterfly on orange">

[![notarized download](https://img.shields.io/github/actions/workflow/status/alberti42/The-Old-VPN-App/verify-release.yml?branch=main&label=notarized%20download&logo=apple)](https://github.com/alberti42/The-Old-VPN-App/actions/workflows/verify-release.yml)

This is a continuation of [wireguard-apple](https://git.zx2c4.com/wireguard-apple), the WireGuard app for macOS. The last upstream commit is from 2023-02-15 (version 1.0.16, tag `1.0.16-27`). Since then, several people have written fixes and new features for it. This fork brings their work together and continues from there: split DNS, several tunnels at once, tunnels inside another VPN. See [Contributors](#contributors).

> [!TIP]
> ⬇ **To download the latest release for macOS, click on this [link](https://github.com/alberti42/The-Old-VPN-App/releases/latest/download/The-Old-VPN-App.zip).**
>
> For macOS 12 or later, on Macs with Apple silicon or Intel.
>
> 1. Open the downloaded file `The-Old-VPN-App.zip`, if your browser has not unpacked it already.
> 2. Move `The Old VPN App.app` to the **Applications** folder, and open it there.
> 3. macOS asks you to allow the network extension. Allow it in System Settings → General → Login Items & Extensions → Network Extensions.
> 4. Click the app's icon in the menu bar, choose **Import Tunnel(s) from File…**, and select the `.conf` file that you got from your VPN provider or administrator.
>
> Configurations are imported just as in the original WireGuard app, and the same files work. To take over your tunnels from it, choose **Export Tunnels to Zip…** in its menu, and import the ZIP file here.
>
> If you already use the app, also under its earlier name WireGuard Fork, choose **Check for Updates…** in its menu instead.
>
> **Looking for the iOS app**, with several tunnels at once and split DNS? Go to [The iOS app](#the-ios-app). It is not in the App Store: you build it with Xcode and install it on your own iPhone.

<img src="docs/manage-tunnels.png" width="729" alt="The Manage Tunnels window with three split tunnels active at the same time; keys and addresses are covered">

Three split tunnels active at the same time. Each one carries only the traffic for its allowed IPs, and its DNS servers answer only for its match domains.

The app is free and not commercial, and it is not meant to compete with the original app. If development of the original resumes and these features are included, this fork will be retired.

It was called "WireGuard Fork" until version 2.2.0-beta.1, and was renamed at the request of the trademark owner. It is not affiliated with or endorsed by the WireGuard project. WireGuard is a registered trademark of Jason A. Donenfeld.

**Why a butterfly?** The app used to have a dragon. It left the dragon behind and started again as a butterfly.

## Releases and updates

**Check for Updates…** in the app's menu checks at once. **Notify on New Updates**, off by default, makes the app check once a week and tell you when it finds an update. The app installs an update only when you click **Install Update**. Before installing an update, Sparkle checks its EdDSA signature against the key built into the app; if that key was replaced, the update must have a valid signature of its new key and be signed with the same Developer ID. The app then asks macOS to replace the system extension.

Above the release notes, the update window reminds you to review the update before installing it, with links to its commits on GitHub, to the review issue, to its release page, and to "Verifying a download".

The [link at the top of this page](https://github.com/alberti42/The-Old-VPN-App/releases/latest/download/The-Old-VPN-App.zip) downloads the latest version. All versions, with their release notes, are on the [releases page](https://github.com/alberti42/The-Old-VPN-App/releases). If you already use the app under its earlier name, WireGuard Fork, update it with **Check for Updates…** in its menu instead: both have the same bundle ID and must not be installed side by side. The update keeps the file name `WireGuard Fork.app`; to change it, quit the app and rename the file to `The Old VPN App.app` in Finder. The app is signed with Developer ID and notarized.

If System Settings still shows the icon of WireGuard Fork next to your tunnels under **VPN**, macOS took it from its icon cache, which a restart does not clear. To delete the cache, for all apps, run these commands in Terminal. macOS creates it again.

```sh
sudo rm -rf /Library/Caches/com.apple.iconservices.store
sudo killall iconservicesd iconservicesagent
killall "System Settings"
```

**Before you move the app to the Trash, export your tunnels** in the Manage Tunnels window. macOS then removes the system extension and the tunnels too.

## Verifying a download

A VPN app handles your private keys and your traffic, so check that the app you downloaded is the one built from this repository's source. Every release ZIP is built by GitHub Actions ([`draft-release.yml`](.github/workflows/draft-release.yml)) from a tagged commit, and GitHub records a signed build provenance attestation for it: a statement that this file, identified by its SHA-256, was built by that workflow from that commit. GitHub signs the attestation, not the maintainer, so the workflow file and the source at that commit, both public, are what produced your download.

1. Check the attestation, with the [GitHub CLI](https://cli.github.com) (`brew install gh`). Replace the tag with the one you downloaded:

   ```sh
   gh attestation verify The-Old-VPN-App.zip --repo alberti42/The-Old-VPN-App \
     --signer-workflow alberti42/The-Old-VPN-App/.github/workflows/draft-release.yml \
     --source-ref refs/tags/v2.2.0
   ```

   It fails unless the ZIP was built by that workflow from that tag. A tag can be moved to another commit afterwards: to check the commit too, add `--source-digest` with its full hash. With `--format json`, it prints the commit (`sourceRepositoryDigest`) and the workflow run (`runInvocationURI`); the source of that commit is the source of your download.

   The attestations of the releases up to `v2.2.0-beta.1` contain the earlier name of this repository. For them, replace `alberti42/The-Old-VPN-App` with `alberti42/wireguard-apple` in both places, and the ZIP name with `WireGuard-Fork.zip`.

2. Check the signature and the notarization, after unpacking:

   ```sh
   codesign --verify --deep --strict "The Old VPN App.app"
   codesign -dv "The Old VPN App.app" 2>&1 | grep TeamIdentifier      # TeamIdentifier=9V3X7C8VCK
   spctl --assess --type execute --verbose=4 "The Old VPN App.app"    # source=Notarized Developer ID
   ```

The [Verify Published Release](https://github.com/alberti42/The-Old-VPN-App/actions/workflows/verify-release.yml) workflow runs the same checks on the latest published release every week; the badge above shows its result.

## Reviewing the code

Independent reviews of the source let people trust what they download. If you review a release, write your review in a gist of your own, starting from the template, which you can copy from https://raw.githubusercontent.com/alberti42/The-Old-VPN-App/main/docs/review-template.md, with the full commit hash you reviewed, and link it in an issue with the [Review template](https://github.com/alberti42/The-Old-VPN-App/issues/new?template=review.md). With `--source-digest`, the checks above tie a download to the commit you reviewed. Report a vulnerability privately, as [SECURITY.md](SECURITY.md) explains, not in a review.

### Independent reviews

Each review is kept by its author, in their own gist.

| Reviewer | Commit | Release | Review |
|---|---|---|---|
| (none yet) | | | |

## What the fork changes

- **Tunnels inside another VPN.** The tunnel's UDP socket follows the routing table: before sending, the extension asks the kernel which interface the routing table chooses for the endpoint and binds the socket to that interface. A WireGuard server that is reachable only through another VPN, for example a full-tunnel eduVPN, then answers. Upstream's app sends the packets through the physical interface, past the other VPN. This app does the same if the tunnel's own `AllowedIPs` cover its endpoint, for example with `0.0.0.0/0`.
- **System extension.** Apple allows a VPN distributed outside the App Store only as a system extension. The app installs it at launch; allow it once in System Settings → General → Login Items & Extensions → Network Extensions. macOS installs it only from an app in /Applications.
- **Its own bundle ID**, `io.alberti42.wireguard.macos`. The app does not see the tunnels of the App Store's WireGuard: import them again. Do not activate the same tunnel in both apps at once.

The changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Next to NordVPN or another VPN

A tunnel to your organization can run next to a VPN that carries all other traffic, such as NordVPN. The tunnel then carries only the organization's networks and the DNS queries for its domains. Configure the tunnel as described in the first section below. If the other VPN has a firewall, as NordVPN does, also follow the second.

### Split tunnel and split DNS

1. **Routes:** in `AllowedIPs`, list only the organization's networks, including its DNS servers, instead of `0.0.0.0/0, ::/0`. macOS sends each packet along the most specific matching route, so these networks go into the tunnel and everything else follows the other VPN's default route.
2. **DNS:** list the organization's DNS servers in `DNS`, and its domains in `DNSMatchDomains`. macOS then sends only queries for names under these domains to the tunnel's DNS servers. Without `DNSMatchDomains`, all queries go to the tunnel's servers. Without a DNS server in `DNS`, `DNSMatchDomains` has no effect. If a DNS server is not in `AllowedIPs`, lookups for these domains time out. macOS can also complete short names, such as `wiki` to `wiki.corp.example.com`. To switch this on, add `corp.example.com` to `DNS` too, spelled as in `DNSMatchDomains`: `DNS = 192.0.2.1, corp.example.com`. If `DNSMatchDomains` lists several domains, macOS has a limitation: it completes short names either with all of them or with none, so adding one of them to `DNS` switches this on for all.
3. **MTU:** set the tunnel's MTU at least 80 bytes (WireGuard's overhead) below the other VPN's, e.g. 1340 inside NordVPN's NordLynx (1420). A tunnel that runs inside this tunnel needs another 80 bytes less, e.g. 1260.
4. Connect the other VPN first, then activate the tunnel.

```
[Interface]
PrivateKey = …
Address = 192.0.2.15/24
DNS = 192.0.2.1
DNSMatchDomains = corp.example.com
MTU = 1340

[Peer]
PublicKey = …
AllowedIPs = 192.0.2.0/24, 198.51.100.0/24
Endpoint = vpn.example.com:51820
```

The official WireGuard apps, `wg-quick` and earlier versions of this fork reject files that contain `DNSMatchDomains` or a `[Tunnel]` section. To export files that they accept, select **Comment out settings that the official WireGuard rejects** in the export dialog.

### VPNs with a firewall, such as NordVPN

NordVPN's firewall blocks all traffic except through its own tunnel, and allows DNS only through it. Your tunnel then completes its handshake, but everything it carries is dropped, DNS included. To fix this, add an exception to NordVPN's firewall: a few rules that allow the traffic between your Mac and your organization's networks. The page ["Using a tunnel next to a VPN with a firewall"](docs/firewall-exception.md) explains how to write the rules, and how to install them with a script that loads them again at every start of the Mac.

## Servers that issue a new configuration for each session

Some servers, for example eduVPN servers with a short session limit, accept a configuration only for some hours. To renew the tunnel, copy a complete new configuration from the same server and click **Update keys from clipboard** in the tunnel's view. The tunnel takes the private key, the preshared keys and the addresses, and keeps all other settings.

To open the server's web page from the tunnel's view, add its address in a `[Tunnel]` section. This section holds the settings that only The Old VPN App uses to manage the tunnel. The button **Get new configuration…** then opens it in the browser:

```
[Tunnel]
RenewalURL = https://vpn.example.com/
```

The address must start with `https://`, without a user name and without `#`.

## Switching a tunnel on and off by network

macOS can switch a tunnel on and off when the network changes, also when the app is not running. For example, to keep a tunnel off in the Wi-Fi of your office or home, and on everywhere else:

1. Activate the tunnel in the app, and check that it works.
2. Click **Edit**. Next to **On-Demand**, select **Ethernet** and **Wi-Fi**, choose **Except these SSIDs**, and enter the name of the Wi-Fi network, followed by Return. An SSID is the name of a Wi-Fi network; upper and lower case matter.
3. Click **Save**. If the button below the tunnel then says **Resume On-Demand**, click it.

**Only these SSIDs** does the opposite: in Wi-Fi networks, the tunnel is on only in those you enter. The rules look only at the main network connection of the Mac. If that is Ethernet, the name of the Wi-Fi does not count: the tunnel is on if **Ethernet** is selected. While another VPN carries all traffic, such as NordVPN, that VPN is the main connection, and macOS does not switch the tunnel on.

While on-demand activation is enabled, macOS switches the tunnel on again if you switch it off elsewhere, for example in System Settings. To switch it off yourself, click **Deactivate** in the app. This also pauses the rules, until you click **Resume On-Demand**. The rules stay in the settings of the tunnel.

## The iOS app

The app also runs on iOS, from version 15. It is not in the App Store: Apple accepts VPN apps there only from organizations. The releases do not contain it either: you build it with Xcode and install it on your own iPhone.

| Light | Dark |
|:---:|:---:|
| <img src="docs/ios-tunnels-light.png" width="260" alt="The tunnel list of the iOS app in light mode, with three split tunnels switched on and the button Disconnect all"> | <img src="docs/ios-tunnels-dark.png" width="260" alt="The same list in dark mode"> |

- **Several tunnels at once.** iOS allows one active VPN at a time, so the app runs all tunnels that are switched on behind one VPN, which appears in the iOS settings under the name of the app. Each tunnel carries only the traffic for its allowed IPs, and its DNS servers answer only for its match domains.
- **A tunnel through another one.** If the server of tunnel A is in the allowed IPs of tunnel B and both are on, the encrypted packets of A go through B.
- **Disconnect all** switches all tunnels off. **Reconnect** appears when no tunnel is on, and switches on the tunnels that ran last.
- **Edit with fields** and **Edit as text** change a configuration. The text also shows its comments.

Switching a tunnel on or off restarts all running ones, so open connections may drop. On-demand activation is one setting for all tunnels.

To move your tunnels from the Mac, export them in the Manage Tunnels window, send the ZIP file to the iPhone, for example with AirDrop, and import it with **+**, **Create from file or archive**. The file contains your private keys: delete it afterwards. Do not switch on the same tunnel on the Mac and on the iPhone at once, because both then use the same key.

### Building the iOS app

You need a paid membership in the [Apple Developer Program](https://developer.apple.com/programs/), because Apple does not allow apps with a VPN for free accounts. The app runs until its provisioning profile expires, one year after Xcode created it; then build and install it again.

1. Install Go (`brew install go`) and Xcode. In Xcode's settings, sign in with your Apple account.
2. Create the configuration file, which git ignores:

   ```sh
   cp Sources/WireGuardApp/Config/Developer.xcconfig.template Sources/WireGuardApp/Config/Developer.xcconfig
   ```

   In this file, set `DEVELOPMENT_TEAM` to your team ID, and `APP_ID_IOS` to a bundle ID of your own, for example `com.example.oldvpnapp.ios`. Bundle IDs are unique, so you cannot use the one of another developer. `APP_ID_MACOS` is only used for the macOS app. Keep your bundle ID: with another one, iOS installs a second app, without your tunnels.
3. Connect the iPhone to the Mac, and switch on **Developer Mode** on the iPhone, in Settings under **Privacy & Security**.
4. Build the app. Xcode registers the bundle IDs, the app group and the iPhone in your developer account, and creates the provisioning profiles:

   ```sh
   xcrun xcodebuild -project WireGuard.xcodeproj -scheme WireGuardiOS \
     -configuration Release -destination "generic/platform=iOS" \
     -derivedDataPath build-ios \
     -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
   ```

5. Find the identifier of the iPhone with `xcrun devicectl list devices`, and install the app:

   ```sh
   xcrun devicectl device install app --device <identifier> \
     "build-ios/Build/Products/Release-iphoneos/The Old VPN App.app"
   ```

To update the app, repeat steps 4 and 5. The tunnels stay. The installation switches the VPN off.

## Comparison with other macOS clients

How each client handles the two setups this fork was made for: a WireGuard tunnel inside another VPN, and several tunnels at the same time. Tested on macOS 27.2.1 on 2026-12-05, with eduVPN as the other VPN.

| Client | Tunnel inside another VPN | Several tunnels at once |
|---|---|---|
| The Old VPN App | yes | yes |
| WireGuard (App Store) | no | no |
| Passepartout | no | no |
| WireGuide | not yet tested | not yet tested |
| LockPlus | not yet tested | not yet tested |

### WireGuard (App Store)

Version 1.0.16 (27), the official app. With eduVPN connected, the routing table sent the WireGuard server's address into eduVPN's tunnel, but the app's packets left through Wi-Fi (`en0`), past eduVPN: 1480 bytes sent, 0 received, and the handshake never completed. Activating a tunnel deactivates the active one; pull request #63, included in this fork, removes that rule on macOS.

### Passepartout

[Passepartout](https://github.com/partout-io/passepartout) 3.12.9 (4204), from its GitHub release (free features), with its tunnel in a system extension. Only one profile is active at a time: activating one disconnects the other. With eduVPN connected, its packets left through Wi-Fi (`en0`), past eduVPN: 296 bytes sent, 0 received.

### WireGuide

[WireGuide](https://github.com/korjwl1/wireguide). Not yet tested. According to its README, it runs `wireguard-go` in a root helper, as `wg-quick` does, and works on macOS, Windows and Linux.

### LockPlus

[LockPlus](https://github.com/steiale/lockplus). Not yet tested. According to its README, it runs WireGuard and OpenVPN tunnels in a system extension, with a kill switch enforced by macOS.

## Releasing

Version numbers follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) loosely, and CHANGELOG.md follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).

1. Describe the changes under `[Unreleased]` in CHANGELOG.md.
2. Run `bin/bump_version.sh v2.2.0`. It sets the version and build number in `Sources/WireGuardApp/Config/Version.xcconfig`, moves the `[Unreleased]` entries of CHANGELOG.md under a section for the version, commits and tags. The draft release starts with that section.
3. Push the branch and the tag. `.github/workflows/draft-release.yml` builds the app, signs it with Developer ID (`Scripts/sign-developer-id.sh`), notarizes it and creates a draft release.
4. Test the draft's ZIP, then publish the draft. `.github/workflows/publish-release.yml` then adds the release to the update feed `Releases/appcast.xml` and commits it to `main`; pull before the next commit.

---

The rest of this file is upstream's README.

# [WireGuard](https://www.wireguard.com/) for iOS and macOS

This project contains an application for iOS and for macOS, as well as many components shared between the two of them. You may toggle between the two platforms by selecting the target from within Xcode.

## Building

- Clone this repo:

```
$ git clone https://git.zx2c4.com/wireguard-apple
$ cd wireguard-apple
```

- Rename and populate developer team ID file:

```
$ cp Sources/WireGuardApp/Config/Developer.xcconfig.template Sources/WireGuardApp/Config/Developer.xcconfig
$ vim Sources/WireGuardApp/Config/Developer.xcconfig
```

- Install swiftlint and go 1.19:

```
$ brew install swiftlint go
```

- Open project in Xcode:

```
$ open WireGuard.xcodeproj
```

- Flip switches, press buttons, and make whirling noises until Xcode builds it.

## WireGuardKit integration

1. Open your Xcode project and add the Swift package with the following URL:
   
   ```
   https://git.zx2c4.com/wireguard-apple
   ```
   
2. `WireGuardKit` links against `wireguard-go-bridge` library, but it cannot build it automatically
   due to Swift package manager limitations. So it needs a little help from a developer. 
   Please follow the instructions below to create a build target(s) for `wireguard-go-bridge`.
   
   - In Xcode, click File -> New -> Target. Switch to "Other" tab and choose "External Build 
     System".
   - Type in `WireGuardGoBridge<PLATFORM>` under the "Product name", replacing the `<PLATFORM>` 
     placeholder with the name of the platform. For example, when targeting macOS use `macOS`, or 
     when targeting iOS use `iOS`.
     Make sure the build tool is set to: `/usr/bin/make` (default).
   - In the appeared "Info" tab of a newly created target, type in the "Directory" path under 
     the "External Build Tool Configuration":
     
     ```
     ${BUILD_DIR%Build/*}SourcePackages/checkouts/wireguard-apple/Sources/WireGuardKitGo
     ```
     
   - Switch to "Build Settings" and find `SDKROOT`.
     Type in `macosx` if you target macOS, or type in `iphoneos` if you target iOS.
   
3. Go to Xcode project settings and locate your network extension target and switch to 
   "Build Phases" tab.
   
   - Locate "Dependencies" section and hit "+" to add `WireGuardGoBridge<PLATFORM>` replacing 
     the `<PLATFORM>` placeholder with the name of platform matching the network extension 
     deployment target (i.e macOS or iOS).
     
   - Locate the "Link with binary libraries" section and hit "+" to add `WireGuardKit`.
   
4. In Xcode project settings, locate your main bundle app and switch to "Build Phases" tab. 
   Locate the "Link with binary libraries" section and hit "+" to add `WireGuardKit`.
   
5. iOS only: Locate Bitcode settings under your application target, Build settings -> Enable Bitcode, 
   change the corresponding value to "No".
   
Note that if you ship your app for both iOS and macOS, make sure to repeat the steps 2-4 twice, 
once per platform.

## Contributors

This app is a community effort. These people wrote code or translations that it includes, or that it builds on:

- [@bakulf](https://github.com/bakulf)
- [@cremenescu](https://github.com/cremenescu)
- [@eshiol](https://github.com/eshiol)
- [@fhriley](https://github.com/fhriley)
- [@gtalusan](https://github.com/gtalusan)
- [@kyranjamie](https://github.com/kyranjamie)
- [@luckman212](https://github.com/luckman212)
- [@r3code](https://github.com/r3code)
- [@rickythefox](https://github.com/rickythefox)
- [@robo5ive](https://github.com/robo5ive)
- [@sebastianlivoni](https://github.com/sebastianlivoni)
- [@slarew](https://github.com/slarew)
- [@stevejmason](https://github.com/stevejmason)
- [@yoandysse](https://github.com/yoandysse)

[CHANGELOG.md](CHANGELOG.md) says who contributed what. To contribute, open a pull request here.

## MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
