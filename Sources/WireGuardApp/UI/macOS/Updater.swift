// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Cocoa
import Sparkle

/* Software updates through Sparkle. Info.plist holds the appcast URL
 * (SUFeedURL), the public EdDSA key (SUPublicEDKey) and the interval between
 * automatic checks (SUScheduledCheckInterval, 7 days). Automatic checks are off
 * until the user turns on "Notify on New Updates" in the menu
 * (SUEnableAutomaticChecks is NO, so Sparkle does not ask on the second
 * launch); Sparkle keeps the user's choice in the app's user defaults. When a
 * check finds an update, Sparkle asks the user before it installs it
 * (SUAllowsAutomaticUpdates is NO, so Sparkle offers no silent install). The app
 * is sandboxed: Sparkle installs an update through its installer launcher
 * service (SUEnableInstallerLauncherService), which the app reaches through
 * the mach-lookup exceptions in WireGuard.entitlements. After an update the app
 * starts again and asks macOS to replace the system extension
 * (SystemExtensionActivator). */
class Updater: NSObject, SPUStandardUserDriverDelegate, NSMenuItemValidation {
    static let shared = Updater()

    private var controller: SPUStandardUpdaterController!

    /* The menu items "Check for Updates…" of the status menu and the app menu. */
    private var menuItems = NSHashTable<NSMenuItem>.weakObjects()

    /* The version of an update that an automatic check found and the user has
     * not looked at yet. The menu items name it. */
    private var pendingVersion: String? {
        didSet { updateMenuItemTitles() }
    }

    override private init() {
        super.init()
        controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: nil, userDriverDelegate: self)
    }

    func start() {
        controller.startUpdater()
    }

    func makeMenuItem() -> NSMenuItem {
        let item = NSMenuItem(title: "", action: #selector(checkForUpdates(_:)), keyEquivalent: "")
        item.target = self
        menuItems.add(item)
        updateMenuItemTitles()
        return item
    }

    /* The menu item "Notify on New Updates", checked while Sparkle
     * checks the feed once a week. */
    func makeAutomaticUpdatesMenuItem() -> NSMenuItem {
        let item = NSMenuItem(title: tr("macMenuNotifyOnNewUpdates"), action: #selector(toggleAutomaticChecks(_:)), keyEquivalent: "")
        item.target = self
        return item
    }

    @objc func toggleAutomaticChecks(_ sender: Any?) {
        controller.updater.automaticallyChecksForUpdates.toggle()
    }

    @objc func checkForUpdates(_ sender: Any?) {
        NSApp.activate(ignoringOtherApps: true)
        controller.checkForUpdates(sender)
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        if menuItem.action == #selector(checkForUpdates(_:)) {
            return controller.updater.canCheckForUpdates
        }
        if menuItem.action == #selector(toggleAutomaticChecks(_:)) {
            menuItem.state = controller.updater.automaticallyChecksForUpdates ? .on : .off
        }
        return true
    }

    private func updateMenuItemTitles() {
        let title = pendingVersion.map { tr(format: "macMenuUpdateAvailable (%@)", $0) } ?? tr("macMenuCheckForUpdates")
        for item in menuItems.allObjects {
            item.title = title
        }
    }

    // MARK: SPUStandardUserDriverDelegate

    /* The app has no Dock icon while its window is closed. With gentle
     * reminders, Sparkle shows an update found by an automatic check without
     * taking the focus, and the menu items offer it until the user opens it. */
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState) {
        guard !state.userInitiated else { return }
        pendingVersion = update.displayVersionString
    }

    func standardUserDriverDidReceiveUserAttention(forUpdate update: SUAppcastItem) {
        pendingVersion = nil
    }

    func standardUserDriverWillFinishUpdateSession() {
        pendingVersion = nil
    }

    /* Puts a reminder above the release notes, with links to GitHub's list of
     * the commits between the installed version and the update, to a new gist
     * and a new review issue (README.md, "Reviewing the code"), to the
     * update's release page, and to "Verifying a download" in README.md. The text and the links are built in the app, so
     * the appcast cannot change them. Sparkle calls this only for Markdown or
     * plain-text notes; publish-release.yml writes them as Markdown. */
    func standardUserDriverWillShowReleaseNotesText(_ releaseNotes: NSAttributedString, forUpdate update: SUAppcastItem, withBundleDisplayVersion bundleDisplayVersion: String, bundleVersion: String) -> NSAttributedString? {
        // The font Sparkle uses for the paragraphs of the notes.
        let font = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        let bold = NSFont.boldSystemFont(ofSize: NSFont.systemFontSize)
        let repository = "https://github.com/alberti42/The-Old-VPN-App"
        let commits = URL(string: "\(repository)/compare/v\(bundleDisplayVersion)...v\(update.displayVersionString)")!
        let release = URL(string: "\(repository)/releases/tag/v\(update.displayVersionString)")!
        let gist = URL(string: "https://gist.github.com")!
        let reviewIssue = URL(string: "\(repository)/issues/new?template=review.md")!
        let verifying = URL(string: "\(repository)#verifying-a-download")!

        let text = NSMutableAttributedString()
        func append(_ string: String, font: NSFont = font, link: URL? = nil) {
            var attributes: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: NSColor.textColor]
            if let link = link {
                attributes[.link] = link
                attributes[.foregroundColor] = nil
            }
            text.append(NSAttributedString(string: string, attributes: attributes))
        }
        append(tr("macUpdateReminderTitle") + " ", font: bold)
        append(tr("macUpdateReminderReview") + " ")
        append(tr("macUpdateReminderCommitsLink"), link: commits)
        append(". " + tr("macUpdateReminderCommitTitles") + "\n\n")
        append(tr("macUpdateReminderShare") + " ")
        append(tr("macUpdateReminderGistLink"), link: gist)
        append(" " + tr("macUpdateReminderShareAnd") + " ")
        append(tr("macUpdateReminderIssueLink"), link: reviewIssue)
        append(". " + tr("macUpdateReminderThanks") + "\n\n")
        append(tr("macUpdateReminderManual") + " ")
        append(tr("macUpdateReminderReleaseLink"), link: release)
        append(". " + tr("macUpdateReminderVerify") + " ")
        append(tr("macUpdateReminderVerifyLink"), link: verifying)
        append(".\n\n")
        text.append(releaseNotes)
        return text
    }
}
