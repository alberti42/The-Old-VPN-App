// SPDX-License-Identifier: MIT
// Copyright © 2018 WireGuard LLC. All Rights Reserved.

import Cocoa

class MainMenu: NSMenu {
    init() {
        super.init(title: "")
        addSubmenu(createApplicationMenu())
        addSubmenu(createFileMenu())
        addSubmenu(createEditMenu())
        addSubmenu(createTunnelMenu())
        addSubmenu(createWindowMenu())
    }

    required init(coder decoder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func addSubmenu(_ menu: NSMenu) {
        let menuItem = self.addItem(withTitle: "", action: nil, keyEquivalent: "")
        self.setSubmenu(menu, for: menuItem)
    }

    private func createApplicationMenu() -> NSMenu {
        let menu = NSMenu()

        let aboutMenuItem = menu.addItem(withTitle: tr("macMenuAbout"),
            action: #selector(AppDelegate.aboutClicked), keyEquivalent: "")
        aboutMenuItem.target = NSApp.delegate
        menu.addItem(Updater.shared.makeMenuItem())
        menu.addItem(Updater.shared.makeAutomaticUpdatesMenuItem())

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuViewLog"),
                     action: #selector(TunnelsListTableViewController.handleViewLogAction), keyEquivalent: "")

        let languageMenuItem = menu.addItem(withTitle: tr("macMenuLanguage"), action: nil, keyEquivalent: "")
        menu.setSubmenu(LanguageMenu.shared.makeMenu(), for: languageMenuItem)

        menu.addItem(NSMenuItem.separator())

        let hideMenuItem = menu.addItem(withTitle: tr("macMenuHideApp"),
                                        action: #selector(NSApplication.hide), keyEquivalent: "h")
        hideMenuItem.target = NSApp
        let hideOthersMenuItem = menu.addItem(withTitle: tr("macMenuHideOtherApps"),
                                              action: #selector(NSApplication.hideOtherApplications), keyEquivalent: "h")
        hideOthersMenuItem.keyEquivalentModifierMask = [.command, .option]
        hideOthersMenuItem.target = NSApp
        let showAllMenuItem = menu.addItem(withTitle: tr("macMenuShowAllApps"),
            action: #selector(NSApplication.unhideAllApplications), keyEquivalent: "")
        showAllMenuItem.target = NSApp

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuQuit"),
            action: #selector(AppDelegate.confirmAndQuit), keyEquivalent: "q")

        return menu
    }

    private func createFileMenu() -> NSMenu {
        let menu = NSMenu(title: tr("macMenuFile"))

        menu.addItem(withTitle: tr("macMenuAddEmptyTunnel"),
            action: #selector(TunnelsListTableViewController.handleAddEmptyTunnelAction), keyEquivalent: "n")
        menu.addItem(withTitle: tr("macMenuImportTunnels"),
            action: #selector(TunnelsListTableViewController.handleImportTunnelAction), keyEquivalent: "o")

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuExportTunnels"),
            action: #selector(TunnelsListTableViewController.handleExportTunnelsAction), keyEquivalent: "")

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuCloseWindow"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")

        return menu
    }

    private func createEditMenu() -> NSMenu {
        let menu = NSMenu(title: tr("macMenuEdit"))

        menu.addItem(withTitle: "", action: #selector(UndoActionRespondable.undo(_:)), keyEquivalent: "z")
        menu.addItem(withTitle: "", action: #selector(UndoActionRespondable.redo(_:)), keyEquivalent: "Z")

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuCut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        menu.addItem(withTitle: tr("macMenuCopy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        menu.addItem(withTitle: tr("macMenuPaste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuSelectAll"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        return menu
    }

    private func createTunnelMenu() -> NSMenu {
        let menu = NSMenu(title: tr("macMenuTunnel"))

        menu.addItem(withTitle: tr("macMenuToggleStatus"), action: #selector(TunnelDetailTableViewController.handleToggleActiveStatusAction), keyEquivalent: "t")

        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: tr("macMenuEditTunnel"), action: #selector(TunnelDetailTableViewController.handleEditTunnelAction), keyEquivalent: "e")
        menu.addItem(withTitle: tr("macMenuDeleteSelected"), action: #selector(TunnelsListTableViewController.handleRemoveTunnelAction), keyEquivalent: "")

        return menu
    }

    private func createWindowMenu() -> NSMenu {
        let menu = NSMenu(title: tr("macMenuWindow"))

        menu.addItem(withTitle: tr("macMenuMinimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        menu.addItem(withTitle: tr("macMenuZoom"), action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")

        menu.addItem(NSMenuItem.separator())

        let fullScreenMenuItem = menu.addItem(withTitle: "", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        fullScreenMenuItem.keyEquivalentModifierMask = [.command, .control]

        return menu
    }
}

/// Lets the user pick the app's language independently of the system
/// language. The choice is stored in the app's `AppleLanguages` default,
/// the same setting macOS uses for per-app languages in System Settings,
/// and takes effect after the app is relaunched.
class LanguageMenu: NSObject {
    static let shared = LanguageMenu()

    private static let appleLanguagesKey = "AppleLanguages"

    /// Localizations shipped in the app bundle, sorted by their native name.
    private var availableLanguages: [(code: String, name: String)] {
        // English lives in Base.lproj, so make sure it is offered.
        var codes = Set(Bundle.main.localizations.filter { $0 != "Base" })
        codes.insert("en")
        return codes
            .map { code -> (code: String, name: String) in
                let locale = Locale(identifier: code)
                let name = locale.localizedString(forIdentifier: code) ?? code
                return (code, name.prefix(1).uppercased() + name.dropFirst())
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// The language explicitly chosen for this app, or nil when following the system.
    private var selectedLanguage: String? {
        guard UserDefaults.standard.persistentDomain(forName: Bundle.main.bundleIdentifier ?? "")?[Self.appleLanguagesKey] != nil else {
            return nil
        }
        guard let preferred = UserDefaults.standard.array(forKey: Self.appleLanguagesKey) as? [String] else { return nil }
        // System Settings stores codes with a region, such as es-ES, which the app shows in es.
        return Bundle.preferredLocalizations(from: availableLanguages.map { $0.code }, forPreferences: preferred).first
    }

    func makeMenu() -> NSMenu {
        let menu = NSMenu(title: tr("macMenuLanguage"))
        let selected = selectedLanguage

        let systemItem = menu.addItem(withTitle: tr("macMenuLanguageSystem"), action: #selector(languageSelected(_:)), keyEquivalent: "")
        systemItem.target = self
        systemItem.representedObject = nil
        systemItem.state = selected == nil ? .on : .off

        menu.addItem(NSMenuItem.separator())

        for language in availableLanguages {
            let item = menu.addItem(withTitle: language.name, action: #selector(languageSelected(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = language.code
            item.state = selected == language.code ? .on : .off
        }
        return menu
    }

    @objc private func languageSelected(_ sender: NSMenuItem) {
        let code = sender.representedObject as? String
        guard code != selectedLanguage else { return }

        if let code = code {
            UserDefaults.standard.set([code], forKey: Self.appleLanguagesKey)
        } else {
            UserDefaults.standard.removeObject(forKey: Self.appleLanguagesKey)
        }
        UserDefaults.standard.synchronize()

        if let menu = sender.menu {
            for item in menu.items {
                item.state = (item.representedObject as? String) == code && !item.isSeparatorItem ? .on : .off
            }
        }

        let alert = NSAlert()
        alert.messageText = tr("macAlertLanguageChangedTitle")
        alert.informativeText = tr("macAlertLanguageChangedInfo")
        alert.addButton(withTitle: tr("macAlertLanguageRelaunchNow"))
        alert.addButton(withTitle: tr("macAlertLanguageRelaunchLater"))
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn {
            relaunch()
        }
    }

    /// Relaunch the app. Active tunnels run in the network extension and stay up.
    private func relaunch() {
        let bundlePath = Bundle.main.bundlePath
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "sleep 1; /usr/bin/open \"$0\"", bundlePath]
        try? task.run()
        NSApp.terminate(nil)
    }
}

@objc protocol UndoActionRespondable {
    func undo(_ sender: AnyObject)
    func redo(_ sender: AnyObject)
}
