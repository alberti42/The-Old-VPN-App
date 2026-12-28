// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import UIKit

/// Creates the window and handles its events. Apps built with the iOS 27 SDK
/// must use the scene life cycle: iOS stops them at launch otherwise.
class SceneDelegate: UIResponder, UIWindowSceneDelegate {

    /// The activity that records which tunnel was displayed, so that iOS can
    /// show it again when it recreates the scene.
    private static let showTunnelActivityType = "\(Bundle.main.bundleIdentifier ?? "").show-tunnel"
    private static let tunnelNameKey = "tunnelName"

    var window: UIWindow?
    private var mainVC: MainViewController?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }

        let mainVC = MainViewController()
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = mainVC
        window.makeKeyAndVisible()
        self.window = window
        self.mainVC = mainVC

        if !connectionOptions.urlContexts.isEmpty {
            mainVC.importFromDisposableFiles(urls: connectionOptions.urlContexts.map { $0.url })
        } else if let shortcutItem = connectionOptions.shortcutItem {
            _ = perform(shortcutItem)
        } else if let activity = session.stateRestorationActivity, activity.activityType == Self.showTunnelActivityType,
                  let tunnelName = activity.userInfo?[Self.tunnelNameKey] as? String {
            mainVC.showTunnelDetailForTunnel(named: tunnelName, animated: false, shouldToggleStatus: false)
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        mainVC?.importFromDisposableFiles(urls: URLContexts.map { $0.url })
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        mainVC?.refreshTunnelConnectionStatuses()
    }

    func sceneWillResignActive(_ scene: UIScene) {
        guard let allTunnelNames = mainVC?.allTunnelNames() else { return }
        UIApplication.shared.shortcutItems = QuickActionItem.createItems(allTunnelNames: allTunnelNames)
    }

    func windowScene(_ windowScene: UIWindowScene, performActionFor shortcutItem: UIApplicationShortcutItem, completionHandler: @escaping (Bool) -> Void) {
        completionHandler(perform(shortcutItem))
    }

    func stateRestorationActivity(for scene: UIScene) -> NSUserActivity? {
        guard let tunnelName = mainVC?.displayedTunnelName() else { return nil }
        let activity = NSUserActivity(activityType: Self.showTunnelActivityType)
        activity.addUserInfoEntries(from: [Self.tunnelNameKey: tunnelName])
        return activity
    }

    /// Shows the tunnel of a Home Screen quick action, and starts or stops it.
    private func perform(_ shortcutItem: UIApplicationShortcutItem) -> Bool {
        guard shortcutItem.type == QuickActionItem.type else { return false }
        mainVC?.showTunnelDetailForTunnel(named: shortcutItem.localizedTitle, animated: false, shouldToggleStatus: true)
        return true
    }
}
