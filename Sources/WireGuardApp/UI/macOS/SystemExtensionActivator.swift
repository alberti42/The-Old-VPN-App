// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import SystemExtensions

/* Asks macOS to install the network extension, which is a system extension,
 * or to replace an installed one of another version. The first time, the user
 * has to allow it in System Settings → General → Login Items & Extensions.
 * macOS installs system extensions only from apps in /Applications. */
class SystemExtensionActivator: NSObject, OSSystemExtensionRequestDelegate {
    static let shared = SystemExtensionActivator()

    static var extensionIdentifier: String? {
        guard let appId = Bundle.main.bundleIdentifier else { return nil }
        return "\(appId).network-extension"
    }

    func activate() {
        guard let identifier = SystemExtensionActivator.extensionIdentifier else { return }
        wg_log(.info, message: "Requesting activation of system extension \(identifier)")
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        wg_log(.info, message: "Replacing system extension \(existing.bundleShortVersion) (\(existing.bundleVersion)) with \(ext.bundleShortVersion) (\(ext.bundleVersion))")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        wg_log(.info, staticMessage: "System extension needs approval in System Settings → General → Login Items & Extensions")
        ErrorPresenter.showErrorAlert(title: "Allow the system extension of The Old VPN App",
                                      message: "Open System Settings → General → Login Items & Extensions → Network Extensions, and switch on The Old VPN App. Tunnels cannot start until then.",
                                      from: nil)
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed:
            wg_log(.info, staticMessage: "System extension activated")
        case .willCompleteAfterReboot:
            wg_log(.info, staticMessage: "System extension will be activated after a restart")
        @unknown default:
            wg_log(.info, message: "System extension request finished with result \(result.rawValue)")
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        wg_log(.error, message: "System extension activation failed: \(error.localizedDescription)")
        ErrorPresenter.showErrorAlert(title: "Unable to install the system extension of The Old VPN App",
                                      message: "\(error.localizedDescription)\n\nmacOS installs system extensions only from apps in /Applications.",
                                      from: nil)
    }
}
