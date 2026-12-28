// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import NetworkExtension
import os.log

protocol TunnelsManagerListDelegate: AnyObject {
    func tunnelAdded(at index: Int)
    func tunnelModified(at index: Int)
    func tunnelMoved(from oldIndex: Int, to newIndex: Int)
    func tunnelRemoved(at index: Int, tunnel: TunnelContainer)
}

protocol TunnelsManagerActivationDelegate: AnyObject {
    func tunnelActivationAttemptFailed(tunnel: TunnelContainer, error: TunnelsManagerActivationAttemptError) // startTunnel wasn't called or failed
    func tunnelActivationAttemptSucceeded(tunnel: TunnelContainer) // startTunnel succeeded
    func tunnelActivationFailed(tunnel: TunnelContainer, error: TunnelsManagerActivationError) // status didn't change to connected
    func tunnelActivationSucceeded(tunnel: TunnelContainer) // status changed to connected
}

class TunnelsManager {
    private var tunnels: [TunnelContainer]
    weak var tunnelsListDelegate: TunnelsManagerListDelegate?
    weak var activationDelegate: TunnelsManagerActivationDelegate?
    private var statusObservationToken: NotificationToken?
    #if os(iOS)
    private var waiteeObservationToken: NSKeyValueObservation?
    #endif
    private var configurationsObservationToken: NotificationToken?

    init(tunnelProviders: [NETunnelProviderManager]) {
        tunnels = tunnelProviders.map { TunnelContainer(tunnel: $0) }.sorted { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
        startObservingTunnelStatuses()
        startObservingTunnelConfigurations()
    }

    static func create(completionHandler: @escaping (Result<TunnelsManager, TunnelsManagerError>) -> Void) {
        #if targetEnvironment(simulator)
        completionHandler(.success(TunnelsManager(tunnelProviders: MockTunnels.createMockTunnels())))
        #else
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                wg_log(.error, message: "Failed to load tunnel provider managers: \(error)")
                completionHandler(.failure(TunnelsManagerError.systemErrorOnListingTunnels(systemError: error)))
                return
            }

            var tunnelManagers = managers ?? []
            var refs: Set<Data> = []
            var tunnelNames: Set<String> = []
            for (index, tunnelManager) in tunnelManagers.enumerated().reversed() {
                if let tunnelName = tunnelManager.localizedDescription {
                    tunnelNames.insert(tunnelName)
                }
                guard let proto = tunnelManager.protocolConfiguration as? NETunnelProviderProtocol else { continue }
                if proto.migrateConfigurationIfNeeded(called: tunnelManager.localizedDescription ?? "unknown") {
                    tunnelManager.saveToPreferences { _ in }
                }
                #if os(iOS)
                let passwordRef = proto.verifyConfigurationReference() ? proto.passwordReference : nil
                #elseif os(macOS)
                let passwordRef: Data?
                if proto.providerConfiguration?["UID"] as? uid_t == getuid() {
                    passwordRef = proto.verifyConfigurationReference() ? proto.passwordReference : nil
                } else {
                    passwordRef = proto.passwordReference // To handle multiple users in macOS, we skip verifying
                }
                #else
                #error("Unimplemented")
                #endif
                if let ref = passwordRef {
                    refs.insert(ref)
                } else {
                    wg_log(.info, message: "Removing orphaned tunnel with non-verifying keychain entry: \(tunnelManager.localizedDescription ?? "<unknown>")")
                    tunnelManager.removeFromPreferences { _ in }
                    tunnelManagers.remove(at: index)
                }
            }
            #if os(iOS)
            Keychain.deleteReferences(except: refs)
            RecentTunnelsTracker.cleanupTunnels(except: tunnelNames)
            completionHandler(.success(TunnelsManager(tunnelProviders: tunnelManagers)))
            #else
            let tunnelsManager = TunnelsManager(tunnelProviders: tunnelManagers)
            tunnelsManager.addTunnelsWithoutVPNEntry()
            Keychain.deleteReferences(except: refs.union(savedTunnels.map { $0.reference }))
            tunnelsManager.saveTunnels()
            completionHandler(.success(tunnelsManager))
            #endif
        }
        #endif
    }

    #if os(macOS)
    /// The names and keychain references of this user's tunnels when the app
    /// last changed or loaded them. The keychain alone does not tell: macOS
    /// can refuse to delete an entry, so it may contain deleted tunnels.
    private static let savedTunnelsKey = "Tunnels"

    private static var savedTunnels: [(name: String, reference: Data)] {
        return (UserDefaults.standard.array(forKey: savedTunnelsKey) ?? []).compactMap { entry in
            guard let entry = entry as? [String: Any], let name = entry["name"] as? String, let reference = entry["reference"] as? Data else { return nil }
            return (name: name, reference: reference)
        }
    }

    /// Tunnels of this user that the app cannot show: their configuration could
    /// not be read at launch, for example because the keychain was locked, or
    /// another user has a VPN entry of the same name. They stay saved, so that
    /// the next launch tries again and does not delete their keys.
    private var hiddenTunnels: [(name: String, reference: Data)] = []

    private func saveTunnels() {
        var entries: [[String: Any]] = tunnels.filter { $0.isTunnelAvailableToUser }.compactMap { tunnel in
            guard let reference = tunnel.tunnelProvider.protocolConfiguration?.passwordReference else { return nil }
            return ["name": tunnel.name, "reference": reference]
        }
        // A new tunnel of this user replaces the hidden one of the same name.
        hiddenTunnels.removeAll { hidden in tunnels.contains { $0.name == hidden.name && $0.isTunnelAvailableToUser } }
        entries += hiddenTunnels.map { ["name": $0.name, "reference": $0.reference] }
        UserDefaults.standard.set(entries, forKey: TunnelsManager.savedTunnelsKey)
    }

    /// Adds the saved tunnels whose VPN entry was deleted outside the app: by
    /// the user in System Settings, or by macOS when the app was moved to the
    /// Trash.
    private func addTunnelsWithoutVPNEntry() {
        for (name, reference) in TunnelsManager.savedTunnels {
            guard Keychain.verifyReference(called: reference) else { continue }
            if let tunnel = tunnels.first(where: { $0.name == name }) {
                if !tunnel.isTunnelAvailableToUser {
                    wg_log(.error, message: "Another user has a tunnel called '\(name)'")
                    hiddenTunnels.append((name: name, reference: reference))
                }
                continue
            }
            guard let wgQuickConfig = Keychain.openReference(called: reference),
                  let tunnelConfiguration = try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig, called: name),
                  let proto = NETunnelProviderProtocol(tunnelConfiguration: tunnelConfiguration, passwordReference: reference) else {
                wg_log(.error, message: "Unable to read the configuration of tunnel '\(name)', which has no VPN entry")
                hiddenTunnels.append((name: name, reference: reference))
                continue
            }
            wg_log(.info, message: "Tunnel '\(name)' has no VPN entry")
            let tunnel = TunnelContainer(tunnel: NETunnelProviderManager(unsavedEntryFor: name, protocolConfiguration: proto, onDemandRules: nil))
            tunnel.hasVPNEntry = false
            tunnels.append(tunnel)
        }
        tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
    }

    /// Keeps a tunnel of this user whose VPN entry was deleted outside the app.
    /// Returns false if the app itself deleted the tunnel, and with it its key.
    private func keepWithoutVPNEntry(_ tunnel: TunnelContainer) -> Bool {
        guard tunnel.isTunnelAvailableToUser,
              let proto = tunnel.tunnelProvider.protocolConfiguration as? NETunnelProviderProtocol,
              proto.verifyConfigurationReference() else { return false }
        guard tunnel.hasVPNEntry else { return true }
        wg_log(.info, message: "The VPN entry of tunnel '\(tunnel.name)' was deleted outside the app")
        tunnel.isAttemptingActivation = false
        tunnel.hasVPNEntry = false
        tunnel.tunnelProvider = NETunnelProviderManager(unsavedEntryFor: tunnel.name, protocolConfiguration: proto, onDemandRules: tunnel.tunnelProvider.onDemandRules)
        tunnel.status = .inactive
        return true
    }
    #endif

    func reload() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            if let error = error {
                wg_log(.error, message: "Failed to reload tunnel provider managers: \(error)")
                return
            }

            let loadedTunnelProviders = managers ?? []

            for (index, currentTunnel) in self.tunnels.enumerated().reversed() {
                if !loadedTunnelProviders.contains(where: { $0.isEquivalentTo(currentTunnel) }) {
                    // Tunnel was deleted outside the app
                    #if os(macOS)
                    if self.keepWithoutVPNEntry(currentTunnel) { continue }
                    #endif
                    self.tunnels.remove(at: index)
                    self.tunnelsListDelegate?.tunnelRemoved(at: index, tunnel: currentTunnel)
                }
            }
            for loadedTunnelProvider in loadedTunnelProviders {
                if let matchingTunnel = self.tunnels.first(where: { loadedTunnelProvider.isEquivalentTo($0) }) {
                    #if os(macOS)
                    let ownReference = matchingTunnel.isTunnelAvailableToUser ? matchingTunnel.tunnelProvider.protocolConfiguration?.passwordReference : nil
                    #endif
                    matchingTunnel.tunnelProvider = loadedTunnelProvider
                    #if os(macOS)
                    matchingTunnel.hasVPNEntry = true
                    if let reference = ownReference, !matchingTunnel.isTunnelAvailableToUser {
                        // The VPN entry was deleted, and another user added one of the same name.
                        self.hiddenTunnels.append((name: matchingTunnel.name, reference: reference))
                    }
                    #endif
                    matchingTunnel.refreshStatus()
                } else {
                    // Tunnel was added outside the app
                    if let proto = loadedTunnelProvider.protocolConfiguration as? NETunnelProviderProtocol {
                        if proto.migrateConfigurationIfNeeded(called: loadedTunnelProvider.localizedDescription ?? "unknown") {
                            loadedTunnelProvider.saveToPreferences { _ in }
                        }
                    }
                    let tunnel = TunnelContainer(tunnel: loadedTunnelProvider)
                    self.tunnels.append(tunnel)
                    self.tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
                    self.tunnelsListDelegate?.tunnelAdded(at: self.tunnels.firstIndex(of: tunnel)!)
                }
            }
            #if os(macOS)
            self.saveTunnels()
            #endif
        }
    }

    func add(tunnelConfiguration: TunnelConfiguration, onDemandOption: ActivateOnDemandOption = .off, completionHandler: @escaping (Result<TunnelContainer, TunnelsManagerError>) -> Void) {
        let tunnelName = tunnelConfiguration.name ?? ""
        if tunnelName.isEmpty {
            completionHandler(.failure(TunnelsManagerError.tunnelNameEmpty))
            return
        }

        if tunnels.contains(where: { $0.name == tunnelName }) {
            completionHandler(.failure(TunnelsManagerError.tunnelAlreadyExistsWithThatName))
            return
        }

        let tunnelProviderManager = NETunnelProviderManager()
        guard tunnelProviderManager.setTunnelConfiguration(tunnelConfiguration) else {
            completionHandler(.failure(TunnelsManagerError.systemErrorOnAddTunnel(systemError: NEVPNError(.configurationReadWriteFailed))))
            return
        }
        tunnelProviderManager.isEnabled = true

        onDemandOption.apply(on: tunnelProviderManager)

        let activeTunnel = tunnels.first { $0.status == .active || $0.status == .activating }

        tunnelProviderManager.saveToPreferences { [weak self] error in
            if let error = error {
                wg_log(.error, message: "Add: Saving configuration failed: \(error)")
                (tunnelProviderManager.protocolConfiguration as? NETunnelProviderProtocol)?.destroyConfigurationReference()
                completionHandler(.failure(TunnelsManagerError.systemErrorOnAddTunnel(systemError: error)))
                return
            }

            guard let self = self else { return }

            #if os(iOS)
            // HACK: In iOS, adding a tunnel causes deactivation of any currently active tunnel.
            // This is an ugly hack to reactivate the tunnel that has been deactivated like that.
            if let activeTunnel = activeTunnel {
                if activeTunnel.status == .inactive || activeTunnel.status == .deactivating {
                    self.startActivation(of: activeTunnel)
                }
                if activeTunnel.status == .active || activeTunnel.status == .activating {
                    activeTunnel.status = .restarting
                }
            }
            #endif

            let tunnel = TunnelContainer(tunnel: tunnelProviderManager)
            self.tunnels.append(tunnel)
            self.tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
            #if os(macOS)
            self.saveTunnels()
            #endif
            self.tunnelsListDelegate?.tunnelAdded(at: self.tunnels.firstIndex(of: tunnel)!)
            completionHandler(.success(tunnel))
        }
    }

    func addMultiple(tunnelConfigurations: [TunnelConfiguration], completionHandler: @escaping (UInt, TunnelsManagerError?) -> Void) {
        // Temporarily pause observation of changes to VPN configurations to prevent the feedback
        // loop that causes `reload()` to be called on each newly added tunnel, which significantly
        // impacts performance.
        configurationsObservationToken = nil

        self.addMultiple(tunnelConfigurations: ArraySlice(tunnelConfigurations), numberSuccessful: 0, lastError: nil) { [weak self] numSucceeded, error in
            completionHandler(numSucceeded, error)

            // Restart observation of changes to VPN configrations.
            self?.startObservingTunnelConfigurations()

            // Force reload all configurations to make sure that all tunnels are up to date.
            self?.reload()
        }
    }

    private func addMultiple(tunnelConfigurations: ArraySlice<TunnelConfiguration>, numberSuccessful: UInt, lastError: TunnelsManagerError?, completionHandler: @escaping (UInt, TunnelsManagerError?) -> Void) {
        guard let head = tunnelConfigurations.first else {
            completionHandler(numberSuccessful, lastError)
            return
        }
        let tail = tunnelConfigurations.dropFirst()
        add(tunnelConfiguration: head) { [weak self, tail] result in
            DispatchQueue.main.async {
                var numberSuccessfulCount = numberSuccessful
                var lastError: TunnelsManagerError?
                switch result {
                case .failure(let error):
                    lastError = error
                case .success:
                    numberSuccessfulCount = numberSuccessful + 1
                }
                self?.addMultiple(tunnelConfigurations: tail, numberSuccessful: numberSuccessfulCount, lastError: lastError, completionHandler: completionHandler)
            }
        }
    }

    func modify(tunnel: TunnelContainer, tunnelConfiguration: TunnelConfiguration,
                onDemandOption: ActivateOnDemandOption,
                shouldEnsureOnDemandEnabled: Bool = false,
                completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let tunnelName = tunnelConfiguration.name ?? ""
        if tunnelName.isEmpty {
            completionHandler(TunnelsManagerError.tunnelNameEmpty)
            return
        }

        let tunnelProviderManager = tunnel.tunnelProvider

        let isIntroducingOnDemandRules = (tunnelProviderManager.onDemandRules ?? []).isEmpty && onDemandOption != .off
        if isIntroducingOnDemandRules && tunnel.status != .inactive && tunnel.status != .deactivating {
            tunnel.onDeactivated = { [weak self] in
                self?.modify(tunnel: tunnel, tunnelConfiguration: tunnelConfiguration,
                             onDemandOption: onDemandOption, shouldEnsureOnDemandEnabled: true,
                             completionHandler: completionHandler)
            }
            self.startDeactivation(of: tunnel)
            return
        } else {
            tunnel.onDeactivated = nil
        }

        let oldName = tunnelProviderManager.localizedDescription ?? ""
        let isNameChanged = tunnelName != oldName
        if isNameChanged {
            guard !tunnels.contains(where: { $0.name == tunnelName }) else {
                completionHandler(TunnelsManagerError.tunnelAlreadyExistsWithThatName)
                return
            }
            tunnel.name = tunnelName
        }

        let restoreOldSettings = tunnelProviderManager.settingsRestorer()
        let oldProto = tunnelProviderManager.protocolConfiguration as? NETunnelProviderProtocol

        var isTunnelConfigurationChanged = false
        if tunnelProviderManager.tunnelConfiguration != tunnelConfiguration {
            guard tunnelProviderManager.setTunnelConfiguration(tunnelConfiguration) else {
                if isNameChanged { tunnel.name = oldName }
                completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: NEVPNError(.configurationReadWriteFailed)))
                return
            }
            isTunnelConfigurationChanged = true
        } else if tunnelProviderManager.tunnelConfiguration?.asWgQuickConfig() != tunnelConfiguration.asWgQuickConfig() {
            // Only comments or the layout differ: an active tunnel keeps running.
            guard tunnelProviderManager.replaceText(of: tunnelConfiguration) else {
                completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: NEVPNError(.configurationReadWriteFailed)))
                return
            }
        }
        tunnelProviderManager.isEnabled = true

        let isActivatingOnDemand = !tunnelProviderManager.isOnDemandEnabled && shouldEnsureOnDemandEnabled
        onDemandOption.apply(on: tunnelProviderManager)
        if shouldEnsureOnDemandEnabled {
            tunnelProviderManager.isOnDemandEnabled = true
        }
        #if os(macOS)
        // macOS must not start the tunnel before the extension has the new
        // configuration: setOnDemandEnabled() hands it over, then enables on-demand.
        let isOnDemandDelayed = tunnelProviderManager.isOnDemandEnabled && (isTunnelConfigurationChanged || isActivatingOnDemand)
        if isOnDemandDelayed { tunnelProviderManager.isOnDemandEnabled = false }
        #endif

        tunnelProviderManager.saveToPreferences { [weak self] error in
            if let error = error {
                wg_log(.error, message: "Modify: Saving configuration failed: \(error)")
                // Both keychain entries stay. The next launch deletes the one
                // that the VPN entry does not refer to.
                restoreOldSettings()
                if isNameChanged { tunnel.name = oldName }
                completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                return
            }
            if isTunnelConfigurationChanged {
                oldProto?.destroyConfigurationReference()
            }
            guard let self = self else { return }
            #if os(macOS)
            self.saveTunnels()
            #endif
            if isNameChanged {
                let oldIndex = self.tunnels.firstIndex(of: tunnel)!
                self.tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
                let newIndex = self.tunnels.firstIndex(of: tunnel)!
                #if os(macOS)
                self.previousTunnelNames = self.previousTunnelNames.map { $0 == oldName ? tunnelName : $0 }
                #endif
                self.tunnelsListDelegate?.tunnelMoved(from: oldIndex, to: newIndex)
                #if os(iOS)
                RecentTunnelsTracker.handleTunnelRenamed(oldName: oldName, newName: tunnelName)
                #endif
            }
            self.tunnelsListDelegate?.tunnelModified(at: self.tunnels.firstIndex(of: tunnel)!)

            if isTunnelConfigurationChanged {
                if tunnel.status == .active || tunnel.status == .activating || tunnel.status == .reasserting {
                    #if os(macOS)
                    tunnel.isOnDemandEnabledBeforeRestart = isOnDemandDelayed
                    #endif
                    // Turn off the tunnel, and then turn it back on, so the changes are made effective
                    tunnel.status = .restarting
                    (tunnel.tunnelProvider.connection as? NETunnelProviderSession)?.stopTunnel()
                }
            }

            #if os(macOS)
            if isOnDemandDelayed {
                if tunnel.status == .restarting {
                    completionHandler(nil)
                } else {
                    self.setOnDemandEnabled(true, on: tunnel, completionHandler: completionHandler)
                }
                return
            }
            #endif

            if isActivatingOnDemand {
                // Reload tunnel after saving.
                // Without this, the tunnel stopes getting updates on the tunnel status from iOS.
                tunnelProviderManager.loadFromPreferences { error in
                    tunnel.isActivateOnDemandEnabled = tunnelProviderManager.isOnDemandEnabled
                    if let error = error {
                        wg_log(.error, message: "Modify: Re-loading after saving configuration failed: \(error)")
                        completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                    } else {
                        completionHandler(nil)
                    }
                }
            } else {
                completionHandler(nil)
            }
        }
    }

    func remove(tunnel: TunnelContainer, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let tunnelProviderManager = tunnel.tunnelProvider
        #if os(macOS)
        let ownProto = tunnel.isTunnelAvailableToUser ? tunnelProviderManager.protocolConfiguration as? NETunnelProviderProtocol : nil
        #elseif os(iOS)
        let ownProto = tunnelProviderManager.protocolConfiguration as? NETunnelProviderProtocol
        #else
        #error("Unimplemented")
        #endif
        let finish: (Error?) -> Void = { [weak self] error in
            if let error = error {
                wg_log(.error, message: "Remove: Saving configuration failed: \(error)")
                completionHandler(TunnelsManagerError.systemErrorOnRemoveTunnel(systemError: error))
                return
            }
            ownProto?.destroyConfigurationReference()
            if let self = self, let index = self.tunnels.firstIndex(of: tunnel) {
                self.tunnels.remove(at: index)
                #if os(macOS)
                self.saveTunnels()
                #endif
                self.tunnelsListDelegate?.tunnelRemoved(at: index, tunnel: tunnel)
            }
            completionHandler(nil)

            #if os(iOS)
            RecentTunnelsTracker.handleTunnelRemoved(tunnelName: tunnel.name)
            #endif
        }
        #if os(macOS)
        guard tunnel.hasVPNEntry else {
            finish(nil)
            return
        }
        #endif
        tunnelProviderManager.removeFromPreferences(completionHandler: finish)
    }

    func removeMultiple(tunnels: [TunnelContainer], completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        // Temporarily pause observation of changes to VPN configurations to prevent the feedback
        // loop that causes `reload()` to be called for each removed tunnel, which significantly
        // impacts performance.
        configurationsObservationToken = nil

        removeMultiple(tunnels: ArraySlice(tunnels)) { [weak self] error in
            completionHandler(error)

            // Restart observation of changes to VPN configrations.
            self?.startObservingTunnelConfigurations()

            // Force reload all configurations to make sure that all tunnels are up to date.
            self?.reload()
        }
    }

    private func removeMultiple(tunnels: ArraySlice<TunnelContainer>, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        guard let head = tunnels.first else {
            completionHandler(nil)
            return
        }
        let tail = tunnels.dropFirst()
        remove(tunnel: head) { [weak self, tail] error in
            DispatchQueue.main.async {
                if let error = error {
                    completionHandler(error)
                } else {
                    self?.removeMultiple(tunnels: tail, completionHandler: completionHandler)
                }
            }
        }
    }

    func setOnDemandEnabled(_ isOnDemandEnabled: Bool, on tunnel: TunnelContainer, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let tunnelProviderManager = tunnel.tunnelProvider
        let isCurrentlyEnabled = (tunnelProviderManager.isOnDemandEnabled && tunnelProviderManager.isEnabled)
        guard isCurrentlyEnabled != isOnDemandEnabled else {
            completionHandler(nil)
            return
        }
        #if os(macOS)
        if isOnDemandEnabled {
            handOverConfiguration(of: tunnel) { [weak self] error in
                if let error = error {
                    completionHandler(error)
                } else {
                    self?.saveOnDemandEnabled(true, on: tunnel, completionHandler: completionHandler)
                }
            }
            return
        }
        #endif
        saveOnDemandEnabled(isOnDemandEnabled, on: tunnel, completionHandler: completionHandler)
    }

    #if os(macOS)
    /// Gives the extension the configuration, which it cannot read from the
    /// keychain when macOS starts the tunnel. macOS must know the entry as
    /// enabled before.
    private func handOverConfiguration(of tunnel: TunnelContainer, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let tunnelProviderManager = tunnel.tunnelProvider
        let load = {
            tunnelProviderManager.loadFromPreferences { error in
                if let error = error {
                    wg_log(.error, message: "Hand over configuration: Loading failed: \(error)")
                    completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                    return
                }
                tunnel.storeConfigurationInExtension { completionHandler(nil) }
            }
        }
        guard !tunnelProviderManager.isEnabled else {
            load()
            return
        }
        tunnelProviderManager.isEnabled = true
        tunnelProviderManager.isOnDemandEnabled = false
        tunnelProviderManager.saveToPreferences { error in
            if let error = error {
                wg_log(.error, message: "Hand over configuration: Saving failed: \(error)")
                completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                return
            }
            load()
        }
    }
    #endif

    private func saveOnDemandEnabled(_ isOnDemandEnabled: Bool, on tunnel: TunnelContainer, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let tunnelProviderManager = tunnel.tunnelProvider
        let isActivatingOnDemand = !tunnelProviderManager.isOnDemandEnabled && isOnDemandEnabled
        tunnelProviderManager.isOnDemandEnabled = isOnDemandEnabled
        tunnelProviderManager.isEnabled = true
        tunnelProviderManager.saveToPreferences { error in
            if let error = error {
                wg_log(.error, message: "Modify On-Demand: Saving configuration failed: \(error)")
                completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                return
            }
            if isActivatingOnDemand {
                // If we're enabling on-demand, we want to make sure the tunnel is enabled.
                // If not enabled, the OS will not turn the tunnel on/off based on our rules.
                tunnelProviderManager.loadFromPreferences { error in
                    // isActivateOnDemandEnabled will get changed in reload(), but no harm in setting it here too
                    tunnel.isActivateOnDemandEnabled = tunnelProviderManager.isOnDemandEnabled
                    if let error = error {
                        wg_log(.error, message: "Modify On-Demand: Re-loading after saving configuration failed: \(error)")
                        completionHandler(TunnelsManagerError.systemErrorOnModifyTunnel(systemError: error))
                        return
                    }
                    completionHandler(nil)
                }
            } else {
                completionHandler(nil)
            }
        }
    }

    func numberOfTunnels() -> Int {
        return tunnels.count
    }

    func tunnel(at index: Int) -> TunnelContainer {
        return tunnels[index]
    }

    func mapTunnels<T>(transform: (TunnelContainer) throws -> T) rethrows -> [T] {
        return try tunnels.map(transform)
    }

    func index(of tunnel: TunnelContainer) -> Int? {
        return tunnels.firstIndex(of: tunnel)
    }

    func tunnel(named tunnelName: String) -> TunnelContainer? {
        return tunnels.first { $0.name == tunnelName }
    }

    func waitingTunnel() -> TunnelContainer? {
        return tunnels.first { $0.status == .waiting }
    }

    func tunnelInOperation() -> TunnelContainer? {
        if let waitingTunnelObject = waitingTunnel() {
            return waitingTunnelObject
        }
        return tunnels.first { $0.status != .inactive }
    }

    func tunnelsInOperation() -> [TunnelContainer] {
        #if os(macOS)
        // On multi-user systems the tunnels list retains other users'
        // tunnels; those are not this user's to display or deactivate.
        return tunnels.filter { $0.status != .inactive && $0.isTunnelAvailableToUser }
        #else
        return tunnels.filter { $0.status != .inactive }
        #endif
    }

    #if os(macOS)
    /// The names of the tunnels that ran together when a tunnel was last
    /// switched on, all were switched off at once, or the app quit. Switching
    /// off one after the other keeps them all.
    private static let previousTunnelNamesKey = "PreviousTunnels"

    private var previousTunnelNames: [String] {
        get { return UserDefaults.standard.stringArray(forKey: TunnelsManager.previousTunnelNamesKey) ?? [] }
        set(value) { UserDefaults.standard.set(value, forKey: TunnelsManager.previousTunnelNamesKey) }
    }

    /// These tunnels, if no tunnel is on. Otherwise, those that are on have
    /// replaced them.
    var previousTunnels: [TunnelContainer] {
        guard tunnelsInOperation().isEmpty else { return [] }
        return previousTunnelNames.compactMap { tunnel(named: $0) }.filter { $0.status == .inactive && !$0.isActivateOnDemandEnabled && $0.isTunnelAvailableToUser }
    }

    func rememberTunnelsInOperation() {
        let names = tunnelsInOperation().filter { $0.status != .deactivating }.map { $0.name }
        if !names.isEmpty {
            previousTunnelNames = names
        }
    }

    func startActivationOfPreviousTunnels() {
        switchOn(previousTunnels)
    }

    /// Switches on those of the tunnels that are off. For a tunnel with
    /// on-demand rules, this enables on-demand activation.
    func switchOn(_ tunnels: [TunnelContainer]) {
        for tunnel in tunnels where self.tunnels.contains(tunnel) && tunnel.canBeSwitchedOn {
            if tunnel.hasOnDemandRules {
                setOnDemandEnabled(true, on: tunnel) { _ in }
            } else {
                startActivation(of: tunnel)
            }
        }
    }

    /// Switches off those of the tunnels that are on. On-demand activation is
    /// disabled first, because macOS would otherwise start the tunnel again.
    func switchOff(_ tunnels: [TunnelContainer]) {
        for tunnel in tunnels where self.tunnels.contains(tunnel) && tunnel.canBeSwitchedOff {
            if tunnel.isActivateOnDemandEnabled {
                setOnDemandEnabled(false, on: tunnel) { [weak self] error in
                    if error == nil { self?.startDeactivation(of: tunnel) }
                }
            } else {
                startDeactivation(of: tunnel)
            }
        }
    }
    #endif

    func startActivation(of tunnel: TunnelContainer) {
        guard tunnels.contains(tunnel) else { return } // Ensure it's not deleted
        guard tunnel.status == .inactive else {
            activationDelegate?.tunnelActivationAttemptFailed(tunnel: tunnel, error: .tunnelIsNotInactive)
            return
        }

        #if os(iOS)
        // In iOS, the OS allows only one VPN configuration to be active at a
        // time, so bring down the tunnel in operation and queue this tunnel
        // for activation once the former is fully deactivated. In macOS,
        // multiple tunnels can be active simultaneously, so we activate the
        // tunnel right away.
        if let alreadyWaitingTunnel = tunnels.first(where: { $0.status == .waiting }) {
            alreadyWaitingTunnel.status = .inactive
        }

        if let tunnelInOperation = tunnels.first(where: { $0.status != .inactive }) {
            wg_log(.info, message: "Tunnel '\(tunnel.name)' waiting for deactivation of '\(tunnelInOperation.name)'")
            tunnel.status = .waiting
            activateWaitingTunnelOnDeactivation(of: tunnelInOperation)
            if tunnelInOperation.status != .deactivating {
                if tunnelInOperation.isActivateOnDemandEnabled {
                    setOnDemandEnabled(false, on: tunnelInOperation) { [weak self] error in
                        guard error == nil else {
                            wg_log(.error, message: "Unable to activate tunnel '\(tunnel.name)' because on-demand could not be disabled on active tunnel '\(tunnel.name)'")
                            return
                        }
                        self?.startDeactivation(of: tunnelInOperation)
                    }
                } else {
                    startDeactivation(of: tunnelInOperation)
                }
            }
            return
        }
        #endif

        #if targetEnvironment(simulator)
        tunnel.status = .active
        #else
        tunnel.startActivation(activationDelegate: activationDelegate)
        #endif

        #if os(iOS)
        RecentTunnelsTracker.handleTunnelActivated(tunnelName: tunnel.name)
        #endif
    }

    func startDeactivation(of tunnel: TunnelContainer) {
        tunnel.isAttemptingActivation = false
        guard tunnel.status != .inactive && tunnel.status != .deactivating else { return }
        if tunnel.status == .restarting {
            // The tunnel was going to be restarted on disconnection, but the
            // user asked for deactivation, so drop the restart intent.
            tunnel.status = TunnelStatus(from: tunnel.tunnelProvider.connection.status)
        }
        #if targetEnvironment(simulator)
        tunnel.status = .inactive
        #else
        tunnel.startDeactivation()
        #endif
    }

    func refreshStatuses() {
        tunnels.forEach { $0.refreshStatus() }
    }

    #if os(iOS)
    private func activateWaitingTunnelOnDeactivation(of tunnel: TunnelContainer) {
        waiteeObservationToken = tunnel.observe(\.status) { [weak self] tunnel, _ in
            guard let self = self else { return }
            if tunnel.status == .inactive {
                if let waitingTunnel = self.tunnels.first(where: { $0.status == .waiting }) {
                    waitingTunnel.startActivation(activationDelegate: self.activationDelegate)
                }
                self.waiteeObservationToken = nil
            }
        }
    }
    #endif

    private func startObservingTunnelStatuses() {
        statusObservationToken = NotificationCenter.default.observe(name: .NEVPNStatusDidChange, object: nil, queue: OperationQueue.main) { [weak self] statusChangeNotification in
            guard let self = self,
                let session = statusChangeNotification.object as? NETunnelProviderSession,
                let tunnelProvider = session.manager as? NETunnelProviderManager,
                let tunnel = self.tunnels.first(where: { $0.tunnelProvider == tunnelProvider }) else { return }

            wg_log(.debug, message: "Tunnel '\(tunnel.name)' connection status changed to '\(tunnel.tunnelProvider.connection.status)'")

            if tunnel.isAttemptingActivation {
                if session.status == .connected {
                    tunnel.isAttemptingActivation = false
                    self.activationDelegate?.tunnelActivationSucceeded(tunnel: tunnel)
                } else if session.status == .disconnected {
                    tunnel.isAttemptingActivation = false
                    if let (title, message) = lastErrorTextFromNetworkExtension(for: tunnel) {
                        self.activationDelegate?.tunnelActivationFailed(tunnel: tunnel, error: .activationFailedWithExtensionError(title: title, message: message, wasOnDemandEnabled: tunnelProvider.isOnDemandEnabled))
                    } else {
                        self.activationDelegate?.tunnelActivationFailed(tunnel: tunnel, error: .activationFailed(wasOnDemandEnabled: tunnelProvider.isOnDemandEnabled))
                    }
                }
            }

            if session.status == .disconnected {
                tunnel.onDeactivated?()
                tunnel.onDeactivated = nil
            }

            #if os(macOS)
            if tunnel.isOnDemandEnabledBeforeRestart && session.status == .disconnected {
                tunnel.isOnDemandEnabledBeforeRestart = false
                let isRestarting = tunnel.status == .restarting
                self.setOnDemandEnabled(true, on: tunnel) { _ in
                    // The rules may leave the tunnel as it is, for example inside another VPN.
                    if isRestarting && tunnel.status == .restarting { tunnel.startActivation(activationDelegate: self.activationDelegate) }
                }
                return
            }
            #endif

            if tunnel.status == .restarting && session.status == .disconnected {
                tunnel.startActivation(activationDelegate: self.activationDelegate)
                return
            }

            tunnel.refreshStatus()
        }
    }

    func startObservingTunnelConfigurations() {
        configurationsObservationToken = NotificationCenter.default.observe(name: .NEVPNConfigurationChange, object: nil, queue: OperationQueue.main) { [weak self] _ in
            DispatchQueue.main.async { [weak self] in
                // We schedule reload() in a subsequent runloop to ensure that the completion handler of loadAllFromPreferences
                // (reload() calls loadAllFromPreferences) is called after the completion handler of the saveToPreferences or
                // removeFromPreferences call, if any, that caused this notification to fire. This notification can also fire
                // as a result of a tunnel getting added or removed outside of the app.
                self?.reload()
            }
        }
    }

    static func tunnelNameIsLessThan(_ lhs: String, _ rhs: String) -> Bool {
        return lhs.compare(rhs, options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive, .numeric]) == .orderedAscending
    }
}

private func lastErrorTextFromNetworkExtension(for tunnel: TunnelContainer) -> (title: String, message: String)? {
    guard let lastErrorFileURL = FileManager.networkExtensionLastErrorFileURL else { return nil }
    guard let lastErrorData = try? Data(contentsOf: lastErrorFileURL) else { return nil }
    guard let lastErrorStrings = String(data: lastErrorData, encoding: .utf8)?.splitToArray(separator: "\n") else { return nil }
    guard lastErrorStrings.count == 2 && tunnel.activationAttemptId == lastErrorStrings[0] else { return nil }

    if let extensionError = PacketTunnelProviderError(rawValue: lastErrorStrings[1]) {
        return extensionError.alertText
    }

    return (tr("alertTunnelActivationFailureTitle"), tr("alertTunnelActivationFailureMessage"))
}

class TunnelContainer: NSObject {
    @objc dynamic var name: String
    @objc dynamic var status: TunnelStatus

    @objc dynamic var isActivateOnDemandEnabled: Bool
    @objc dynamic var hasOnDemandRules: Bool

    var isAttemptingActivation = false {
        didSet {
            if isAttemptingActivation {
                self.activationTimer?.invalidate()
                let activationTimer = Timer(timeInterval: 5 /* seconds */, repeats: true) { [weak self] _ in
                    guard let self = self else { return }
                    wg_log(.debug, message: "Status update notification timeout for tunnel '\(self.name)'. Tunnel status is now '\(self.tunnelProvider.connection.status)'.")
                    switch self.tunnelProvider.connection.status {
                    case .connected, .disconnected, .invalid:
                        self.activationTimer?.invalidate()
                        self.activationTimer = nil
                    default:
                        break
                    }
                    self.refreshStatus()
                }
                self.activationTimer = activationTimer
                RunLoop.main.add(activationTimer, forMode: .common)
            }
        }
    }
    var activationAttemptId: String?
    var activationTimer: Timer?
    var deactivationTimer: Timer?
    var onDeactivated: (() -> Void)?

    fileprivate var tunnelProvider: NETunnelProviderManager {
        didSet {
            isActivateOnDemandEnabled = tunnelProvider.isOnDemandEnabled && tunnelProvider.isEnabled
            hasOnDemandRules = !(tunnelProvider.onDemandRules ?? []).isEmpty
        }
    }

    var tunnelConfiguration: TunnelConfiguration? {
        return tunnelProvider.tunnelConfiguration
    }

    var onDemandOption: ActivateOnDemandOption {
        return ActivateOnDemandOption(from: tunnelProvider)
    }

    #if os(macOS)
    /// False if the VPN entry was deleted outside the app. `tunnelProvider` is
    /// then a disabled entry that is not saved: switching the tunnel on, or
    /// editing it, enables and saves it.
    fileprivate var hasVPNEntry = true

    /// The app restarts the tunnel with a new configuration, and then enables
    /// on-demand activation again.
    fileprivate var isOnDemandEnabledBeforeRestart = false

    /// The extension stores the configuration; the tunnel does not start.
    private var isStoringConfiguration = false

    var canBeSwitchedOn: Bool {
        return isTunnelAvailableToUser && (hasOnDemandRules ? !isActivateOnDemandEnabled : status == .inactive)
    }

    var canBeSwitchedOff: Bool {
        return isTunnelAvailableToUser && (isActivateOnDemandEnabled || (status != .inactive && status != .deactivating))
    }

    var isTunnelAvailableToUser: Bool {
        return (tunnelProvider.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["UID"] as? uid_t == getuid()
    }
    #endif

    init(tunnel: NETunnelProviderManager) {
        name = tunnel.localizedDescription ?? "Unnamed"
        let status = TunnelStatus(from: tunnel.connection.status)
        self.status = status
        isActivateOnDemandEnabled = tunnel.isOnDemandEnabled && tunnel.isEnabled
        hasOnDemandRules = !(tunnel.onDemandRules ?? []).isEmpty
        tunnelProvider = tunnel
        super.init()
    }

    func getRuntimeTunnelConfiguration(completionHandler: @escaping ((TunnelConfiguration?) -> Void)) {
        guard status != .inactive, let session = tunnelProvider.connection as? NETunnelProviderSession else {
            completionHandler(tunnelConfiguration)
            return
        }
        guard nil != (try? session.sendProviderMessage(Data([ UInt8(0) ]), responseHandler: {
            guard self.status != .inactive, let data = $0, let base = self.tunnelConfiguration, let settings = String(data: data, encoding: .utf8) else {
                completionHandler(self.tunnelConfiguration)
                return
            }
            completionHandler((try? TunnelConfiguration(fromUapiConfig: settings, basedOn: base)) ?? self.tunnelConfiguration)
        })) else {
            completionHandler(tunnelConfiguration)
            return
        }
    }

    func refreshStatus() {
        #if os(macOS)
        if isStoringConfiguration { return }
        #endif
        if (status == .restarting) || (status == .waiting && tunnelProvider.connection.status == .disconnected) {
            return
        }
        status = TunnelStatus(from: tunnelProvider.connection.status)
    }

    fileprivate func startActivation(recursionCount: UInt = 0, lastError: Error? = nil, activationDelegate: TunnelsManagerActivationDelegate?) {
        if recursionCount >= 8 {
            wg_log(.error, message: "startActivation: Failed after 8 attempts. Giving up with \(lastError!)")
            activationDelegate?.tunnelActivationAttemptFailed(tunnel: self, error: .failedBecauseOfTooManyErrors(lastSystemError: lastError!))
            return
        }

        wg_log(.debug, message: "startActivation: Entering (tunnel: \(name))")

        status = .activating // Ensure that no other tunnel can attempt activation until this tunnel is done trying

        guard tunnelProvider.isEnabled else {
            // In case the tunnel had gotten disabled, re-enable and save it,
            // then call this function again.
            wg_log(.debug, staticMessage: "startActivation: Tunnel is disabled. Re-enabling and saving")
            tunnelProvider.isEnabled = true
            tunnelProvider.saveToPreferences { [weak self] error in
                guard let self = self else { return }
                if error != nil {
                    wg_log(.error, message: "Error saving tunnel after re-enabling: \(error!)")
                    activationDelegate?.tunnelActivationAttemptFailed(tunnel: self, error: .failedWhileSaving(systemError: error!))
                    return
                }
                wg_log(.debug, staticMessage: "startActivation: Tunnel saved after re-enabling, invoking startActivation")
                self.startActivation(recursionCount: recursionCount + 1, lastError: NEVPNError(NEVPNError.configurationUnknown), activationDelegate: activationDelegate)
            }
            return
        }

        // Start the tunnel
        do {
            wg_log(.debug, staticMessage: "startActivation: Starting tunnel")
            isAttemptingActivation = true
            let activationAttemptId = UUID().uuidString
            self.activationAttemptId = activationAttemptId
            var options: [String: NSObject] = ["activationAttemptId": activationAttemptId as NSString]
            #if os(macOS)
            // The system extension runs as root and cannot read the login keychain.
            if let wgQuickConfig = tunnelConfiguration?.asWgQuickConfig() {
                options["WgQuickConfig"] = wgQuickConfig as NSString
            }
            #endif
            try (tunnelProvider.connection as? NETunnelProviderSession)?.startTunnel(options: options)
            wg_log(.debug, staticMessage: "startActivation: Success")
            activationDelegate?.tunnelActivationAttemptSucceeded(tunnel: self)
        } catch let error {
            isAttemptingActivation = false
            guard let systemError = error as? NEVPNError else {
                wg_log(.error, message: "Failed to activate tunnel: Error: \(error)")
                status = .inactive
                activationDelegate?.tunnelActivationAttemptFailed(tunnel: self, error: .failedWhileStarting(systemError: error))
                return
            }
            guard systemError.code == NEVPNError.configurationInvalid || systemError.code == NEVPNError.configurationStale else {
                wg_log(.error, message: "Failed to activate tunnel: VPN Error: \(error)")
                status = .inactive
                activationDelegate?.tunnelActivationAttemptFailed(tunnel: self, error: .failedWhileStarting(systemError: systemError))
                return
            }
            wg_log(.debug, staticMessage: "startActivation: Will reload tunnel and then try to start it.")
            tunnelProvider.loadFromPreferences { [weak self] error in
                guard let self = self else { return }
                if error != nil {
                    wg_log(.error, message: "startActivation: Error reloading tunnel: \(error!)")
                    self.status = .inactive
                    activationDelegate?.tunnelActivationAttemptFailed(tunnel: self, error: .failedWhileLoading(systemError: systemError))
                    return
                }
                wg_log(.debug, staticMessage: "startActivation: Tunnel reloaded, invoking startActivation")
                self.startActivation(recursionCount: recursionCount + 1, lastError: systemError, activationDelegate: activationDelegate)
            }
        }
    }

    #if os(macOS)
    /// Hands the configuration to the extension, for later starts by macOS.
    /// The extension stores it and ends the start with an error, before it
    /// creates an interface. An active tunnel has its configuration already.
    fileprivate func storeConfigurationInExtension(completionHandler: @escaping () -> Void) {
        guard let session = tunnelProvider.connection as? NETunnelProviderSession, session.status == .disconnected,
              let wgQuickConfig = tunnelConfiguration?.asWgQuickConfig() else {
            completionHandler()
            return
        }
        var token: NotificationToken?
        var (hasStarted, isFinished) = (false, false)
        let finish = { [weak self] in
            guard !isFinished else { return }
            isFinished = true
            token = nil
            self?.isStoringConfiguration = false
            completionHandler()
        }
        isStoringConfiguration = true
        token = NotificationCenter.default.observe(name: .NEVPNStatusDidChange, object: session, queue: OperationQueue.main) { _ in
            if session.status != .disconnected {
                hasStarted = true
            } else if hasStarted {
                finish()
            }
        }
        do {
            try session.startTunnel(options: ["WgQuickConfigToStore": wgQuickConfig as NSString])
        } catch {
            wg_log(.error, message: "Unable to hand the configuration to the extension: \(error)")
            finish()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            if !isFinished { wg_log(.error, staticMessage: "The extension did not confirm the configuration within 5 seconds") }
            finish()
        }
        _ = token
    }
    #endif

    fileprivate func startDeactivation() {
        wg_log(.debug, message: "startDeactivation: Tunnel: \(name)")
        (tunnelProvider.connection as? NETunnelProviderSession)?.stopTunnel()
    }
}

extension NETunnelProviderManager {
    private static var cachedConfigKey: UInt8 = 0

    var tunnelConfiguration: TunnelConfiguration? {
        if let cached = objc_getAssociatedObject(self, &NETunnelProviderManager.cachedConfigKey) as? TunnelConfiguration {
            return cached
        }
        let config = (protocolConfiguration as? NETunnelProviderProtocol)?.asTunnelConfiguration(called: localizedDescription)
        if config != nil {
            objc_setAssociatedObject(self, &NETunnelProviderManager.cachedConfigKey, config, objc_AssociationPolicy.OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        }
        return config
    }

    /// Saves the configuration in a new keychain entry. If that fails, it
    /// returns false and changes nothing. The caller deletes the old entry when
    /// macOS has saved the reference to the new one.
    func setTunnelConfiguration(_ tunnelConfiguration: TunnelConfiguration) -> Bool {
        guard let proto = NETunnelProviderProtocol(tunnelConfiguration: tunnelConfiguration) else { return false }
        protocolConfiguration = proto
        localizedDescription = tunnelConfiguration.name
        objc_setAssociatedObject(self, &NETunnelProviderManager.cachedConfigKey, tunnelConfiguration, objc_AssociationPolicy.OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        return true
    }

    /// Returns a function that restores the present settings, for the case that
    /// macOS refuses to save new ones.
    func settingsRestorer() -> () -> Void {
        let (proto, name, configuration) = (protocolConfiguration, localizedDescription, tunnelConfiguration)
        let (rules, isOnDemand, isOn) = (onDemandRules, isOnDemandEnabled, isEnabled)
        return {
            self.protocolConfiguration = proto
            self.localizedDescription = name
            self.onDemandRules = rules
            self.isOnDemandEnabled = isOnDemand
            self.isEnabled = isOn
            objc_setAssociatedObject(self, &NETunnelProviderManager.cachedConfigKey, configuration, objc_AssociationPolicy.OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        }
    }

    #if os(macOS)
    /// An entry that macOS does not know until it is saved.
    convenience init(unsavedEntryFor name: String, protocolConfiguration: NETunnelProviderProtocol, onDemandRules: [NEOnDemandRule]?) {
        self.init()
        self.protocolConfiguration = protocolConfiguration
        self.onDemandRules = onDemandRules
        localizedDescription = name
        isEnabled = false
    }
    #endif

    func isEquivalentTo(_ tunnel: TunnelContainer) -> Bool {
        return localizedDescription == tunnel.name
    }

    /// Saves the text of a configuration with the same values. The reference to
    /// the keychain item stays the same.
    func replaceText(of tunnelConfiguration: TunnelConfiguration) -> Bool {
        guard let reference = protocolConfiguration?.passwordReference,
              Keychain.updateReference(called: reference, containing: tunnelConfiguration.asWgQuickConfig()) else { return false }
        objc_setAssociatedObject(self, &NETunnelProviderManager.cachedConfigKey, tunnelConfiguration, objc_AssociationPolicy.OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        return true
    }
}
