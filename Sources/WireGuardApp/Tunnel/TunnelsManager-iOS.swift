// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import CryptoKit
import Foundation
import NetworkExtension

// The tunnels manager of the iOS app. On macOS, each tunnel is a VPN of its own
// (TunnelsManager.swift). On iOS, the app has one VPN for all tunnels, and keeps
// the tunnels in a TunnelList.

protocol TunnelsManagerListDelegate: AnyObject {
    func tunnelAdded(at index: Int)
    func tunnelModified(at index: Int)
    func tunnelMoved(from oldIndex: Int, to newIndex: Int)
    func tunnelRemoved(at index: Int, tunnel: TunnelContainer)
    func tunnelStatusesRefreshed()
}

protocol TunnelsManagerActivationDelegate: AnyObject {
    func tunnelActivationAttemptFailed(tunnel: TunnelContainer, error: TunnelsManagerActivationAttemptError) // startTunnel wasn't called or failed
    func tunnelActivationAttemptSucceeded(tunnel: TunnelContainer) // startTunnel succeeded
    func tunnelActivationFailed(tunnel: TunnelContainer, error: TunnelsManagerActivationError) // status didn't change to connected
    func tunnelActivationSucceeded(tunnel: TunnelContainer) // status changed to connected
}

class TunnelsManager {
    private var tunnels: [TunnelContainer]
    private var list: TunnelList

    /// The VPN entry of the app in the iOS settings. The app creates it with
    /// the first tunnel, and creates it again if the user deleted it there.
    private var vpn: NETunnelProviderManager?

    weak var tunnelsListDelegate: TunnelsManagerListDelegate?
    weak var activationDelegate: TunnelsManagerActivationDelegate?

    private var statusObservationToken: NotificationToken?
    private var configurationsObservationToken: NotificationToken?

    /// Whether the user switched off the last tunnel, and the VPN has not
    /// stopped yet. iOS reports that later, and the list keeps the name.
    private var isSwitchingOff = false
    /// When the app, or on-demand activation, last started the VPN. iOS reports
    /// the start later, and until then the VPN cannot be stopped.
    private var startTime: Date?
    /// The on-demand activation that the last switch asks for, until it is saved.
    private var wantedOnDemand: Bool?
    private var onDemandCompletionHandlers = [(Error?) -> Void]()

    /// Whether to start the VPN as soon as it has stopped.
    private var shouldStartWhenStopped = false
    /// Whether the switched-on tunnels changed while the VPN was connecting.
    private var shouldRestartWhenConnected = false

    /// Identifies the start that the app is waiting for, if any.
    private var activationAttemptId: String?
    /// Whether iOS has reported that this start began.
    private var hasActivationBegun = false
    private var activationTimer: Timer?

    private init(list: TunnelList, vpn: NETunnelProviderManager?) {
        self.list = list
        self.vpn = vpn
        tunnels = list.tunnels.map { TunnelContainer(name: $0.name, passwordReference: $0.passwordReference) }
        tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
        tunnels.forEach { $0.tunnelsManager = self }
        startObservingVPN()
        refreshStatuses()
    }

    // MARK: Loading

    static func create(completionHandler: @escaping (Result<TunnelsManager, TunnelsManagerError>) -> Void) {
        #if targetEnvironment(simulator)
        let manager = TunnelsManager(list: TunnelList(), vpn: nil)
        manager.tunnels = MockTunnels.createMockTunnels()
        completionHandler(.success(manager))
        #else
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                wg_log(.error, message: "Failed to load the VPN entries: \(error)")
                completionHandler(.failure(.systemErrorOnListingTunnels(systemError: error)))
                return
            }
            let managers = managers ?? []
            do {
                let savedList = try TunnelList.load()
                var list = savedList ?? TunnelList()
                list.tunnels.removeAll { tunnel in
                    let isMissing = !Keychain.verifyReference(called: tunnel.passwordReference)
                    if isMissing { wg_log(.error, message: "Removing tunnel '\(tunnel.name)': its keychain entry is missing") }
                    return isMissing
                }
                list.switchedOn = list.switchedOnTunnels.map { $0.name }
                if let savedList = savedList, savedList != list { try list.save() }
                let migration = Migration(managers: managers.filter { !$0.isVPNOfAllTunnels })
                try migration.importTunnels(into: &list)
                // Without a file, the keychain entries belong to an earlier
                // installation of the app, unless it has a VPN entry.
                let canDeleteOtherKeys = savedList != nil || managers.isEmpty || !migration.managers.isEmpty
                migration.replaceEntries(with: managers.first { $0.isVPNOfAllTunnels }) { vpn, remainingEntries in
                    if canDeleteOtherKeys {
                        Keychain.deleteReferences(except: Set(list.tunnels.map { $0.passwordReference } + remainingEntries.compactMap { $0.protocolConfiguration?.passwordReference }))
                    }
                    RecentTunnelsTracker.cleanupTunnels(except: Set(list.tunnels.map { $0.name }))
                    completionHandler(.success(TunnelsManager(list: list, vpn: vpn)))
                }
            } catch {
                wg_log(.error, message: "Failed to read the list of tunnels: \(error)")
                completionHandler(.failure(.systemErrorOnListingTunnels(systemError: error)))
            }
        }
        #endif
    }

    /// Saves the changed list, and then keeps it. If that fails, nothing changes.
    private func changeList(_ change: (inout TunnelList) -> Void) throws {
        var newList = list
        change(&newList)
        guard newList != list else { return }
        do {
            try newList.save()
        } catch {
            wg_log(.error, message: "Failed to save the list of tunnels: \(error)")
            throw error
        }
        list = newList
    }

    // MARK: Changing the tunnels

    func add(tunnelConfiguration: TunnelConfiguration, completionHandler: @escaping (Result<TunnelContainer, TunnelsManagerError>) -> Void) {
        let tunnelName = tunnelConfiguration.name ?? ""
        if tunnelName.isEmpty {
            completionHandler(.failure(.tunnelNameEmpty))
            return
        }
        if tunnel(named: tunnelName) != nil {
            completionHandler(.failure(.tunnelAlreadyExistsWithThatName))
            return
        }
        // For the first tunnel, iOS asks the user to allow the VPN.
        prepareVPN { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                completionHandler(.failure(.systemErrorOnAddTunnel(systemError: error)))
                return
            }
            guard let reference = Keychain.makeReference(containing: tunnelConfiguration.asWgQuickConfig(), called: tunnelName) else {
                completionHandler(.failure(.systemErrorOnAddTunnel(systemError: NEVPNError(.configurationReadWriteFailed))))
                return
            }
            do {
                try self.changeList { $0.tunnels.append(TunnelList.Tunnel(name: tunnelName, passwordReference: reference)) }
            } catch {
                Keychain.deleteReference(called: reference)
                completionHandler(.failure(.systemErrorOnAddTunnel(systemError: error)))
                return
            }
            let tunnel = TunnelContainer(name: tunnelName, passwordReference: reference)
            tunnel.tunnelsManager = self
            self.tunnels.append(tunnel)
            self.sortTunnels()
            self.refreshStatuses()
            self.tunnelsListDelegate?.tunnelAdded(at: self.tunnels.firstIndex(of: tunnel)!)
            completionHandler(.success(tunnel))
        }
    }

    func addMultiple(tunnelConfigurations: [TunnelConfiguration], completionHandler: @escaping (UInt, TunnelsManagerError?) -> Void) {
        addMultiple(tunnelConfigurations: ArraySlice(tunnelConfigurations), numberSuccessful: 0, lastError: nil, completionHandler: completionHandler)
    }

    private func addMultiple(tunnelConfigurations: ArraySlice<TunnelConfiguration>, numberSuccessful: UInt, lastError: TunnelsManagerError?, completionHandler: @escaping (UInt, TunnelsManagerError?) -> Void) {
        guard let head = tunnelConfigurations.first else {
            completionHandler(numberSuccessful, lastError)
            return
        }
        add(tunnelConfiguration: head) { [weak self] result in
            DispatchQueue.main.async {
                var numberSuccessful = numberSuccessful
                var lastError = lastError
                switch result {
                case .failure(let error): lastError = error
                case .success: numberSuccessful += 1
                }
                self?.addMultiple(tunnelConfigurations: tunnelConfigurations.dropFirst(), numberSuccessful: numberSuccessful, lastError: lastError, completionHandler: completionHandler)
            }
        }
    }

    func modify(tunnel: TunnelContainer, tunnelConfiguration: TunnelConfiguration, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        let oldName = tunnel.name
        let newName = tunnelConfiguration.name ?? ""
        if newName.isEmpty {
            completionHandler(.tunnelNameEmpty)
            return
        }
        if newName != oldName && self.tunnel(named: newName) != nil {
            completionHandler(.tunnelAlreadyExistsWithThatName)
            return
        }

        let oldReference = tunnel.passwordReference
        var newReference = oldReference
        let wgQuickConfig = tunnelConfiguration.asWgQuickConfig()
        let oldConfiguration = tunnel.tunnelConfiguration
        let isConfigurationChanged = oldConfiguration?.asWgQuickConfig() != wgQuickConfig
        // Comments and the renewal page do not change the VPN.
        let isRestartNeeded = oldConfiguration?.interface != tunnelConfiguration.interface || oldConfiguration?.peers != tunnelConfiguration.peers
        if isConfigurationChanged {
            guard let reference = Keychain.makeReference(containing: wgQuickConfig, called: newName) else {
                completionHandler(.systemErrorOnModifyTunnel(systemError: NEVPNError(.configurationReadWriteFailed)))
                return
            }
            newReference = reference
        }
        do {
            try changeList { list in
                list.tunnels = list.tunnels.map { $0.name == oldName ? TunnelList.Tunnel(name: newName, passwordReference: newReference) : $0 }
                list.switchedOn = list.switchedOn.map { $0 == oldName ? newName : $0 }
                list.previous = list.previous?.map { $0 == oldName ? newName : $0 }
            }
        } catch {
            if isConfigurationChanged { Keychain.deleteReference(called: newReference) }
            completionHandler(.systemErrorOnModifyTunnel(systemError: error))
            return
        }
        if isConfigurationChanged { Keychain.deleteReference(called: oldReference) }
        tunnel.name = newName
        tunnel.passwordReference = newReference

        if newName != oldName {
            let oldIndex = tunnels.firstIndex(of: tunnel)!
            sortTunnels()
            tunnelsListDelegate?.tunnelMoved(from: oldIndex, to: tunnels.firstIndex(of: tunnel)!)
            RecentTunnelsTracker.handleTunnelRenamed(oldName: oldName, newName: newName)
        }
        tunnelsListDelegate?.tunnelModified(at: tunnels.firstIndex(of: tunnel)!)

        if isRestartNeeded && tunnel.status != .inactive {
            restartVPN()
        } else {
            refreshStatuses()
        }
        completionHandler(nil)
    }

    func remove(tunnel: TunnelContainer, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        guard let index = tunnels.firstIndex(of: tunnel) else {
            completionHandler(nil)
            return
        }
        let wasRunning = tunnel.status != .inactive
        do {
            try changeList { list in
                list.tunnels.removeAll { $0.name == tunnel.name }
                list.switchedOn.removeAll { $0 == tunnel.name }
                list.previous?.removeAll { $0 == tunnel.name }
            }
        } catch {
            completionHandler(.systemErrorOnRemoveTunnel(systemError: error))
            return
        }
        Keychain.deleteReference(called: tunnel.passwordReference)
        tunnels.remove(at: index)
        if list.switchedOn.isEmpty {
            stopVPN()
        } else if wasRunning {
            restartVPN()
        }
        if tunnels.isEmpty, let vpn = vpn {
            vpn.removeFromPreferences { error in
                if let error = error { wg_log(.error, message: "Failed to remove the VPN entry: \(error)") }
            }
            self.vpn = nil
        }
        RecentTunnelsTracker.handleTunnelRemoved(tunnelName: tunnel.name)
        tunnelsListDelegate?.tunnelRemoved(at: index, tunnel: tunnel)
        refreshStatuses()
        completionHandler(nil)
    }

    func removeMultiple(tunnels: [TunnelContainer], completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        var firstError: TunnelsManagerError?
        for tunnel in tunnels where firstError == nil {
            remove(tunnel: tunnel) { firstError = $0 }
        }
        completionHandler(firstError)
    }

    // MARK: Reading the tunnels

    func numberOfTunnels() -> Int {
        return tunnels.count
    }

    func tunnel(at index: Int) -> TunnelContainer {
        return tunnels[index]
    }

    func mapTunnels<T>(transform: (TunnelContainer) throws -> T) rethrows -> [T] {
        return try tunnels.map(transform)
    }

    func tunnel(named tunnelName: String) -> TunnelContainer? {
        return tunnels.first { $0.name == tunnelName }
    }

    private func sortTunnels() {
        tunnels.sort { TunnelsManager.tunnelNameIsLessThan($0.name, $1.name) }
    }

    static func tunnelNameIsLessThan(_ lhs: String, _ rhs: String) -> Bool {
        return lhs.compare(rhs, options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive, .numeric]) == .orderedAscending
    }

    // MARK: On-demand activation

    /// When iOS starts and stops the VPN by itself. It applies to the VPN, and
    /// with that to all tunnels that are switched on.
    var onDemandOption: ActivateOnDemandOption {
        return vpn.map { ActivateOnDemandOption(from: $0) } ?? .off
    }

    private var hasOnDemandRules: Bool {
        return !(vpn?.onDemandRules ?? []).isEmpty
    }

    private var isOnDemandEnabled: Bool {
        return wantedOnDemand ?? vpn.map { $0.isOnDemandEnabled && $0.isEnabled } ?? false
    }

    func setOnDemandOption(_ option: ActivateOnDemandOption, completionHandler: @escaping (TunnelsManagerError?) -> Void) {
        guard option != onDemandOption else {
            completionHandler(nil)
            return
        }
        prepareVPN { [weak self] error in
            guard let self = self, let vpn = self.vpn, error == nil else {
                completionHandler(error.map { .systemErrorOnModifyTunnel(systemError: $0) })
                return
            }
            option.apply(on: vpn)
            if option != .off && self.isAnyTunnelSwitchedOn { vpn.isOnDemandEnabled = true }
            self.save(vpn) { error in
                self.refreshStatuses()
                completionHandler(error.map { .systemErrorOnModifyTunnel(systemError: $0) })
            }
        }
    }

    /// Saves one change at a time: loading the entry after an earlier one would
    /// otherwise undo a later one. The handlers are called after the last.
    private func setOnDemandEnabled(_ isEnabled: Bool, completionHandler: @escaping (Error?) -> Void) {
        guard let vpn = vpn, wantedOnDemand != nil || vpn.isOnDemandEnabled != isEnabled || (isEnabled && !vpn.isEnabled) else {
            completionHandler(nil)
            return
        }
        let isSaving = wantedOnDemand != nil
        wantedOnDemand = isEnabled
        onDemandCompletionHandlers.append(completionHandler)
        if !isSaving { saveWantedOnDemand(isEnabled, in: vpn) }
    }

    private func saveWantedOnDemand(_ isEnabled: Bool, in vpn: NETunnelProviderManager) {
        vpn.isOnDemandEnabled = isEnabled
        if isEnabled { vpn.isEnabled = true }
        save(vpn) { [weak self] error in
            guard let self = self else { return }
            if let wanted = self.wantedOnDemand, wanted != isEnabled, self.vpn === vpn {
                self.saveWantedOnDemand(wanted, in: vpn)
                return
            }
            self.startTime = Date() // iOS may have started the VPN just before.
            self.wantedOnDemand = nil
            let completionHandlers = self.onDemandCompletionHandlers
            self.onDemandCompletionHandlers = []
            completionHandlers.forEach { $0(error) }
        }
    }

    // MARK: Switching tunnels on and off

    // The user can switch tunnels while the VPN starts or stops. The list says
    // at once which tunnels are to run, and the next start applies all changes
    // made until then.

    /// Switches on this tunnel, and no other one.
    func startActivation(of tunnel: TunnelContainer) {
        guard tunnels.contains(tunnel) else { return } // Ensure it's not deleted
        #if targetEnvironment(simulator)
        tunnel.status = .active
        #else
        guard !tunnel.isSwitchedOn else { return }
        switchOn([tunnel])
        #endif
    }

    private func switchOn(_ newTunnels: [TunnelContainer]) {
        guard let firstTunnel = newTunnels.first else { return }
        let isAnotherOneOn = isAnyTunnelSwitchedOn
        do {
            try changeList { list in
                list.switchedOn = (isAnotherOneOn ? list.switchedOn : []) + newTunnels.map { $0.name }
                list.previous = list.switchedOn
            }
            isSwitchingOff = false
        } catch {
            activationDelegate?.tunnelActivationAttemptFailed(tunnel: firstTunnel, error: .failedWhileSaving(systemError: error))
            return
        }
        newTunnels.forEach { RecentTunnelsTracker.handleTunnelActivated(tunnelName: $0.name) }
        if hasOnDemandRules && !isAnotherOneOn {
            // iOS starts the VPN as soon as the rules allow it.
            setOnDemandEnabled(true) { [weak self] error in
                if let error = error {
                    self?.activationDelegate?.tunnelActivationAttemptFailed(tunnel: firstTunnel, error: .failedWhileSaving(systemError: error))
                }
                self?.refreshStatuses()
            }
            refreshStatuses()
        } else if isAnotherOneOn {
            restartVPN()
        } else if hasVPNStopped {
            startVPN()
        } else {
            // The user has just switched off the other tunnels.
            shouldStartWhenStopped = true
            refreshStatuses()
        }
    }

    private var hasVPNStopped: Bool {
        return [nil, .disconnected, .invalid].contains(vpn?.connection.status)
    }

    private var isStartPending: Bool {
        return startTime.map { Date().timeIntervalSince($0) < 5 } ?? false
    }

    var isAnyTunnelSwitchedOn: Bool {
        return tunnels.contains { $0.isSwitchedOn }
    }

    /// The tunnels that ran together last, if no tunnel is on. Otherwise, those
    /// that are on have replaced them.
    var previousTunnels: [TunnelContainer] {
        guard !isAnyTunnelSwitchedOn else { return [] }
        // More than one: the VPN was switched off in the iOS settings.
        let names = list.switchedOn.count > 1 ? list.switchedOn : list.previous ?? list.switchedOn
        return names.compactMap { tunnel(named: $0) }
    }

    func startActivationOfPreviousTunnels() {
        switchOn(previousTunnels)
    }

    func startDeactivationOfAllTunnels() {
        guard isAnyTunnelSwitchedOn else { return }
        try? changeList { $0.previous = $0.switchedOn }
        stopVPN()
    }

    func startDeactivation(of tunnel: TunnelContainer) {
        #if targetEnvironment(simulator)
        tunnel.status = .inactive
        #else
        guard tunnel.isSwitchedOn else { return }
        guard list.switchedOn != [tunnel.name] else {
            stopVPN()
            return
        }
        do {
            try changeList { $0.switchedOn.removeAll { $0 == tunnel.name } }
            restartVPN()
        } catch {
            stopVPN()
        }
        #endif
    }

    // MARK: The VPN

    /// Creates the VPN entry in the iOS settings if there is none.
    private func prepareVPN(completionHandler: @escaping (Error?) -> Void) {
        guard vpn == nil else {
            completionHandler(nil)
            return
        }
        let vpn = NETunnelProviderManager.makeVPNOfAllTunnels()
        save(vpn) { [weak self] error in
            if error == nil { self?.vpn = vpn }
            completionHandler(error)
        }
    }

    private func save(_ vpn: NETunnelProviderManager, completionHandler: @escaping (Error?) -> Void) {
        vpn.saveAndReload { error in
            if let error = error { wg_log(.error, message: "Failed to save the VPN entry: \(error)") }
            completionHandler(error)
        }
    }

    /// Runs the VPN again, so that the extension runs the tunnels that are now
    /// switched on, with their present configurations.
    private func restartVPN() {
        guard !isSwitchingOff else {
            refreshStatuses()
            return
        }
        switch vpn?.connection.status {
        case .connected, .reasserting:
            shouldStartWhenStopped = true
            vpn?.connection.stopVPNTunnel()
        case .connecting:
            shouldRestartWhenConnected = true
        default:
            break // The start that follows, by the app or by iOS, uses the saved list.
        }
        refreshStatuses()
    }

    private func stopVPN() {
        shouldStartWhenStopped = false
        shouldRestartWhenConnected = false
        endActivationAttempt()
        isSwitchingOff = true
        setOnDemandEnabled(false) { [weak self] _ in
            guard let self = self else { return }
            self.vpn?.connection.stopVPNTunnel()
            if self.hasVPNStopped && !self.isStartPending { self.isSwitchingOff = false }
            self.refreshStatuses()
        }
        refreshStatuses()
    }

    private func startVPN(attempt: Int = 1, lastError: Error? = nil) {
        func fail(_ error: TunnelsManagerActivationAttemptError) {
            wg_log(.error, message: "Failed to start the VPN: \(error)")
            endActivationAttempt()
            refreshStatuses()
            if let tunnel = firstSwitchedOnTunnel { activationDelegate?.tunnelActivationAttemptFailed(tunnel: tunnel, error: error) }
        }
        if let lastError = lastError, attempt > 8 {
            fail(.failedBecauseOfTooManyErrors(lastSystemError: lastError))
            return
        }
        if activationAttemptId == nil { hasActivationBegun = false }
        let attemptId = activationAttemptId ?? UUID().uuidString
        activationAttemptId = attemptId
        refreshStatuses()

        // Continues after a change in the iOS settings, unless the user has
        // switched off the tunnels in the meantime.
        func startAgain(after error: Error?, lastError: Error, failure: (Error) -> TunnelsManagerActivationAttemptError) {
            guard activationAttemptId == attemptId else { return }
            if let error = error {
                fail(failure(error))
            } else {
                startVPN(attempt: attempt + 1, lastError: lastError)
            }
        }
        guard let vpn = vpn else {
            prepareVPN { startAgain(after: $0, lastError: NEVPNError(.configurationInvalid)) { .failedWhileSaving(systemError: $0) } }
            return
        }
        guard vpn.isEnabled else {
            // The user selected another VPN in the iOS settings.
            vpn.isEnabled = true
            save(vpn) { startAgain(after: $0, lastError: NEVPNError(.configurationDisabled)) { .failedWhileSaving(systemError: $0) } }
            return
        }
        do {
            startTime = Date()
            wg_log(.debug, message: "Starting the VPN with \(list.switchedOn.map { "'\($0)'" }.joined(separator: ", "))")
            try vpn.connection.startVPNTunnel(options: ["activationAttemptId": attemptId as NSString])
            observeActivationAttempt()
            if let tunnel = firstSwitchedOnTunnel { activationDelegate?.tunnelActivationAttemptSucceeded(tunnel: tunnel) }
        } catch let error as NEVPNError where error.code == .configurationInvalid || error.code == .configurationStale {
            vpn.loadFromPreferences { startAgain(after: $0, lastError: error) { .failedWhileLoading(systemError: $0) } }
        } catch {
            fail(.failedWhileStarting(systemError: error))
        }
    }

    private var firstSwitchedOnTunnel: TunnelContainer? {
        return list.switchedOn.first.flatMap { tunnel(named: $0) }
    }

    /// iOS does not always report a changed status.
    private func observeActivationAttempt() {
        activationTimer?.invalidate()
        activationTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            guard let status = self?.vpn?.connection.status, [.connected, .disconnected, .invalid].contains(status) else { return }
            self?.hasActivationBegun = true
            self?.vpnStatusChanged()
        }
    }

    private func endActivationAttempt() {
        activationTimer?.invalidate()
        activationTimer = nil
        activationAttemptId = nil
    }

    private func vpnStatusChanged() {
        guard let vpn = vpn else {
            refreshStatuses()
            return
        }
        let status = vpn.connection.status
        wg_log(.debug, message: "VPN connection status changed to '\(status)'")
        if !hasVPNStopped {
            hasActivationBegun = true
        } else if activationAttemptId != nil && !hasActivationBegun {
            return // A late report of the stop before this start. If the start failed, the timer finds out.
        }
        if hasVPNStopped {
            // Until on-demand activation is saved as off, iOS can start the VPN again.
            if wantedOnDemand == nil { isSwitchingOff = false }
        } else if isSwitchingOff && status != .disconnecting && wantedOnDemand == nil {
            if isStartPending {
                vpn.connection.stopVPNTunnel()
            } else if status == .connecting {
                isSwitchingOff = false // The user started the VPN in the iOS settings.
            }
        }

        if let attemptId = activationAttemptId, [.connected, .disconnected, .invalid].contains(status) {
            endActivationAttempt()
            if let tunnel = firstSwitchedOnTunnel {
                if status == .connected {
                    activationDelegate?.tunnelActivationSucceeded(tunnel: tunnel)
                } else if let (title, message) = lastErrorTextFromNetworkExtension(activationAttemptId: attemptId) {
                    activationDelegate?.tunnelActivationFailed(tunnel: tunnel, error: .activationFailedWithExtensionError(title: title, message: message, wasOnDemandEnabled: vpn.isOnDemandEnabled))
                } else {
                    activationDelegate?.tunnelActivationFailed(tunnel: tunnel, error: .activationFailed(wasOnDemandEnabled: vpn.isOnDemandEnabled))
                }
            }
        }

        switch status {
        case .connected where shouldRestartWhenConnected:
            shouldRestartWhenConnected = false
            restartVPN()
        case .disconnected, .invalid:
            shouldRestartWhenConnected = false
            if shouldStartWhenStopped {
                shouldStartWhenStopped = false
                startVPN()
            } else {
                refreshStatuses()
            }
        default:
            refreshStatuses()
        }
    }

    /// Shows the status of the VPN as the status of each switched-on tunnel.
    func refreshStatuses() {
        #if !targetEnvironment(simulator)
        var status = vpn.map { TunnelStatus(from: $0.connection.status) } ?? .inactive
        if isSwitchingOff {
            if status != .inactive { status = .deactivating }
        } else if shouldStartWhenStopped {
            status = .restarting
        } else if status == .inactive && activationAttemptId != nil {
            status = .activating
        }
        for tunnel in tunnels {
            let isSwitchedOn = list.switchedOn.contains(tunnel.name)
            tunnel.update(status: isSwitchedOn ? status : .inactive,
                          isActivateOnDemandEnabled: isSwitchedOn && isOnDemandEnabled && !isSwitchingOff,
                          hasOnDemandRules: hasOnDemandRules)
        }
        tunnelsListDelegate?.tunnelStatusesRefreshed()
        #endif
    }

    private func startObservingVPN() {
        statusObservationToken = NotificationCenter.default.observe(name: .NEVPNStatusDidChange, object: nil, queue: OperationQueue.main) { [weak self] notification in
            guard let self = self, let connection = notification.object as? NEVPNConnection, connection === self.vpn?.connection else { return }
            self.vpnStatusChanged()
        }
        configurationsObservationToken = NotificationCenter.default.observe(name: .NEVPNConfigurationChange, object: nil, queue: OperationQueue.main) { [weak self] _ in
            // In a subsequent runloop, after the completion handler of the
            // change, if the app made it.
            DispatchQueue.main.async { self?.reloadVPN() }
        }
    }

    /// Takes over changes that the user made in the iOS settings.
    private func reloadVPN() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            if let error = error {
                wg_log(.error, message: "Failed to reload the VPN entry: \(error)")
                return
            }
            guard let loadedVPN = managers?.first(where: { $0.isVPNOfAllTunnels }) else {
                self.vpn = nil
                self.refreshStatuses()
                return
            }
            guard let vpn = self.vpn else {
                self.vpn = loadedVPN
                self.refreshStatuses()
                return
            }
            vpn.loadFromPreferences { _ in self.refreshStatuses() }
        }
    }

    fileprivate func getRunningTunnels(completionHandler: @escaping ([RunningTunnel]) -> Void) {
        do {
            guard let session = vpn?.connection as? NETunnelProviderSession else { return completionHandler([]) }
            try session.sendProviderMessage(RunningTunnel.message) { data in
                completionHandler(data.flatMap { try? PropertyListDecoder().decode([RunningTunnel].self, from: $0) } ?? [])
            }
        } catch {
            completionHandler([])
        }
    }
}

private func lastErrorTextFromNetworkExtension(activationAttemptId: String) -> (title: String, message: String)? {
    guard let lastErrorFileURL = FileManager.networkExtensionLastErrorFileURL else { return nil }
    guard let lastErrorData = try? Data(contentsOf: lastErrorFileURL) else { return nil }
    guard let lastErrorStrings = String(data: lastErrorData, encoding: .utf8)?.splitToArray(separator: "\n") else { return nil }
    guard lastErrorStrings.count == 2 && activationAttemptId == lastErrorStrings[0] else { return nil }

    if let extensionError = PacketTunnelProviderError(rawValue: lastErrorStrings[1]) {
        return extensionError.alertText
    }

    return (tr("alertTunnelActivationFailureTitle"), tr("alertTunnelActivationFailureMessage"))
}

class TunnelContainer: NSObject {
    @objc dynamic fileprivate(set) var name: String
    @objc dynamic fileprivate(set) var status: TunnelStatus = .inactive

    /// Whether iOS starts this tunnel by itself, because it is switched on.
    @objc dynamic private(set) var isActivateOnDemandEnabled = false
    @objc dynamic private(set) var hasOnDemandRules = false

    /// Whether the user wants this tunnel to run, also while the VPN starts.
    var isSwitchedOn: Bool {
        return ![.inactive, .deactivating].contains(status) || isActivateOnDemandEnabled
    }

    fileprivate weak var tunnelsManager: TunnelsManager?

    fileprivate var passwordReference: Data {
        didSet { cachedConfiguration = nil }
    }

    private var cachedConfiguration: TunnelConfiguration?

    var tunnelConfiguration: TunnelConfiguration? {
        if cachedConfiguration == nil {
            cachedConfiguration = Keychain.openReference(called: passwordReference).flatMap { try? TunnelConfiguration(fromWgQuickConfig: $0) }
        }
        cachedConfiguration?.name = name
        return cachedConfiguration
    }

    fileprivate init(name: String, passwordReference: Data) {
        self.name = name
        self.passwordReference = passwordReference
        super.init()
    }

    /// For the iOS Simulator, which has no VPN.
    init(mockConfiguration: TunnelConfiguration) {
        name = mockConfiguration.name ?? ""
        passwordReference = Data()
        cachedConfiguration = mockConfiguration
        super.init()
    }

    fileprivate func update(status: TunnelStatus, isActivateOnDemandEnabled: Bool, hasOnDemandRules: Bool) {
        if self.hasOnDemandRules != hasOnDemandRules { self.hasOnDemandRules = hasOnDemandRules }
        if self.isActivateOnDemandEnabled != isActivateOnDemandEnabled { self.isActivateOnDemandEnabled = isActivateOnDemandEnabled }
        if self.status != status { self.status = status }
    }

    func getRuntimeTunnelConfiguration(completionHandler: @escaping ((TunnelConfiguration?) -> Void)) {
        guard status != .inactive, let tunnelsManager = tunnelsManager else {
            completionHandler(tunnelConfiguration)
            return
        }
        tunnelsManager.getRunningTunnels { runningTunnels in
            let settings = runningTunnels.first { $0.passwordReference == self.passwordReference }?.settings
            guard self.status != .inactive, let base = self.tunnelConfiguration, let settings = settings else {
                completionHandler(self.tunnelConfiguration)
                return
            }
            completionHandler((try? TunnelConfiguration(fromUapiConfig: settings, basedOn: base)) ?? base)
        }
    }
}

// MARK: The VPN entry

private extension NETunnelProviderManager {
    private static let markerKey = "AllTunnels"

    /// Whether this is the app's VPN entry. Earlier versions, and
    /// .mobileconfig files, have one entry for each tunnel.
    var isVPNOfAllTunnels: Bool {
        return (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[NETunnelProviderManager.markerKey] != nil
    }

    static func makeVPNOfAllTunnels() -> NETunnelProviderManager {
        let appName = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ?? "VPN"
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "\(Bundle.main.bundleIdentifier!).network-extension"
        proto.providerConfiguration = [markerKey: true]
        proto.serverAddress = appName // iOS requires one, and shows it
        let manager = NETunnelProviderManager()
        manager.protocolConfiguration = proto
        manager.localizedDescription = appName
        manager.isEnabled = true
        return manager
    }

    /// Saves the entry, and loads it again: iOS does not start a VPN that was
    /// only saved.
    func saveAndReload(completionHandler: @escaping (Error?) -> Void) {
        saveToPreferences { error in
            if let error = error {
                completionHandler(error)
                return
            }
            self.loadFromPreferences(completionHandler: completionHandler)
        }
    }
}

/// Moves the tunnels of VPN entries for one tunnel each to the list.
private class Migration {
    let managers: [NETunnelProviderManager]
    private var importedManagers = [NETunnelProviderManager]()

    init(managers: [NETunnelProviderManager]) {
        self.managers = managers
    }

    /// Copies the configurations to keychain entries of their own and saves the
    /// list. The present VPN entries and their keychain entries stay as they are.
    func importTunnels(into list: inout TunnelList) throws {
        var newList = list
        var newReferences = [Data]()
        var importedEntries = [Data]()
        for manager in managers {
            let name = manager.localizedDescription ?? "Unnamed"
            guard let wgQuickConfig = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.asTunnelConfiguration()?.asWgQuickConfig() else {
                wg_log(.error, message: "Unable to read the configuration of the VPN entry '\(name)'; it stays")
                continue
            }
            // iOS can refuse to remove an entry. The user may have changed or
            // deleted its tunnel in the app since then.
            let entry = manager.protocolConfiguration?.passwordReference ?? Data(SHA256.hash(data: Data(wgQuickConfig.utf8)))
            if list.importedEntries?.contains(entry) == true {
                importedEntries.append(entry)
                importedManagers.append(manager)
                continue
            }
            var newName = name
            var number = 2
            var isInList = false
            while let tunnel = newList.tunnels.first(where: { $0.name == newName }) {
                let savedConfig = Keychain.openReference(called: tunnel.passwordReference).flatMap { try? TunnelConfiguration(fromWgQuickConfig: $0) }
                isInList = savedConfig?.asWgQuickConfig() == wgQuickConfig
                if isInList { break }
                newName = "\(name) \(number)"
                number += 1
            }
            if !isInList {
                guard let reference = Keychain.makeReference(containing: wgQuickConfig, called: newName) else { continue }
                newReferences.append(reference)
                newList.tunnels.append(TunnelList.Tunnel(name: newName, passwordReference: reference))
                if manager.isEnabled && newList.switchedOn.isEmpty { newList.switchedOn = [newName] }
                wg_log(.info, message: "Moved the VPN entry '\(name)' to the list of tunnels")
            }
            importedEntries.append(entry)
            importedManagers.append(manager)
        }
        newList.importedEntries = importedEntries.isEmpty ? nil : importedEntries
        guard newList != list else { return }
        do {
            try newList.save()
            guard try TunnelList.load() == newList else { throw CocoaError(.fileWriteUnknown) }
        } catch {
            newReferences.forEach { Keychain.deleteReference(called: $0) }
            throw error
        }
        list = newList
    }

    /// Creates the VPN entry of all tunnels, unless `vpn` is it, and then
    /// removes the entries of the imported ones. Reports the entries that remain:
    /// their keys must stay, and the next launch of the app tries it again.
    func replaceEntries(with vpn: NETunnelProviderManager?, completionHandler: @escaping (NETunnelProviderManager?, [NETunnelProviderManager]) -> Void) {
        guard !importedManagers.isEmpty else {
            completionHandler(vpn, managers)
            return
        }
        guard let vpn = vpn else {
            let vpn = NETunnelProviderManager.makeVPNOfAllTunnels()
            if let manager = importedManagers.first(where: { $0.isEnabled && $0.isOnDemandEnabled }) {
                vpn.onDemandRules = manager.onDemandRules
                vpn.isOnDemandEnabled = true
            }
            vpn.saveAndReload { error in
                if let error = error {
                    wg_log(.error, message: "Failed to create the VPN entry of all tunnels: \(error)")
                    completionHandler(nil, self.managers)
                    return
                }
                self.replaceEntries(with: vpn, completionHandler: completionHandler)
            }
            return
        }
        var remainingEntries = managers
        let group = DispatchGroup()
        for manager in importedManagers {
            group.enter()
            manager.removeFromPreferences { error in
                if let error = error {
                    wg_log(.error, message: "Failed to remove the VPN entry '\(manager.localizedDescription ?? "")': \(error)")
                } else {
                    remainingEntries.removeAll { $0 === manager }
                }
                group.leave()
            }
        }
        group.notify(queue: .main) { completionHandler(vpn, remainingEntries) }
    }
}
