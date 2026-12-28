// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import NetworkExtension
import os
#if os(macOS)
import CryptoKit
#endif

class PacketTunnelProvider: NEPacketTunnelProvider {

    #if os(macOS)
    // Number of tunnels starting or started in this process, used to ensure
    // the exit(0) hack in stopTunnel() doesn't tear down other tunnels in
    // case the OS runs multiple simultaneous tunnels in a single extension
    // process. Tunnels are counted for the entire duration of the start
    // attempt, so that another tunnel stopping meanwhile doesn't consider
    // itself the last one in the process.
    private static var startedTunnelCount = 0
    private static let startedTunnelCountLock = NSLock()
    private var hasStartedTunnel = false

    private func registerStartedTunnel() {
        PacketTunnelProvider.startedTunnelCountLock.lock()
        PacketTunnelProvider.startedTunnelCount += 1
        hasStartedTunnel = true
        PacketTunnelProvider.startedTunnelCountLock.unlock()
    }

    // Returns true if this was the last starting or started tunnel in the
    // process, i.e. the process is free to exit.
    @discardableResult
    private func unregisterStartedTunnel() -> Bool {
        PacketTunnelProvider.startedTunnelCountLock.lock()
        defer { PacketTunnelProvider.startedTunnelCountLock.unlock() }
        if hasStartedTunnel {
            hasStartedTunnel = false
            PacketTunnelProvider.startedTunnelCount -= 1
        }
        return PacketTunnelProvider.startedTunnelCount == 0
    }
    #endif

    private lazy var adapter: WireGuardAdapter = {
        return WireGuardAdapter(with: self) { logLevel, message in
            wg_log(logLevel.osLogLevel, message: message)
        }
    }()

    #if os(macOS)
    // A provider that is never deallocated keeps its utun device open.
    deinit {
        wg_log(.default, staticMessage: "Packet tunnel provider deallocated")
    }
    #endif

    #if os(iOS)
    /// The keychain references of the running tunnels.
    private var runningReferences = [Data]()
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let activationAttemptId = options?["activationAttemptId"] as? String
        #if os(macOS)
        FileManager.prepareExtensionSharedFolder()
        #endif
        let errorNotifier = ErrorNotifier(activationAttemptId: activationAttemptId)

        Logger.configureGlobal(tagged: "NET", withFilePath: FileManager.extensionLogFileURL?.path)
        #if os(macOS)
        FileManager.makeExtensionLogReadable()
        #endif

        wg_log(.default, message: "Starting tunnel from the " + (activationAttemptId == nil ? "OS directly, rather than the app" : "app"))

        #if os(macOS)
        if let wgQuickConfig = options?["WgQuickConfigToStore"] as? String {
            // The app only hands over the configuration, for later starts by macOS.
            wg_log(.default, staticMessage: "Storing the configuration, without starting the tunnel")
            if let proto = self.protocolConfiguration as? NETunnelProviderProtocol {
                Self.storeConfiguration(wgQuickConfig, for: proto)
            }
            completionHandler(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            return
        }

        registerStartedTunnel()
        #endif

        #if os(iOS)
        let tunnelConfigurations = self.switchedOnTunnelConfigurations()
        #else
        let tunnelConfigurations = (self.protocolConfiguration as? NETunnelProviderProtocol)
            .flatMap { Self.tunnelConfiguration(from: $0, options: options) }.map { [$0] } ?? []
        #endif
        guard let tunnelConfiguration = tunnelConfigurations.first else {
            errorNotifier.notify(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            #if os(macOS)
            unregisterStartedTunnel()
            #endif
            completionHandler(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            return
        }

        // Start the tunnel
        adapter.start(tunnelConfiguration: tunnelConfiguration, companionConfigurations: Array(tunnelConfigurations.dropFirst())) { adapterError in
            guard let adapterError = adapterError else {
                let interfaceName = self.adapter.interfaceName ?? "unknown"

                wg_log(.default, message: "Tunnel interface is \(interfaceName)")

                completionHandler(nil)
                return
            }

            #if os(macOS)
            self.unregisterStartedTunnel()
            #endif

            switch adapterError {
            case .cannotLocateTunnelFileDescriptor:
                wg_log(.error, staticMessage: "Starting tunnel failed: could not determine file descriptor")
                errorNotifier.notify(PacketTunnelProviderError.couldNotDetermineFileDescriptor)
                completionHandler(PacketTunnelProviderError.couldNotDetermineFileDescriptor)

            case .dnsResolution(let dnsErrors):
                let hostnamesWithDnsResolutionFailure = dnsErrors.map { $0.address }
                    .joined(separator: ", ")
                wg_log(.error, message: "DNS resolution failed for the following hostnames: \(hostnamesWithDnsResolutionFailure)")
                errorNotifier.notify(PacketTunnelProviderError.dnsResolutionFailure)
                completionHandler(PacketTunnelProviderError.dnsResolutionFailure)

            case .setNetworkSettings(let error):
                wg_log(.error, message: "Starting tunnel failed with setTunnelNetworkSettings returning \(error.localizedDescription)")
                errorNotifier.notify(PacketTunnelProviderError.couldNotSetNetworkSettings)
                completionHandler(PacketTunnelProviderError.couldNotSetNetworkSettings)

            case .startWireGuardBackend(let errorCode):
                wg_log(.error, message: "Starting tunnel failed with wgTurnOn returning \(errorCode)")
                errorNotifier.notify(PacketTunnelProviderError.couldNotStartBackend)
                completionHandler(PacketTunnelProviderError.couldNotStartBackend)

            case .stoppedWhileStarting:
                wg_log(.default, staticMessage: "Starting tunnel given up: the tunnel was stopped")
                completionHandler(adapterError)

            case .invalidState:
                // Must never happen
                fatalError()
            }
        }
    }

    #if os(macOS)
    /// Seconds after which stopTunnel() reports the tunnel as stopped even if
    /// the adapter has not finished stopping. macOS gives up after 20 seconds.
    private static let stopTimeout: DispatchTimeInterval = .seconds(15)
    #endif

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        wg_log(.default, staticMessage: "Stopping tunnel")

        #if os(macOS)
        // A timer source releases its handler, and with it this provider, as
        // soon as it is cancelled; a work item given to asyncAfter keeps it
        // until the deadline.
        let stopTimer = DispatchSource.makeTimerSource(queue: .global())
        #endif

        // Called once, by the adapter or, on macOS, by the timeout below.
        let finishLock = NSLock()
        var isFinished = false
        let finish = { (error: WireGuardAdapterError?) in
            finishLock.lock()
            let wasFinished = isFinished
            isFinished = true
            finishLock.unlock()
            guard !wasFinished else { return }

            #if os(macOS)
            stopTimer.cancel()
            #endif

            ErrorNotifier.removeLastErrorFile()

            if let error = error {
                wg_log(.error, message: "Failed to stop WireGuard adapter: \(error.localizedDescription)")
            }
            completionHandler()

            #if os(macOS)
            // HACK: This is a filthy hack to work around Apple bug 32073323 (dup'd by us as 47526107).
            // Remove it when they finally fix this upstream and the fix has been rolled out to
            // sufficient quantities of users.
            // Since multiple tunnels may be active simultaneously, only exit
            // once the last starting or started tunnel in this process is
            // being stopped. Exiting also closes the utun devices of earlier
            // sessions that did not finish stopping.
            if self.unregisterStartedTunnel() {
                exit(0)
            }
            #endif
        }

        #if os(macOS)
        // If the adapter does not finish stopping, macOS gives up on the
        // session after 20 seconds, and the process keeps the tunnel counted
        // as started and never exits. Report the tunnel as stopped before then.
        stopTimer.schedule(deadline: .now() + Self.stopTimeout)
        stopTimer.setEventHandler {
            finishLock.lock()
            let wasFinished = isFinished
            finishLock.unlock()
            guard !wasFinished else { return }
            wg_log(.error, staticMessage: "Adapter did not stop within 15 seconds; reporting the tunnel as stopped")
            finish(nil)
        }
        stopTimer.activate()
        #endif

        adapter.stop { error in
            finish(error)
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }

        if messageData.count == 1 && messageData[0] == 0 {
            adapter.getRuntimeConfiguration { settings in
                var data: Data?
                if let settings = settings {
                    data = settings.data(using: .utf8)!
                }
                completionHandler(data)
            }
            return
        }
        #if os(iOS)
        if messageData == RunningTunnel.message {
            let references = runningReferences
            adapter.getRuntimeConfiguration { firstSettings in
                self.adapter.getCompanionRuntimeConfigurations { otherSettings in
                    let tunnels = zip(references, [firstSettings] + otherSettings).map { RunningTunnel(passwordReference: $0, settings: $1) }
                    completionHandler(try? PropertyListEncoder().encode(tunnels))
                }
            }
            return
        }
        #endif
        completionHandler(nil)
    }
}

extension PacketTunnelProvider {
    /* On macOS the extension is a system extension running as root, and
     * cannot read the user's login keychain, where the app keeps the
     * configuration. The app passes the configuration in the start options
     * instead. The extension keeps a copy in its own container, readable only
     * by root, for starts that do not come from the app (System Settings,
     * on-demand rules). On iOS the keychain is read as before. */
    static func tunnelConfiguration(from proto: NETunnelProviderProtocol, options: [String: NSObject]?) -> TunnelConfiguration? {
        #if os(macOS)
        if let wgQuickConfig = options?["WgQuickConfig"] as? String {
            storeConfiguration(wgQuickConfig, for: proto)
            return try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig)
        }
        if let cacheURL = configCacheURL(for: proto), let data = try? Data(contentsOf: cacheURL), let wgQuickConfig = String(data: data, encoding: .utf8) {
            wg_log(.info, staticMessage: "Using the configuration stored by the app")
            return try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig)
        }
        #endif
        return proto.asTunnelConfiguration()
    }

    #if os(iOS)
    /// Reads the tunnels that are switched on, in this order. Returns none if
    /// one of them cannot be read, so that the app does not show it as active.
    private func switchedOnTunnelConfigurations() -> [TunnelConfiguration] {
        do {
            if let list = try TunnelList.load() {
                let tunnels = list.switchedOnTunnels
                let configurations = tunnels.compactMap { tunnel in
                    Keychain.openReference(called: tunnel.passwordReference).flatMap { try? TunnelConfiguration(fromWgQuickConfig: $0) }
                }
                guard configurations.count == tunnels.count else {
                    wg_log(.error, message: "Read \(configurations.count) of \(tunnels.count) configurations")
                    return []
                }
                runningReferences = tunnels.map { $0.passwordReference }
                return configurations
            }
        } catch {
            wg_log(.error, message: "Failed to read the list of tunnels: \(error)")
            return []
        }
        // An entry for one tunnel, which the app has not replaced yet.
        return (protocolConfiguration as? NETunnelProviderProtocol)?.asTunnelConfiguration().map { [$0] } ?? []
    }
    #endif

    #if os(macOS)
    private static func storeConfiguration(_ wgQuickConfig: String, for proto: NETunnelProviderProtocol) {
        guard let cacheURL = configCacheURL(for: proto) else { return }
        do {
            try FileManager.default.createDirectory(at: cacheURL.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try Data(wgQuickConfig.utf8).write(to: cacheURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cacheURL.path)
        } catch {
            wg_log(.error, message: "Unable to store the configuration cache: \(error.localizedDescription)")
        }
    }

    /* One file per tunnel, named by a hash of the tunnel's keychain reference. */
    private static func configCacheURL(for proto: NETunnelProviderProtocol) -> URL? {
        guard let ref = proto.passwordReference,
              let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        let name = SHA256.hash(data: ref).map { String(format: "%02x", $0) }.joined()
        return base.appendingPathComponent("ConfigCache", isDirectory: true).appendingPathComponent(name + ".conf")
    }
    #endif
}

extension WireGuardLogLevel {
    var osLogLevel: OSLogType {
        switch self {
        case .verbose:
            return .debug
        case .error:
            return .error
        case .notice:
            // macOS writes this level to disk; it does not keep .debug.
            return .default
        }
    }
}
