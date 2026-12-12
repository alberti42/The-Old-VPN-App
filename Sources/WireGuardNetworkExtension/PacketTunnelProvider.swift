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
        registerStartedTunnel()
        #endif

        guard let tunnelProviderProtocol = self.protocolConfiguration as? NETunnelProviderProtocol,
              let tunnelConfiguration = Self.tunnelConfiguration(from: tunnelProviderProtocol, options: options) else {
            errorNotifier.notify(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            #if os(macOS)
            unregisterStartedTunnel()
            #endif
            completionHandler(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            return
        }

        // Start the tunnel
        adapter.start(tunnelConfiguration: tunnelConfiguration, isSplitDNSEnabled: tunnelProviderProtocol.isSplitDNSEnabled) { adapterError in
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

            case .invalidState:
                // Must never happen
                fatalError()
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        wg_log(.default, staticMessage: "Stopping tunnel")

        adapter.stop { error in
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
            // being stopped.
            if self.unregisterStartedTunnel() {
                exit(0)
            }
            #endif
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
        } else {
            completionHandler(nil)
        }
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
        let cacheURL = configCacheURL(for: proto)
        if let wgQuickConfig = options?["WgQuickConfig"] as? String {
            if let cacheURL = cacheURL {
                do {
                    try FileManager.default.createDirectory(at: cacheURL.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                    try Data(wgQuickConfig.utf8).write(to: cacheURL, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cacheURL.path)
                } catch {
                    wg_log(.error, message: "Unable to store the configuration cache: \(error.localizedDescription)")
                }
            }
            return try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig)
        }
        if let cacheURL = cacheURL, let data = try? Data(contentsOf: cacheURL), let wgQuickConfig = String(data: data, encoding: .utf8) {
            wg_log(.info, staticMessage: "Using the configuration cached at the last start from the app")
            return try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig)
        }
        #endif
        return proto.asTunnelConfiguration()
    }

    #if os(macOS)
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
