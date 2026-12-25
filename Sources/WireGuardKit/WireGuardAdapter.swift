// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import NetworkExtension
#if os(iOS)
import os
#endif

#if SWIFT_PACKAGE
import WireGuardKitGo
import WireGuardKitC
#endif

public enum WireGuardAdapterError: Error {
    /// Failure to locate tunnel file descriptor.
    case cannotLocateTunnelFileDescriptor

    /// Failure to perform an operation in such state.
    case invalidState

    /// The tunnel was stopped before it finished starting.
    case stoppedWhileStarting

    /// Failure to resolve endpoints.
    case dnsResolution([DNSResolutionError])

    /// Failure to set network settings.
    case setNetworkSettings(Error)

    /// Failure to start WireGuard backend.
    case startWireGuardBackend(Int32)
}

/// Enum representing internal state of the `WireGuardAdapter`
private enum State {
    /// The tunnel is stopped
    case stopped

    /// The tunnel is up and running
    case started(_ handle: Int32, _ settingsGenerator: PacketTunnelSettingsGenerator)

    /// The tunnel is temporarily shutdown due to device going offline
    case temporaryShutdown(_ settingsGenerator: PacketTunnelSettingsGenerator)
}

public class WireGuardAdapter {
    public typealias LogHandler = (WireGuardLogLevel, String) -> Void

    /// Network routes monitor.
    private var networkMonitor: NWPathMonitor?

    /// Packet tunnel provider.
    private weak var packetTunnelProvider: NEPacketTunnelProvider?

    /// Log handler closure.
    private let logHandler: LogHandler

    /// Private queue used to synchronize access to `WireGuardAdapter` members.
    private let workQueue = DispatchQueue(label: "WireGuardAdapterWorkQueue")

    /// Adapter state.
    private var state: State = .stopped

    /// Whether `stop()` was called since the last `start()`. A start occupies
    /// `workQueue` while it resolves the endpoints, so `stop()` sets this flag
    /// before it waits for the queue, and the start gives up when it sees it.
    private var stopRequested = false
    private let stopRequestedLock = NSLock()

    #if os(macOS)
    /// Pending endpoint reset after a network change.
    private var endpointResetWorkItem: DispatchWorkItem?

    /// Number of the latest endpoint reset; a resolution that finishes after
    /// a later reset was scheduled is discarded.
    private var endpointResetGeneration = 0

    /// Serial queue for the DNS resolution of an endpoint reset. The
    /// resolution runs here, not on `workQueue`: getaddrinfo can block for
    /// longer than the 20 seconds macOS allows `stop()`, which runs on
    /// `workQueue`.
    private let endpointResolutionQueue = DispatchQueue(label: "WireGuardAdapterEndpointResolutionQueue")

    /// Delay before resetting endpoints after a network change, so that a
    /// burst of path updates results in a single reset.
    private static let endpointResetDelay: DispatchTimeInterval = .seconds(2)
    #endif

    /// Utun devices claimed by the adapters in this process, by interface name,
    /// with the descriptor each adapter claimed.
    /// When multiple tunnels run in a single extension process, each adapter
    /// must attach to its own utun device rather than to the first one found.
    /// A claim is keyed by interface name, not by descriptor number: the
    /// number of a closed descriptor is given to the next socket the process
    /// opens, which can be the utun device of a later session.
    private static var claimedTunnelDevices = [String: Int32]()
    private static let claimedTunnelDevicesLock = NSLock()

    /// The adapters in this process, as contexts for `wgSetLogger`, oldest
    /// first. The Go bridge has one logger for the whole process; it calls the
    /// last adapter of this list.
    private static var loggerContexts = [UnsafeMutableRawPointer]()
    private static let loggerContextsLock = NSLock()

    /// The utun file descriptor claimed by this adapter, if any.
    private var claimedTunnelFileDescriptor: Int32?

    /// The interface name of the utun device claimed by this adapter, if any.
    private var claimedTunnelInterfaceName: String?

    #if os(iOS)
    /// The other tunnels on the same interface, with their handles while they run.
    private var companions = [(settingsGenerator: PacketTunnelSettingsGenerator, handle: Int32?)]()

    /// The handle of the shared interface, if `companions` is not empty.
    private var mergerHandle: Int32?

    private var reportTimer: DispatchSourceTimer?
    #endif

    /// Tunnel device file descriptor.
    private var tunnelFileDescriptor: Int32? {
        if let claimedTunnelFileDescriptor = claimedTunnelFileDescriptor {
            return claimedTunnelFileDescriptor
        }
        return utunFileDescriptors.first
    }

    /// File descriptors of all utun devices opened by this process.
    private var utunFileDescriptors: [Int32] {
        var fileDescriptors = [Int32]()
        var ctlInfo = ctl_info()
        withUnsafeMutablePointer(to: &ctlInfo.ctl_name) {
            $0.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: $0.pointee)) {
                _ = strcpy($0, "com.apple.net.utun_control")
            }
        }
        for fd: Int32 in 0...1024 {
            var addr = sockaddr_ctl()
            var ret: Int32 = -1
            var len = socklen_t(MemoryLayout.size(ofValue: addr))
            withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    ret = getpeername(fd, $0, &len)
                }
            }
            if ret != 0 || addr.sc_family != AF_SYSTEM {
                continue
            }
            if ctlInfo.ctl_id == 0 {
                ret = ioctl(fd, CTLIOCGINFO, &ctlInfo)
                if ret != 0 {
                    continue
                }
            }
            if addr.sc_id == ctlInfo.ctl_id {
                fileDescriptors.append(fd)
            }
        }
        return fileDescriptors
    }

    /// The descriptor backing this session's `packetFlow`, or nil if it cannot be read.
    /// It is read through the private properties `socket` and `fileDescriptor`;
    /// each is checked with `responds(to:)` first, because KVC on a missing key
    /// raises an Objective-C exception, which would crash the extension. The
    /// caller uses the value only if it is one of the utun control sockets
    /// found by `utunFileDescriptors`.
    private var packetFlowFileDescriptor: Int32? {
        guard let packetFlow = packetTunnelProvider?.packetFlow,
              packetFlow.responds(to: NSSelectorFromString("socket")),
              let socket = packetFlow.value(forKey: "socket") as? NSObject,
              socket.responds(to: NSSelectorFromString("fileDescriptor")),
              let fd = (socket.value(forKey: "fileDescriptor") as? NSNumber)?.int32Value,
              fd >= 0 else { return nil }
        return fd
    }

    /// Claim the utun device belonging to this adapter's tunnel.
    /// By the time the backend is started, `setTunnelNetworkSettings` has
    /// already assigned this tunnel's addresses to its utun device, so among
    /// the unclaimed devices prefer the one carrying one of our addresses.
    private func claimTunnelFileDescriptor(for tunnelConfiguration: TunnelConfiguration) -> Int32? {
        if let claimedTunnelFileDescriptor = claimedTunnelFileDescriptor {
            return claimedTunnelFileDescriptor
        }
        Self.claimedTunnelDevicesLock.lock()
        defer { Self.claimedTunnelDevicesLock.unlock() }
        // Drop the claims whose descriptor no longer belongs to the claimed
        // device: the adapter that made them never released them, and the
        // descriptor was closed, or now belongs to another socket.
        Self.claimedTunnelDevices = Self.claimedTunnelDevices.filter { interfaceName, fd in
            if Self.interfaceName(forTunnelFileDescriptor: fd) == interfaceName { return true }
            logHandler(.notice, "Tunnel device: dropped stale claim \(interfaceName) (descriptor \(fd))")
            return false
        }
        // Every utun descriptor of the process with its interface name. Several
        // descriptors can name one device: wireguard-go runs on a dup of the
        // claimed descriptor.
        let devices: [(fd: Int32, interfaceName: String)] = utunFileDescriptors.compactMap { fd in
            Self.interfaceName(forTunnelFileDescriptor: fd).map { (fd: fd, interfaceName: $0) }
        }
        let candidates = devices.filter { Self.claimedTunnelDevices[$0.interfaceName] == nil }
        // The descriptor of this session's packetFlow is this tunnel's utun
        // device without ambiguity, whatever the claims say. It matters in a
        // system extension, whose process outlives tunnel sessions: a
        // descriptor leaked by an earlier session stays open, and may carry
        // the same addresses as this one.
        let packetFlowFD = packetFlowFileDescriptor
        let own = devices.first { $0.fd == packetFlowFD }
        // Otherwise, the device carrying one of this tunnel's addresses; among
        // several, the highest descriptor, opened last, so not a leaked one.
        let matching = candidates.last { device in
            Self.interface(device.interfaceName, hasAnyAddressOf: tunnelConfiguration.interface.addresses)
        }
        let claimed = Self.claimedTunnelDevices.keys.sorted().joined(separator: ", ")
        guard let device = own ?? matching ?? candidates.last else {
            logHandler(.error, "Tunnel device: none found; packetFlow descriptor \(packetFlowFD.map { String($0) } ?? "unreadable"), \(devices.count) utun descriptors, claimed [\(claimed)]")
            return nil
        }
        let source = own != nil ? "packetFlow" : (matching != nil ? "address match" : "last utun found")
        logHandler(.notice, "Tunnel device: \(device.interfaceName), descriptor \(device.fd) from \(source); packetFlow descriptor \(packetFlowFD.map { String($0) } ?? "unreadable"), \(candidates.count) of \(devices.count) utun descriptors unclaimed, claimed [\(claimed)]")
        Self.claimedTunnelDevices[device.interfaceName] = device.fd
        claimedTunnelFileDescriptor = device.fd
        claimedTunnelInterfaceName = device.interfaceName
        return device.fd
    }

    /// Release the utun device claimed by this adapter.
    private func releaseTunnelFileDescriptor() {
        Self.claimedTunnelDevicesLock.lock()
        defer { Self.claimedTunnelDevicesLock.unlock() }
        if let fileDescriptor = claimedTunnelFileDescriptor, let interfaceName = claimedTunnelInterfaceName,
           Self.claimedTunnelDevices[interfaceName] == fileDescriptor {
            Self.claimedTunnelDevices.removeValue(forKey: interfaceName)
        }
        claimedTunnelFileDescriptor = nil
        claimedTunnelInterfaceName = nil
    }

    /// Returns true if the network interface carries at least one of the given addresses.
    private class func interface(_ interfaceName: String, hasAnyAddressOf addresses: [IPAddressRange]) -> Bool {
        var interfaceAddresses: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&interfaceAddresses) == 0 else { return false }
        defer { freeifaddrs(interfaceAddresses) }

        let addressStrings = addresses.map { "\($0.address)" }
        var cursor = interfaceAddresses
        while let ifaddr = cursor?.pointee {
            cursor = ifaddr.ifa_next
            guard let ifaAddr = ifaddr.ifa_addr, String(cString: ifaddr.ifa_name) == interfaceName else {
                continue
            }
            var addressString: String?
            switch Int32(ifaAddr.pointee.sa_family) {
            case AF_INET:
                var sin = UnsafeRawPointer(ifaAddr).assumingMemoryBound(to: sockaddr_in.self).pointee
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                    addressString = String(cString: buffer)
                }
            case AF_INET6:
                var sin6 = UnsafeRawPointer(ifaAddr).assumingMemoryBound(to: sockaddr_in6.self).pointee
                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &sin6.sin6_addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    addressString = String(cString: buffer)
                }
            default:
                break
            }
            if let addressString = addressString, addressStrings.contains(addressString) {
                return true
            }
        }
        return false
    }

    /// Seconds elapsed since the given time, with one decimal.
    private class func secondsSince(_ start: DispatchTime) -> String {
        let nanoseconds = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
        return String(format: "%.1f", Double(nanoseconds) / 1e9)
    }

    /// Returns a WireGuard version.
    class var backendVersion: String {
        guard let ver = wgVersion() else { return "unknown" }
        let str = String(cString: ver)
        free(UnsafeMutableRawPointer(mutating: ver))
        return str
    }

    /// Returns the tunnel device interface name, or nil on error.
    /// - Returns: String.
    public var interfaceName: String? {
        guard let tunnelFileDescriptor = self.tunnelFileDescriptor else { return nil }
        return Self.interfaceName(forTunnelFileDescriptor: tunnelFileDescriptor)
    }

    /// Returns the interface name of a utun device file descriptor, or nil on error.
    private class func interfaceName(forTunnelFileDescriptor tunnelFileDescriptor: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: Int(IFNAMSIZ))

        return buffer.withUnsafeMutableBufferPointer { mutableBufferPointer in
            guard let baseAddress = mutableBufferPointer.baseAddress else { return nil }

            var ifnameSize = socklen_t(IFNAMSIZ)
            let result = getsockopt(
                tunnelFileDescriptor,
                2 /* SYSPROTO_CONTROL */,
                2 /* UTUN_OPT_IFNAME */,
                baseAddress,
                &ifnameSize)

            if result == 0 {
                return String(cString: baseAddress)
            } else {
                return nil
            }
        }
    }

    // MARK: - Initialization

    /// Designated initializer.
    /// - Parameter packetTunnelProvider: an instance of `NEPacketTunnelProvider`. Internally stored
    ///   as a weak reference.
    /// - Parameter logHandler: a log handler closure.
    public init(with packetTunnelProvider: NEPacketTunnelProvider, logHandler: @escaping LogHandler) {
        self.packetTunnelProvider = packetTunnelProvider
        self.logHandler = logHandler

        setupLogHandler()
    }

    deinit {
        // Make sure that no further calls to the instance of this class can happen after
        // deallocation.
        removeLogHandler()

        // Cancel network monitor
        networkMonitor?.cancel()

        // Shutdown the tunnel
        if case .started(let handle, _) = self.state {
            turnOff(handle)
        }

        releaseTunnelFileDescriptor()
    }

    // MARK: - Public methods

    /// Returns a runtime configuration from WireGuard.
    /// - Parameter completionHandler: completion handler.
    public func getRuntimeConfiguration(completionHandler: @escaping (String?) -> Void) {
        workQueue.async {
            guard case .started(let handle, _) = self.state else {
                completionHandler(nil)
                return
            }

            if let settings = wgGetConfig(handle) {
                completionHandler(String(cString: settings))
                free(settings)
            } else {
                completionHandler(nil)
            }
        }
    }

    #if os(iOS)
    /// Returns the runtime configurations of the tunnels given to `start` as
    /// `companionConfigurations`, in the same order; nil for one that does
    /// not run at the moment.
    public func getCompanionRuntimeConfigurations(completionHandler: @escaping ([String?]) -> Void) {
        workQueue.async {
            completionHandler(self.companions.map { tunnel in
                guard let handle = tunnel.handle, let settings = wgGetConfig(handle) else { return nil }
                defer { free(settings) }
                return String(cString: settings)
            })
        }
    }
    #endif

    /// Start the tunnel tunnel.
    /// - Parameters:
    ///   - tunnelConfiguration: tunnel configuration.
    ///   - companionConfigurations: tunnels to start with it on the same
    ///     interface. Of equal allowed IPs, those of the first tunnel count, and
    ///     this one comes before them. Only on iOS.
    ///   - completionHandler: completion handler.
    public func start(tunnelConfiguration: TunnelConfiguration, companionConfigurations: [TunnelConfiguration] = [], completionHandler: @escaping (WireGuardAdapterError?) -> Void) {
        setStopRequested(false)
        workQueue.async {
            guard case .stopped = self.state else {
                completionHandler(.invalidState)
                return
            }

            let networkMonitor = NWPathMonitor()
            networkMonitor.pathUpdateHandler = { [weak self] path in
                self?.didReceivePathUpdate(path: path)
            }
            networkMonitor.start(queue: self.workQueue)

            do {
                let settingsGenerator = try self.makeSettingsGenerator(with: tunnelConfiguration)
                #if os(iOS)
                self.companions = try companionConfigurations.map { (try self.makeSettingsGenerator(with: $0), nil) }
                let all = [tunnelConfiguration] + companionConfigurations
                for (index, generator) in ([settingsGenerator] + self.companions.map { $0.settingsGenerator }).enumerated() {
                    generator.companions = all.enumerated().filter { $0.offset != index }.map { $0.element }
                }
                #endif
                try self.checkStopNotRequested()
                try self.setNetworkSettings(self.networkSettings(from: settingsGenerator))
                try self.checkStopNotRequested()

                let (wgConfig, resolutionResults) = settingsGenerator.uapiConfiguration()
                self.logEndpointResolutionResults(resolutionResults)

                self.state = .started(
                    try self.startWireGuardBackend(wgConfig: wgConfig, tunnelConfiguration: tunnelConfiguration),
                    settingsGenerator
                )
                self.networkMonitor = networkMonitor
                completionHandler(nil)
            } catch let error as WireGuardAdapterError {
                networkMonitor.cancel()
                // The user stopped the tunnel: do not report an error of its start.
                completionHandler(self.isStopRequested ? .stoppedWhileStarting : error)
            } catch {
                fatalError()
            }
        }
    }

    /// Stop the tunnel.
    /// - Parameter completionHandler: completion handler.
    public func stop(completionHandler: @escaping (WireGuardAdapterError?) -> Void) {
        // The log says how long stop() waits for the work queue and for
        // wgTurnOff: macOS gives the extension 20 seconds to stop a tunnel.
        let calledAt = DispatchTime.now()
        logHandler(.notice, "Adapter stop: called")
        setStopRequested(true)
        workQueue.async {
            self.logHandler(.notice, "Adapter stop: running on the work queue after \(Self.secondsSince(calledAt)) s")
            switch self.state {
            case .started(let handle, _):
                let turnOffAt = DispatchTime.now()
                self.turnOff(handle)
                self.logHandler(.notice, "Adapter stop: wgTurnOff returned after \(Self.secondsSince(turnOffAt)) s")

            case .temporaryShutdown:
                break

            case .stopped:
                completionHandler(.invalidState)
                return
            }

            self.networkMonitor?.cancel()
            self.networkMonitor = nil

            #if os(macOS)
            self.endpointResetWorkItem?.cancel()
            self.endpointResetWorkItem = nil
            #endif

            self.releaseTunnelFileDescriptor()
            self.state = .stopped

            completionHandler(nil)
        }
    }

    /// Update runtime configuration.
    /// - Parameters:
    ///   - tunnelConfiguration: tunnel configuration.
    ///   - completionHandler: completion handler.
    public func update(tunnelConfiguration: TunnelConfiguration, completionHandler: @escaping (WireGuardAdapterError?) -> Void) {
        workQueue.async {
            if case .stopped = self.state {
                completionHandler(.invalidState)
                return
            }

            // Tell the system that the tunnel is going to reconnect using new WireGuard
            // configuration.
            // This will broadcast the `NEVPNStatusDidChange` notification to the GUI process.
            self.packetTunnelProvider?.reasserting = true
            defer {
                self.packetTunnelProvider?.reasserting = false
            }

            do {
                let settingsGenerator = try self.makeSettingsGenerator(with: tunnelConfiguration)
                try self.setNetworkSettings(settingsGenerator.generateNetworkSettings())

                switch self.state {
                case .started(let handle, _):
                    let (wgConfig, resolutionResults) = settingsGenerator.uapiConfiguration()
                    self.logEndpointResolutionResults(resolutionResults)

                    wgSetConfig(handle, wgConfig)
                    #if os(iOS)
                    wgDisableSomeRoamingForBrokenMobileSemantics(handle)
                    #endif

                    self.state = .started(handle, settingsGenerator)

                case .temporaryShutdown:
                    self.state = .temporaryShutdown(settingsGenerator)

                case .stopped:
                    fatalError()
                }

                completionHandler(nil)
            } catch let error as WireGuardAdapterError {
                completionHandler(error)
            } catch {
                fatalError()
            }
        }
    }

    // MARK: - Private methods

    private var isStopRequested: Bool {
        stopRequestedLock.lock()
        defer { stopRequestedLock.unlock() }
        return stopRequested
    }

    private func setStopRequested(_ value: Bool) {
        stopRequestedLock.lock()
        defer { stopRequestedLock.unlock() }
        stopRequested = value
    }

    /// Throws if the tunnel was stopped while it was starting.
    private func checkStopNotRequested() throws {
        if isStopRequested { throw WireGuardAdapterError.stoppedWhileStarting }
    }

    /// Setup WireGuard log handler.
    private func setupLogHandler() {
        Self.loggerContextsLock.lock()
        defer { Self.loggerContextsLock.unlock() }
        let context = Unmanaged.passUnretained(self).toOpaque()
        Self.loggerContexts.append(context)
        Self.setLogger(context: context)
    }

    /// Remove this adapter from the WireGuard log handler. If other adapters
    /// remain in the process, the Go bridge logs through the last of them.
    private func removeLogHandler() {
        Self.loggerContextsLock.lock()
        defer { Self.loggerContextsLock.unlock() }
        let context = Unmanaged.passUnretained(self).toOpaque()
        Self.loggerContexts.removeAll { $0 == context }
        if let remaining = Self.loggerContexts.last {
            Self.setLogger(context: remaining)
        } else {
            wgSetLogger(nil, nil)
        }
    }

    /// Make the Go bridge log through the adapter that `context` points to.
    private class func setLogger(context: UnsafeMutableRawPointer) {
        wgSetLogger(context) { context, logLevel, message in
            guard let context = context, let message = message else { return }

            let unretainedSelf = Unmanaged<WireGuardAdapter>.fromOpaque(context)
                .takeUnretainedValue()

            let swiftString = String(cString: message).trimmingCharacters(in: .newlines)
            let tunnelLogLevel = WireGuardLogLevel(rawValue: logLevel) ?? .verbose

            unretainedSelf.logHandler(tunnelLogLevel, swiftString)
        }
    }

    /// Set network tunnel configuration.
    /// This method ensures that the call to `setTunnelNetworkSettings` does not time out, as in
    /// certain scenarios the completion handler given to it may not be invoked by the system.
    ///
    /// - Parameters:
    ///   - networkSettings: an instance of type `NEPacketTunnelNetworkSettings`.
    /// - Throws: an error of type `WireGuardAdapterError`.
    /// - Returns: `PacketTunnelSettingsGenerator`.
    private func setNetworkSettings(_ networkSettings: NEPacketTunnelNetworkSettings) throws {
        var systemError: Error?
        let condition = NSCondition()

        // Activate the condition
        condition.lock()
        defer { condition.unlock() }

        self.packetTunnelProvider?.setTunnelNetworkSettings(networkSettings) { error in
            systemError = error
            condition.signal()
        }

        // Packet tunnel's `setTunnelNetworkSettings` times out in certain
        // scenarios & never calls the given callback.
        let setTunnelNetworkSettingsTimeout: TimeInterval = 5 // seconds

        if condition.wait(until: Date().addingTimeInterval(setTunnelNetworkSettingsTimeout)) {
            if let systemError = systemError {
                throw WireGuardAdapterError.setNetworkSettings(systemError)
            }
        } else {
            self.logHandler(.error, "setTunnelNetworkSettings timed out after 5 seconds; proceeding anyway")
        }
    }

    /// Resolve peers of the given tunnel configuration.
    /// - Parameter tunnelConfiguration: tunnel configuration.
    /// - Throws: an error of type `WireGuardAdapterError`.
    /// - Returns: The list of resolved endpoints.
    private func resolvePeers(for tunnelConfiguration: TunnelConfiguration) throws -> [Endpoint?] {
        let endpoints = tunnelConfiguration.peers.map { $0.endpoint }
        let resolutionResults = DNSResolver.resolveSync(endpoints: endpoints)
        let resolutionErrors = resolutionResults.compactMap { result -> DNSResolutionError? in
            if case .failure(let error) = result {
                return error
            } else {
                return nil
            }
        }
        assert(endpoints.count == resolutionResults.count)
        guard resolutionErrors.isEmpty else {
            throw WireGuardAdapterError.dnsResolution(resolutionErrors)
        }

        let resolvedEndpoints = resolutionResults.map { result -> Endpoint? in
            // swiftlint:disable:next force_try
            return try! result?.get()
        }

        return resolvedEndpoints
    }

    /// Start WireGuard backend.
    /// - Parameters:
    ///   - wgConfig: WireGuard configuration
    ///   - tunnelConfiguration: tunnel configuration
    /// - Throws: an error of type `WireGuardAdapterError`
    /// - Returns: tunnel handle
    private func startWireGuardBackend(wgConfig: String, tunnelConfiguration: TunnelConfiguration) throws -> Int32 {
        guard let tunnelFileDescriptor = self.claimTunnelFileDescriptor(for: tunnelConfiguration) else {
            throw WireGuardAdapterError.cannotLocateTunnelFileDescriptor
        }

        #if os(iOS)
        let handle = companions.isEmpty ? wgTurnOn(wgConfig, tunnelFileDescriptor)
            : turnOnMerged(wgConfig: wgConfig, tunnelConfiguration: tunnelConfiguration, tunnelFileDescriptor: tunnelFileDescriptor)
        #else
        let handle = wgTurnOn(wgConfig, tunnelFileDescriptor)
        #endif
        if handle < 0 {
            releaseTunnelFileDescriptor()
            throw WireGuardAdapterError.startWireGuardBackend(handle)
        }
        #if os(iOS)
        wgDisableSomeRoamingForBrokenMobileSemantics(handle)
        #endif
        return handle
    }

    private func networkSettings(from settingsGenerator: PacketTunnelSettingsGenerator) -> NEPacketTunnelNetworkSettings {
        #if os(iOS)
        if !companions.isEmpty {
            let shared = TunnelConfiguration.sharingInterface(configurationsOnInterface(first: settingsGenerator.tunnelConfiguration))
            return PacketTunnelSettingsGenerator(tunnelConfiguration: shared, resolvedEndpoints: []).generateNetworkSettings()
        }
        #endif
        return settingsGenerator.generateNetworkSettings()
    }

    /// Turn off the tunnel, and the tunnels that share its interface.
    private func turnOff(_ handle: Int32) {
        wgTurnOff(handle)
        #if os(iOS)
        turnOffCompanions()
        #endif
    }

    #if os(iOS)
    private func turnOffCompanions() {
        reportTimer?.cancel()
        reportTimer = nil
        for index in companions.indices {
            if let handle = companions[index].handle { wgTurnOff(handle) }
            companions[index].handle = nil
        }
        if let mergerHandle = mergerHandle { wgMergeClose(mergerHandle) }
        mergerHandle = nil
    }

    private func configurationsOnInterface(first: TunnelConfiguration) -> [TunnelConfiguration] {
        return [first] + companions.map { $0.settingsGenerator.tunnelConfiguration }
    }

    /// Start this tunnel and its companions on a shared interface.
    /// - Returns: the handle of this tunnel, or a negative number on failure.
    private func turnOnMerged(wgConfig: String, tunnelConfiguration: TunnelConfiguration, tunnelFileDescriptor: Int32) -> Int32 {
        func addresses(of configuration: TunnelConfiguration) -> String {
            return configuration.interface.addresses.map { "\($0.address)" }.joined(separator: ",")
        }
        func dns(of configuration: TunnelConfiguration) -> String {
            return configuration.interface.dns.map { $0.stringRepresentation }.joined(separator: ",")
        }
        let all = configurationsOnInterface(first: tunnelConfiguration)
        let shared = TunnelConfiguration.sharingInterface(all)
        let merger = wgMergeOpen(tunnelFileDescriptor, addresses(of: shared), dns(of: shared))
        guard merger >= 0 else { return merger }
        mergerHandle = merger

        var handles = [Int: Int32]() // by the index in `all`
        for index in TunnelConfiguration.startOrder(of: all) {
            var settings = wgConfig
            if index > 0 {
                let (companionConfig, resolutionResults) = companions[index - 1].settingsGenerator.uapiConfiguration()
                logEndpointResolutionResults(resolutionResults)
                settings = companionConfig
            }
            let handle = wgMergeAdd(merger, "tunnel \(index + 1)", addresses(of: all[index]), dns(of: all[index]),
                                    all[index].interface.dnsMatchDomains.joined(separator: ","), settings, Int32(index))
            guard handle >= 0 else {
                if let ownHandle = handles[0] { wgTurnOff(ownHandle) }
                turnOffCompanions()
                return handle
            }
            handles[index] = handle
            if index > 0 { companions[index - 1].handle = handle }
            wgDisableSomeRoamingForBrokenMobileSemantics(handle)
        }
        logHandler(.notice, "Merged tunnels: \(all.count) on one interface, MTU \(shared.interface.mtu ?? 0)")
        startReporting(handles: handles.sorted { $0.key < $1.key }.map { ("tunnel \($0.key + 1)", $0.value) })
        return handles[0] ?? -1
    }

    /// Log the memory, the handshakes and the dropped packets, at first and every 10 minutes.
    private func startReporting(handles: [(name: String, handle: Int32)]) {
        let timer = DispatchSource.makeTimerSource(queue: workQueue)
        timer.schedule(deadline: .now() + 5, repeating: 600, leeway: .seconds(60))
        timer.setEventHandler { [weak self] in
            guard let self = self, let mergerHandle = self.mergerHandle else { return }
            var info = task_vm_info_data_t()
            var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
            let result = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
            }
            let used = result == KERN_SUCCESS ? String(format: "%.1f", Double(info.phys_footprint) / 1e6) : "?"
            let available = String(format: "%.1f", Double(os_proc_available_memory()) / 1e6)
            var report = "Merged tunnels: extension uses \(used) MB, \(available) MB left until the limit"
            for (name, handle) in handles {
                guard let settings = wgGetConfig(handle) else { continue }
                let wanted = ["last_handshake_time_sec=", "rx_bytes=", "tx_bytes="]
                let values = String(cString: settings).split(separator: "\n").filter { line in wanted.contains { line.hasPrefix($0) } }
                free(settings)
                report += "; \(name): \(values.joined(separator: " "))"
            }
            if let stats = wgMergeStats(mergerHandle) {
                report += "; " + String(cString: stats)
                free(stats)
            }
            self.logHandler(.notice, report)
        }
        reportTimer = timer
        timer.resume()
    }
    #endif

    /// Resolves the hostnames in the given tunnel configuration and return settings generator.
    /// - Parameter tunnelConfiguration: an instance of type `TunnelConfiguration`.
    /// - Throws: an error of type `WireGuardAdapterError`.
    /// - Returns: an instance of type `PacketTunnelSettingsGenerator`.
    private func makeSettingsGenerator(with tunnelConfiguration: TunnelConfiguration) throws -> PacketTunnelSettingsGenerator {
        return PacketTunnelSettingsGenerator(
            tunnelConfiguration: tunnelConfiguration,
            resolvedEndpoints: try self.resolvePeers(for: tunnelConfiguration)
        )
    }

    /// Log DNS resolution results.
    /// - Parameter resolutionErrors: an array of type `[DNSResolutionError]`.
    private func logEndpointResolutionResults(_ resolutionResults: [EndpointResolutionResult?]) {
        for case .some(let result) in resolutionResults {
            switch result {
            case .success((let sourceEndpoint, let resolvedEndpoint)):
                if sourceEndpoint.host == resolvedEndpoint.host {
                    self.logHandler(.verbose, "DNS64: mapped \(sourceEndpoint.host) to itself.")
                } else {
                    self.logHandler(.verbose, "DNS64: mapped \(sourceEndpoint.host) to \(resolvedEndpoint.host)")
                }
            case .failure(let resolutionError):
                self.logHandler(.error, "Failed to resolve endpoint \(resolutionError.address): \(resolutionError.errorDescription ?? "(nil)")")
            }
        }
    }

    /// Helper method used by network path monitor.
    /// - Parameter path: new network path
    #if os(macOS)
    /// Schedule resetting the peer endpoints to their configured addresses,
    /// re-resolving the ones configured with a hostname.
    ///
    /// Unlike iOS, macOS leaves the endpoints alone across a network change.
    /// A peer keeps whatever endpoint it has, which is a problem in two ways:
    /// a hostname that resolves elsewhere on the new network is never picked
    /// up, and a peer that roamed to an address reachable only on the previous
    /// network - a server reached at its internal address, say - keeps being
    /// sent to that address, so the tunnel never handshakes again.
    ///
    /// The work is delayed and coalesced, since a single network change
    /// produces a burst of path updates. The hostnames are resolved on
    /// `endpointResolutionQueue`; the results are applied on `workQueue`,
    /// if the tunnel is still the one that asked for them and no later
    /// reset was scheduled.
    private func scheduleEndpointReset() {
        endpointResetWorkItem?.cancel()
        endpointResetGeneration += 1
        let generation = endpointResetGeneration

        let workItem = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            guard case .started(_, let settingsGenerator) = self.state else { return }

            self.endpointResolutionQueue.async { [weak self] in
                let resolveAt = DispatchTime.now()
                let results = settingsGenerator.resolveConfiguredEndpoints()
                guard let self = self else { return }
                self.workQueue.async {
                    self.logHandler(.verbose, "Endpoint reset: resolution took \(Self.secondsSince(resolveAt)) s")
                    guard generation == self.endpointResetGeneration,
                          case .started(let handle, let currentSettingsGenerator) = self.state,
                          currentSettingsGenerator === settingsGenerator else {
                        self.logHandler(.verbose, "Endpoint reset: discarded, the tunnel stopped or a later reset is pending")
                        return
                    }
                    let (wgConfig, resolutionResults) = settingsGenerator.endpointUapiConfigurationAfterNetworkChange(resolvedWith: results)
                    self.logEndpointResolutionResults(resolutionResults)

                    guard !wgConfig.isEmpty else { return }

                    self.logHandler(.verbose, "Resetting peer endpoints after network change")
                    wgSetConfig(handle, wgConfig)
                    wgBumpSockets(handle)
                }
            }
        }

        endpointResetWorkItem = workItem
        workQueue.asyncAfter(deadline: .now() + Self.endpointResetDelay, execute: workItem)
    }
    #endif

    private func didReceivePathUpdate(path: Network.NWPath) {
        self.logHandler(.verbose, "Network change detected with \(path.status) route and interface order \(path.availableInterfaces)")

        #if os(macOS)
        if case .started(let handle, _) = self.state {
            wgBumpSockets(handle)

            if path.status.isSatisfiable {
                self.scheduleEndpointReset()
            }
        }
        #elseif os(iOS)
        switch self.state {
        case .started(let handle, let settingsGenerator):
            if path.status.isSatisfiable {
                let (wgConfig, resolutionResults) = settingsGenerator.endpointUapiConfiguration()
                self.logEndpointResolutionResults(resolutionResults)

                wgSetConfig(handle, wgConfig)
                wgDisableSomeRoamingForBrokenMobileSemantics(handle)
                wgBumpSockets(handle)
                for case (let settingsGenerator, let handle?) in self.companions {
                    let (wgConfig, resolutionResults) = settingsGenerator.endpointUapiConfiguration()
                    self.logEndpointResolutionResults(resolutionResults)
                    wgSetConfig(handle, wgConfig)
                    wgDisableSomeRoamingForBrokenMobileSemantics(handle)
                    wgBumpSockets(handle)
                }
            } else {
                self.logHandler(.verbose, "Connectivity offline, pausing backend.")

                self.state = .temporaryShutdown(settingsGenerator)
                self.turnOff(handle)
            }

        case .temporaryShutdown(let settingsGenerator):
            guard path.status.isSatisfiable else { return }

            self.logHandler(.verbose, "Connectivity online, resuming backend.")

            do {
                try self.setNetworkSettings(self.networkSettings(from: settingsGenerator))

                let (wgConfig, resolutionResults) = settingsGenerator.uapiConfiguration()
                self.logEndpointResolutionResults(resolutionResults)

                self.state = .started(
                    try self.startWireGuardBackend(wgConfig: wgConfig, tunnelConfiguration: settingsGenerator.tunnelConfiguration),
                    settingsGenerator
                )
            } catch {
                self.logHandler(.error, "Failed to restart backend: \(error.localizedDescription)")
            }

        case .stopped:
            // no-op
            break
        }
        #else
        #error("Unsupported")
        #endif
    }
}

/// A enum describing WireGuard log levels. `verbose` and `error` are defined in
/// `api-apple.go`; `notice` is used only by the Swift code, for the lines that
/// macOS keeps in its own log.
public enum WireGuardLogLevel: Int32 {
    case verbose = 0
    case error = 1
    case notice = 2
}

private extension Network.NWPath.Status {
    /// Returns `true` if the path is potentially satisfiable.
    var isSatisfiable: Bool {
        switch self {
        case .requiresConnection, .satisfied:
            return true
        case .unsatisfied:
            return false
        @unknown default:
            return true
        }
    }
}
