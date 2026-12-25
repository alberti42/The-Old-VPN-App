// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import NetworkExtension

enum PacketTunnelProviderError: String, Error {
    case savedProtocolConfigurationIsInvalid
    case dnsResolutionFailure
    case couldNotStartBackend
    case couldNotDetermineFileDescriptor
    case couldNotSetNetworkSettings
}

extension NETunnelProviderProtocol {
    convenience init?(tunnelConfiguration: TunnelConfiguration, previouslyFrom old: NEVPNProtocol? = nil) {
        self.init()

        guard let name = tunnelConfiguration.name else { return nil }
        guard let appId = Bundle.main.bundleIdentifier else { return nil }
        providerBundleIdentifier = "\(appId).network-extension"
        passwordReference = Keychain.makeReference(containing: tunnelConfiguration.asWgQuickConfig(), called: name, previouslyReferencedBy: old?.passwordReference)
        if passwordReference == nil {
            return nil
        }
        #if os(macOS)
        providerConfiguration = ["UID": getuid()]
        #endif

        let endpoints = tunnelConfiguration.peers.compactMap { $0.endpoint }
        if endpoints.count == 1 {
            serverAddress = endpoints[0].stringRepresentation
        } else if endpoints.isEmpty {
            serverAddress = "Unspecified"
        } else {
            serverAddress = "Multiple endpoints"
        }
    }

    func asTunnelConfiguration(called name: String? = nil) -> TunnelConfiguration? {
        if let passwordReference = passwordReference,
            let config = Keychain.openReference(called: passwordReference) {
            return try? TunnelConfiguration(fromWgQuickConfig: config, called: name)
        }
        if let oldConfig = providerConfiguration?["WgQuickConfig"] as? String {
            return try? TunnelConfiguration(fromWgQuickConfig: oldConfig, called: name)
        }
        return nil
    }

    func destroyConfigurationReference() {
        guard let ref = passwordReference else { return }
        Keychain.deleteReference(called: ref)
    }

    func verifyConfigurationReference() -> Bool {
        guard let ref = passwordReference else { return false }
        return Keychain.verifyReference(called: ref)
    }

    /// Versions 2.0.0-beta.2 to 2.1.0-beta.1 had a Split DNS checkbox, stored in
    /// `providerConfiguration`, that used the search domains as match domains.
    /// Writes them to the configuration as DNSMatchDomains instead. The keychain
    /// item is updated in place, so that `passwordReference` stays valid.
    private func migrateSplitDNSIfNeeded(called name: String) -> Bool {
        guard providerConfiguration?["SplitDNS"] as? Bool == true,
              let ref = passwordReference,
              let tunnelConfiguration = asTunnelConfiguration(called: name) else { return false }
        if tunnelConfiguration.interface.dnsMatchDomains.isEmpty {
            wg_log(.info, message: "Migrating Split DNS to DNSMatchDomains for '\(name)'")
            tunnelConfiguration.interface.dnsMatchDomains = tunnelConfiguration.interface.dnsSearch.filter { !$0.isEmpty }
            guard Keychain.updateReference(called: ref, containing: tunnelConfiguration.asWgQuickConfig()) else { return false }
        }
        providerConfiguration?["SplitDNS"] = nil
        return true
    }

    @discardableResult
    func migrateConfigurationIfNeeded(called name: String) -> Bool {
        if migrateSplitDNSIfNeeded(called: name) { return true }
        /* This is how we did things before we switched to putting items
         * in the keychain. But it's still useful to keep the migration
         * around so that .mobileconfig files are easier.
         */
        if let oldConfig = providerConfiguration?["WgQuickConfig"] as? String {
            #if os(macOS)
            providerConfiguration = ["UID": getuid()]
            #elseif os(iOS)
            providerConfiguration = nil
            #else
            #error("Unimplemented")
            #endif
            guard passwordReference == nil else { return true }
            wg_log(.info, message: "Migrating tunnel configuration '\(name)'")
            passwordReference = Keychain.makeReference(containing: oldConfig, called: name)
            return true
        }
        #if os(macOS)
        if passwordReference != nil && providerConfiguration?["UID"] == nil && verifyConfigurationReference() {
            providerConfiguration = ["UID": getuid()]
            return true
        }
        #elseif os(iOS)
        /* Update the stored reference from the old iOS 14 one to the canonical iOS 15 one.
         * The iOS 14 ones are 96 bits, while the iOS 15 ones are 160 bits. We do this so
         * that we can have fast set exclusion in deleteReferences safely. */
        if passwordReference != nil && passwordReference!.count == 12 {
            var result: CFTypeRef?
            let ret = SecItemCopyMatching([kSecValuePersistentRef: passwordReference!,
                                           kSecReturnPersistentRef: true] as CFDictionary,
                                           &result)
            if ret != errSecSuccess || result == nil {
                return false
            }
            guard let newReference = result as? Data else { return false }
            if !newReference.elementsEqual(passwordReference!) {
                wg_log(.info, message: "Migrating iOS 14-style keychain reference to iOS 15-style keychain reference for '\(name)'")
                passwordReference = newReference
                return true
            }
        }
        #endif
        return false
    }
}

#if os(iOS)
/// The tunnels that run together with a tunnel. iOS allows one active VPN at a
/// time, so the extension runs them behind the interface of that tunnel: those
/// that the user switched on in addition, and those through which the server of
/// one of them is reached.
enum CompanionTunnels {
    /// The state of a companion, which the extension reports.
    struct State: Codable {
        let passwordReference: Data
        let settings: String? // as returned by wgGetConfig
    }

    /// The message to the extension that asks for the states.
    static let statesMessage = Data([1])

    /// Saves the keychain references of the companions of each tunnel, by
    /// its own reference. The extension also reads them when iOS starts it.
    static func save(_ references: [Data: [Data]]) {
        guard let url = FileManager.companionTunnelsFileURL else { return }
        let entries = Dictionary(uniqueKeysWithValues: references.map { ($0.key.base64EncodedString(), $0.value) })
        guard entries != load(from: url) else { return }
        do {
            try PropertyListEncoder().encode(entries).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            wg_log(.error, message: "Unable to save the companion tunnels: \(error.localizedDescription)")
        }
    }

    static func references(for passwordReference: Data) -> [Data] {
        guard let url = FileManager.companionTunnelsFileURL else { return [] }
        return load(from: url)?[passwordReference.base64EncodedString()] ?? []
    }

    private static func load(from url: URL) -> [String: [Data]]? {
        return (try? Data(contentsOf: url)).flatMap { try? PropertyListDecoder().decode([String: [Data]].self, from: $0) }
    }
}
#endif
