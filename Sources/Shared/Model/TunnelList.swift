// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import Foundation

/// The tunnels of the iOS app, and which of them are switched on. iOS allows
/// one active VPN at a time, so the app has one VPN entry in the iOS settings,
/// and the extension runs all tunnels that are switched on behind it.
///
/// The app writes the list to its app group, and the extension reads it. The
/// configurations, with their keys, stay in the keychain.
struct TunnelList: Codable, Equatable {
    struct Tunnel: Codable, Equatable {
        var name: String
        var passwordReference: Data
    }

    var tunnels = [Tunnel]()

    /// The names of the tunnels that run when the VPN runs, in the order in
    /// which the user switched them on. When the user switches off the last
    /// one, its name stays: a start from the iOS settings then runs it again.
    var switchedOn = [String]()

    /// The names of the tunnels that ran together when a tunnel was last
    /// switched on, or all were switched off at once. Switching off one after
    /// the other keeps them all. They run again only if the user asks for it.
    var previous: [String]?

    /// The VPN entries of earlier versions whose tunnels are in the list, by the
    /// reference or a hash of their configuration, as long as iOS has them.
    var importedEntries: [Data]?

    var switchedOnTunnels: [Tunnel] {
        return switchedOn.compactMap { name in tunnels.first { $0.name == name } }
    }

    /// Reads the list. Returns nil if there is no file yet, and throws if the
    /// file cannot be read: the caller must not take that for an empty list,
    /// because it deletes the keys of tunnels that are not in the list.
    static func load() throws -> TunnelList? {
        guard let url = FileManager.tunnelListFileURL else { throw CocoaError(.fileNoSuchFile) }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile {
            return nil
        }
        return try PropertyListDecoder().decode(TunnelList.self, from: data)
    }

    func save() throws {
        guard let url = FileManager.tunnelListFileURL else { throw CocoaError(.fileNoSuchFile) }
        try PropertyListEncoder().encode(self).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

/// The state of a running tunnel, which the extension reports to the app.
struct RunningTunnel: Codable {
    let passwordReference: Data
    let settings: String? // as returned by wgGetConfig

    /// The message to the extension that asks for the running tunnels.
    static let message = Data([1])
}
