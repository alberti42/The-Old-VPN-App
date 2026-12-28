// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import Foundation

enum UpdateKeysError: Error {
    case notAConfiguration
    case differentServer
    case sameKeys
}

extension TunnelConfiguration {
    /// Returns this configuration with the keys of `wgQuickConfig`, a complete
    /// configuration that the same server issued later: the private key, the
    /// preshared key of each peer, and the addresses, which the server assigns
    /// together with the key. Every other setting is kept.
    ///
    /// The peers of both configurations must have the same public keys, so that
    /// the keys of one server do not end up in the tunnel to another.
    func updatingKeys(fromWgQuickConfig wgQuickConfig: String) throws -> TunnelConfiguration {
        guard let newConfiguration = try? TunnelConfiguration(fromWgQuickConfig: wgQuickConfig),
              !newConfiguration.peers.isEmpty, !newConfiguration.interface.addresses.isEmpty else {
            throw UpdateKeysError.notAConfiguration
        }
        guard Set(newConfiguration.peers.map { $0.publicKey }) == Set(peers.map { $0.publicKey }) else {
            throw UpdateKeysError.differentServer
        }
        guard newConfiguration.interface.privateKey != interface.privateKey else {
            throw UpdateKeysError.sameKeys
        }

        var updatedInterface = interface
        updatedInterface.privateKey = newConfiguration.interface.privateKey
        updatedInterface.addresses = newConfiguration.interface.addresses
        let updatedPeers = peers.map { peer -> PeerConfiguration in
            var updatedPeer = peer
            updatedPeer.preSharedKey = newConfiguration.peers.first { $0.publicKey == peer.publicKey }?.preSharedKey
            return updatedPeer
        }
        return TunnelConfiguration(name: name, interface: updatedInterface, peers: updatedPeers, renewalURL: renewalURL, originalText: originalText)
    }
}

extension UpdateKeysError: WireGuardAppError {
    var alertText: AlertText {
        switch self {
        case .notAConfiguration:
            return (tr("alertUpdateKeysFailedTitle"), tr("alertUpdateKeysNotAConfigurationMessage"))
        case .differentServer:
            return (tr("alertUpdateKeysFailedTitle"), tr("alertUpdateKeysDifferentServerMessage"))
        case .sameKeys:
            return (tr("alertUpdateKeysFailedTitle"), tr("alertUpdateKeysSameKeysMessage"))
        }
    }
}
