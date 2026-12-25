// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

public final class TunnelConfiguration {
    public var name: String?
    public var interface: InterfaceConfiguration
    public let peers: [PeerConfiguration]
    /// The web page where the user gets a new configuration for this tunnel.
    public let renewalURL: URL?
    /// The text this configuration was read from, with the comments of the
    /// user. It can be older than the other properties.
    public let originalText: String?

    public init(name: String?, interface: InterfaceConfiguration, peers: [PeerConfiguration], renewalURL: URL? = nil, originalText: String? = nil) {
        self.interface = interface
        self.peers = peers
        self.name = name
        self.renewalURL = renewalURL
        self.originalText = originalText

        let peerPublicKeysArray = peers.map { $0.publicKey }
        let peerPublicKeysSet = Set<PublicKey>(peerPublicKeysArray)
        if peerPublicKeysArray.count != peerPublicKeysSet.count {
            fatalError("Two or more peers cannot have the same public key")
        }
    }
}

extension TunnelConfiguration: Equatable {
    public static func == (lhs: TunnelConfiguration, rhs: TunnelConfiguration) -> Bool {
        return lhs.name == rhs.name &&
            lhs.interface == rhs.interface &&
            Set(lhs.peers) == Set(rhs.peers) &&
            lhs.renewalURL == rhs.renewalURL
    }
}
