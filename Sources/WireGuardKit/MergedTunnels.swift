// SPDX-License-Identifier: MIT
// Copyright © 2026 Andrea Alberti. All Rights Reserved.

import Foundation
import Network

extension IPAddressRange {
    /// Whether the range contains the address.
    func contains(_ other: IPAddress) -> Bool {
        let network = address.rawValue, host = other.rawValue
        guard network.count == host.count else { return false }
        var bits = Int(networkPrefixLength)
        for (networkByte, hostByte) in zip(network, host) {
            guard bits > 0 else { return true }
            let mask: UInt8 = bits >= 8 ? 0xff : ~(0xff >> UInt8(bits))
            if networkByte & mask != hostByte & mask { return false }
            bits -= 8
        }
        return true
    }
}

extension Endpoint {
    var ipAddress: IPAddress? {
        switch host {
        case .ipv4(let address): return address
        case .ipv6(let address): return address
        default: return nil
        }
    }
}

extension TunnelConfiguration {
    /// The length of the longest allowed prefix that contains the address.
    private func allowedPrefixLength(containing address: IPAddress) -> UInt8? {
        return peers.flatMap { $0.allowedIPs }.filter { $0.contains(address) }.map { $0.networkPrefixLength }.max()
    }

    /// Whether the server at `endpoint` is reached through this tunnel.
    func carries(_ endpoint: Endpoint) -> Bool {
        guard let address = endpoint.ipAddress else { return false }
        return allowedPrefixLength(containing: address) != nil
    }

    /// Returns the index of the tunnel through which the server of this tunnel
    /// is reached: the one with the most specific allowed IPs that contain the
    /// server's address. A tunnel for all traffic does not count, because this
    /// tunnel also works without it.
    public func indexOfOuterTunnel(among others: [TunnelConfiguration]) -> Int? {
        let ownKeys = Set(peers.map { $0.publicKey })
        var best: (index: Int, length: UInt8)?
        for endpoint in peers.compactMap({ $0.endpoint }) {
            guard let address = endpoint.ipAddress else { continue }
            for (index, other) in others.enumerated() where ownKeys.isDisjoint(with: other.peers.map { $0.publicKey }) {
                if let length = other.allowedPrefixLength(containing: address), length > (best?.length ?? 0) {
                    best = (index, length)
                }
            }
        }
        return best?.index
    }

    /// Returns a configuration for the network settings of the interface that
    /// this tunnel shares with `outerTunnels`: one address of each IP version,
    /// the allowed IPs of all of them, and an MTU that leaves 80 bytes for the
    /// second encryption.
    ///
    /// iOS accepts one list of DNS servers. It gets those of one tunnel, and the
    /// match domains of all; the Go bridge sends each query to the servers of
    /// the tunnel that has the match domain. The one tunnel is one without match
    /// domains, whose servers resolve all names, or else an outer tunnel.
    func sharingInterface(with outerTunnels: [TunnelConfiguration]) -> TunnelConfiguration {
        let all = [self] + outerTunnels
        let addresses = all.flatMap { $0.interface.addresses }
        var shared = interface
        shared.addresses = [addresses.first { $0.address is IPv4Address }, addresses.first { $0.address is IPv6Address }].compactMap { $0 }
        let interfaces = (outerTunnels + [self]).map { $0.interface }.filter { !$0.dns.isEmpty }
        let resolvesAll = interfaces.first { $0.dnsMatchDomains.isEmpty }
        if let dnsInterface = resolvesAll ?? interfaces.first {
            shared.dns = dnsInterface.dns
            shared.dnsSearch = interfaces.flatMap { $0.dnsSearch }
            shared.dnsMatchDomains = resolvesAll != nil ? [] : interfaces.flatMap { $0.dnsMatchDomains }
        }
        let limits = all.compactMap { $0.interface.mtu } + outerTunnels.compactMap { $0.interface.mtu }.filter { $0 > 80 }.map { $0 - 80 }
        shared.mtu = min(1280, limits.min() ?? 1280)

        var keys = Set<PublicKey>()
        return TunnelConfiguration(name: name, interface: shared, peers: all.flatMap { $0.peers }.filter { keys.insert($0.publicKey).inserted })
    }
}
