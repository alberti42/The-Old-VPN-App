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

    /// The indexes of the tunnels in `all` that carry the packets of the tunnel
    /// at `index`, by the rule of the Go bridge: the most specific allowed IPs
    /// that contain a server's address, and of equal ones those of the first tunnel.
    private static func carriers(ofTunnelAt index: Int, in all: [TunnelConfiguration]) -> Set<Int> {
        return Set(all[index].peers.compactMap { $0.endpoint?.ipAddress }.compactMap { address in
            var best: (index: Int, length: UInt8)?
            for (other, configuration) in all.enumerated() where other != index {
                if let length = configuration.allowedPrefixLength(containing: address), best.map({ length > $0.length }) ?? true {
                    best = (other, length)
                }
            }
            return best?.index
        })
    }

    /// Returns the order in which to start tunnels that share an interface:
    /// each one after those that carry its packets.
    static func startOrder(of all: [TunnelConfiguration]) -> [Int] {
        let carriers = all.indices.map { self.carriers(ofTunnelAt: $0, in: all) }
        var order = [Int](), waiting = Array(all.indices)
        while !waiting.isEmpty {
            let next = waiting.firstIndex { carriers[$0].isSubset(of: order) } ?? 0
            order.append(waiting.remove(at: next))
        }
        return order
    }

    /// Returns a configuration for the network settings of the interface that
    /// the tunnels share: one address of each IP version, the allowed IPs of all
    /// of them, and an MTU that leaves 80 bytes for each further encryption.
    ///
    /// iOS accepts one list of DNS servers. It gets those of one tunnel, and the
    /// match domains of all; the Go bridge sends each query to the servers of
    /// the tunnel that has the match domain. The one tunnel is one without match
    /// domains, whose servers resolve all names, or else the first to start.
    /// Its servers are left out if another tunnel has none of their IP version.
    static func sharingInterface(_ all: [TunnelConfiguration]) -> TunnelConfiguration {
        let addresses = all.flatMap { $0.interface.addresses }
        var shared = all[0].interface
        shared.addresses = [addresses.first { $0.address is IPv4Address }, addresses.first { $0.address is IPv6Address }].compactMap { $0 }

        let interfaces = startOrder(of: all).map { all[$0].interface }.filter { !$0.dns.isEmpty }
        let resolveAll = interfaces.filter { $0.dnsMatchDomains.isEmpty }
        let candidates = resolveAll.isEmpty ? interfaces : resolveAll
        if let first = candidates.first {
            // The Go bridge can send a query only to a server of the same IP version.
            let hasServer = { (interface: InterfaceConfiguration, isIPv4: Bool) in interface.dns.contains { ($0.address is IPv4Address) == isIPv4 } }
            let usable = [true, false].filter { isIPv4 in interfaces.allSatisfy { $0.dnsMatchDomains.isEmpty || hasServer($0, isIPv4) } }
            let servers = candidates.map { $0.dns.filter { usable.contains($0.address is IPv4Address) } }
            shared.dns = servers.first { !$0.isEmpty } ?? first.dns
            shared.dnsSearch = interfaces.flatMap { $0.dnsSearch }
            shared.dnsMatchDomains = resolveAll.isEmpty ? interfaces.flatMap { $0.dnsMatchDomains } : []
        }

        // levels[n]: how often a packet is already encrypted, at most, when it enters tunnel n.
        var levels = [Int](repeating: 0, count: all.count)
        func follow(_ index: Int, level: Int, path: Set<Int>) {
            for carrier in carriers(ofTunnelAt: index, in: all).subtracting(path) {
                levels[carrier] = max(levels[carrier], level)
                follow(carrier, level: level + 1, path: path.union([carrier]))
            }
        }
        all.indices.forEach { follow($0, level: 1, path: [$0]) }
        let limits = all.indices.map { Int(all[$0].interface.mtu ?? 1420) - 80 * levels[$0] }
        shared.mtu = UInt16(max(576, min(1280, limits.min() ?? 1280)))

        // Two tunnels can have the same server.
        var peers = [PeerConfiguration]()
        for peer in all.flatMap({ $0.peers }) {
            if let index = peers.firstIndex(where: { $0.publicKey == peer.publicKey }) {
                peers[index].allowedIPs += peer.allowedIPs
            } else {
                peers.append(peer)
            }
        }
        return TunnelConfiguration(name: all[0].name, interface: shared, peers: peers)
    }
}
