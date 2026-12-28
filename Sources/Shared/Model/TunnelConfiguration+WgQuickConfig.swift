// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

extension TunnelConfiguration {

    enum ParserState {
        case inInterfaceSection
        case inPeerSection
        case inTunnelSection
        case notInASection
    }

    enum ParseError: Error {
        case invalidLine(String.SubSequence)
        case noInterface
        case multipleInterfaces
        case interfaceHasNoPrivateKey
        case interfaceHasInvalidPrivateKey(String)
        case interfaceHasInvalidListenPort(String)
        case interfaceHasInvalidAddress(String)
        case interfaceHasInvalidDNS(String)
        case interfaceHasInvalidMTU(String)
        case interfaceHasUnrecognizedKey(String)
        case peerHasNoPublicKey
        case peerHasInvalidPublicKey(String)
        case peerHasInvalidPreSharedKey(String)
        case peerHasInvalidAllowedIP(String)
        case peerHasInvalidEndpoint(String)
        case peerHasInvalidPersistentKeepAlive(String)
        case peerHasInvalidTransferBytes(String)
        case peerHasInvalidLastHandshakeTime(String)
        case peerHasUnrecognizedKey(String)
        case multipleTunnelSections
        case tunnelHasInvalidRenewalURL(String)
        case tunnelHasUnrecognizedKey(String)
        case multiplePeersWithSamePublicKey
        case multipleEntriesForKey(String)
    }

    convenience init(fromWgQuickConfig wgQuickConfig: String, called name: String? = nil) throws {
        var interfaceConfiguration: InterfaceConfiguration?
        var peerConfigurations = [PeerConfiguration]()
        var hasTunnelSection = false
        var renewalURL: URL?

        let lines = wgQuickConfig.split { $0.isNewline }

        var parserState = ParserState.notInASection
        var attributes = [String: String]()

        for (lineIndex, line) in lines.enumerated() {
            var trimmedLine: String
            if let commentRange = line.range(of: "#") {
                trimmedLine = String(line[..<commentRange.lowerBound])
            } else {
                trimmedLine = String(line)
            }

            trimmedLine = trimmedLine.trimmingCharacters(in: .whitespacesAndNewlines)
            let lowercasedLine = trimmedLine.lowercased()

            if !trimmedLine.isEmpty {
                if let equalsIndex = trimmedLine.firstIndex(of: "=") {
                    // Line contains an attribute
                    let keyWithCase = trimmedLine[..<equalsIndex].trimmingCharacters(in: .whitespacesAndNewlines)
                    let key = keyWithCase.lowercased()
                    let value = trimmedLine[trimmedLine.index(equalsIndex, offsetBy: 1)...].trimmingCharacters(in: .whitespacesAndNewlines)
                    // A "#" inside the address starts a comment and would cut the address short.
                    if key == "renewalurl", let commentStart = line.firstIndex(of: "#"), commentStart > line.startIndex,
                       !line[line.index(before: commentStart)].isWhitespace {
                        throw ParseError.tunnelHasInvalidRenewalURL(line[line.index(after: line.firstIndex(of: "=")!)...].trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                    let keysWithMultipleEntriesAllowed: Set<String> = ["address", "allowedips", "dns", "dnsmatchdomains"]
                    if let presentValue = attributes[key] {
                        if keysWithMultipleEntriesAllowed.contains(key) {
                            attributes[key] = presentValue + "," + value
                        } else {
                            throw ParseError.multipleEntriesForKey(keyWithCase)
                        }
                    } else {
                        attributes[key] = value
                    }
                    let interfaceSectionKeys: Set<String> = ["privatekey", "listenport", "address", "dns", "dnsmatchdomains", "mtu"]
                    let peerSectionKeys: Set<String> = ["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"]
                    let tunnelSectionKeys: Set<String> = ["renewalurl"]
                    if parserState == .inInterfaceSection {
                        guard interfaceSectionKeys.contains(key) else {
                            throw ParseError.interfaceHasUnrecognizedKey(keyWithCase)
                        }
                    } else if parserState == .inPeerSection {
                        guard peerSectionKeys.contains(key) else {
                            throw ParseError.peerHasUnrecognizedKey(keyWithCase)
                        }
                    } else if parserState == .inTunnelSection {
                        guard tunnelSectionKeys.contains(key) else {
                            throw ParseError.tunnelHasUnrecognizedKey(keyWithCase)
                        }
                    }
                } else if lowercasedLine != "[interface]" && lowercasedLine != "[peer]" && lowercasedLine != "[tunnel]" {
                    throw ParseError.invalidLine(line)
                }
            }

            let isLastLine = lineIndex == lines.count - 1

            if isLastLine || lowercasedLine == "[interface]" || lowercasedLine == "[peer]" || lowercasedLine == "[tunnel]" {
                // Previous section has ended; process the attributes collected so far
                if parserState == .inInterfaceSection {
                    let interface = try TunnelConfiguration.collate(interfaceAttributes: attributes)
                    guard interfaceConfiguration == nil else { throw ParseError.multipleInterfaces }
                    interfaceConfiguration = interface
                } else if parserState == .inPeerSection {
                    let peer = try TunnelConfiguration.collate(peerAttributes: attributes)
                    peerConfigurations.append(peer)
                } else if parserState == .inTunnelSection {
                    renewalURL = try TunnelConfiguration.collate(tunnelAttributes: attributes)
                }
            }

            if lowercasedLine == "[interface]" {
                parserState = .inInterfaceSection
                attributes.removeAll()
            } else if lowercasedLine == "[peer]" {
                parserState = .inPeerSection
                attributes.removeAll()
            } else if lowercasedLine == "[tunnel]" {
                guard !hasTunnelSection else { throw ParseError.multipleTunnelSections }
                hasTunnelSection = true
                parserState = .inTunnelSection
                attributes.removeAll()
            }
        }

        let peerPublicKeysArray = peerConfigurations.map { $0.publicKey }
        let peerPublicKeysSet = Set<PublicKey>(peerPublicKeysArray)
        if peerPublicKeysArray.count != peerPublicKeysSet.count {
            throw ParseError.multiplePeersWithSamePublicKey
        }

        if let interfaceConfiguration = interfaceConfiguration {
            self.init(name: name, interface: interfaceConfiguration, peers: peerConfigurations, renewalURL: renewalURL,
                      originalText: TunnelConfiguration.lines(of: wgQuickConfig).joined(separator: "\n"))
        } else {
            throw ParseError.noInterface
        }
    }

    /// The configuration as text. If it was read from a text, the comments and
    /// the layout of that text are kept, and only the lines whose values
    /// changed since then are written anew.
    ///
    /// - Parameter commentingOutForkKeys: comment out the keys that the official
    ///   WireGuard apps and wg-quick(8) reject, below a line that explains them.
    func asWgQuickConfig(commentingOutForkKeys: Bool = false) -> String {
        let text = updatedOriginalText() ?? textWithoutComments()
        return commentingOutForkKeys ? TunnelConfiguration.commentingOutForkKeys(in: text) : text
    }

    private typealias Field = (key: String, value: String)

    private enum SectionKind: String {
        case tunnel = "[Tunnel]"
        case interface = "[Interface]"
        case peer = "[Peer]"
    }

    /// A section of the text: its header and the lines below it.
    private struct Section {
        let kind: SectionKind
        /// The comments directly above the header, and the header.
        var head: [String]
        var body: [String]

        init(kind: SectionKind, head: [String], body: [String] = []) {
            self.kind = kind
            self.head = head
            self.body = body
        }

        init(kind: SectionKind, fields: [Field]) {
            self.init(kind: kind, head: [kind.rawValue], body: fields.map { "\($0.key) = \($0.value)" })
        }

        /// Writes the lines of the fields that differ, and keeps all others.
        mutating func update(from oldFields: [Field], to newFields: [Field]) {
            func value(of key: String, in fields: [Field]) -> String? {
                return fields.first { $0.key.lowercased() == key }?.value
            }
            var writtenKeys = Set<String>()
            var newBody = [String]()
            var endOfFields = 0
            for line in body {
                if let key = TunnelConfiguration.key(of: line), value(of: key, in: oldFields) != value(of: key, in: newFields) {
                    // The values of a key can be spread over several lines; the first one takes them all.
                    guard let newValue = value(of: key, in: newFields), writtenKeys.insert(key).inserted else { continue }
                    let endOfValue = line.prefix { $0 != "#" }.lastIndex { !$0.isWhitespace }!
                    let comment = line.contains("#") ? line[line.index(after: endOfValue)...] : ""
                    newBody.append("\(line[...line.firstIndex(of: "=")!]) \(newValue)\(comment)")
                } else {
                    newBody.append(line)
                }
                if TunnelConfiguration.key(of: line) != nil { endOfFields = newBody.count }
            }
            let addedFields = newFields.filter { value(of: $0.key.lowercased(), in: oldFields) == nil && !writtenKeys.contains($0.key.lowercased()) }
            newBody.insert(contentsOf: addedFields.map { "\($0.key) = \($0.value)" }, at: endOfFields)
            body = newBody
        }
    }

    private static func lines(of text: String) -> [String] {
        return text.split(omittingEmptySubsequences: false) { $0.isNewline }.map { String($0) }
    }

    private static func withoutComment(_ line: String) -> String {
        return line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The key of a line `Key = value`, in lower case.
    private static func key(of line: String) -> String? {
        let line = withoutComment(line)
        return line.firstIndex(of: "=").map { line[..<$0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    }

    private static func sectionKind(of line: String) -> SectionKind? {
        let line = withoutComment(line).lowercased()
        return [SectionKind.tunnel, .interface, .peer].first { $0.rawValue.lowercased() == line }
    }

    private static func tunnelFields(renewalURL: URL?) -> [Field] {
        return renewalURL.map { [("RenewalURL", $0.absoluteString)] } ?? []
    }

    private static func fields(of interface: InterfaceConfiguration) -> [Field] {
        var fields: [Field] = [("PrivateKey", interface.privateKey.base64Key)]
        if let listenPort = interface.listenPort {
            fields.append(("ListenPort", "\(listenPort)"))
        }
        if !interface.addresses.isEmpty {
            fields.append(("Address", interface.addresses.map { $0.stringRepresentation }.joined(separator: ", ")))
        }
        if !interface.dns.isEmpty || !interface.dnsSearch.isEmpty {
            fields.append(("DNS", (interface.dns.map { $0.stringRepresentation } + interface.dnsSearch).joined(separator: ", ")))
        }
        if !interface.dnsMatchDomains.isEmpty {
            fields.append(("DNSMatchDomains", interface.dnsMatchDomains.joined(separator: ", ")))
        }
        if let mtu = interface.mtu {
            fields.append(("MTU", "\(mtu)"))
        }
        return fields
    }

    private static func fields(of peer: PeerConfiguration) -> [Field] {
        var fields: [Field] = [("PublicKey", peer.publicKey.base64Key)]
        if let preSharedKey = peer.preSharedKey?.base64Key {
            fields.append(("PresharedKey", preSharedKey))
        }
        if !peer.allowedIPs.isEmpty {
            fields.append(("AllowedIPs", peer.allowedIPs.map { $0.stringRepresentation }.joined(separator: ", ")))
        }
        if let endpoint = peer.endpoint {
            fields.append(("Endpoint", endpoint.stringRepresentation))
        }
        if let persistentKeepAlive = peer.persistentKeepAlive {
            fields.append(("PersistentKeepalive", "\(persistentKeepAlive)"))
        }
        return fields
    }

    private func textWithoutComments() -> String {
        var sections = [Section(kind: .interface, fields: TunnelConfiguration.fields(of: interface))]
        if renewalURL != nil {
            sections.insert(Section(kind: .tunnel, fields: TunnelConfiguration.tunnelFields(renewalURL: renewalURL)), at: 0)
        }
        sections += peers.map { Section(kind: .peer, fields: TunnelConfiguration.fields(of: $0)) }
        return sections.map { ($0.head + $0.body).joined(separator: "\n") + "\n" }.joined(separator: "\n")
    }

    /// Returns nil if there is no original text, or if the result would not
    /// have the values of this configuration.
    private func updatedOriginalText() -> String? {
        guard let originalText = originalText,
              let original = try? TunnelConfiguration(fromWgQuickConfig: originalText, called: name) else { return nil }
        if original == self { return originalText }

        var linesAboveSections = [String]()
        var sections = [Section]()
        for line in TunnelConfiguration.lines(of: originalText) {
            if let kind = TunnelConfiguration.sectionKind(of: line) {
                var previousLines = sections.last?.body ?? linesAboveSections
                var head = [line]
                while let comment = previousLines.last, comment.contains("#"), TunnelConfiguration.withoutComment(comment).isEmpty {
                    head.insert(previousLines.removeLast(), at: 0)
                }
                if sections.isEmpty {
                    linesAboveSections = previousLines
                } else {
                    sections[sections.count - 1].body = previousLines
                }
                sections.append(Section(kind: kind, head: head))
            } else if sections.isEmpty {
                linesAboveSections.append(line)
            } else {
                sections[sections.count - 1].body.append(line)
            }
        }

        // The remaining peers of the original are paired with the remaining new ones: their public keys were edited.
        var newPeers = [PeerConfiguration?](repeating: nil, count: original.peers.count)
        var unpairedPeers = peers
        for (index, oldPeer) in original.peers.enumerated() {
            if let newIndex = unpairedPeers.firstIndex(where: { $0.publicKey == oldPeer.publicKey }) {
                newPeers[index] = unpairedPeers.remove(at: newIndex)
            }
        }
        for index in newPeers.indices where newPeers[index] == nil && !unpairedPeers.isEmpty {
            newPeers[index] = unpairedPeers.removeFirst()
        }

        var updatedSections = [Section]()
        var peerIndex = 0
        for var section in sections {
            switch section.kind {
            case .tunnel:
                section.update(from: TunnelConfiguration.tunnelFields(renewalURL: original.renewalURL), to: TunnelConfiguration.tunnelFields(renewalURL: renewalURL))
                // Without a field, only its comments are a reason to keep it.
                if (section.head.dropLast() + section.body).allSatisfy({ $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) { continue }
            case .interface:
                section.update(from: TunnelConfiguration.fields(of: original.interface), to: TunnelConfiguration.fields(of: interface))
            case .peer:
                // The parser ignores a [Peer] without fields in the last line.
                guard peerIndex < original.peers.count else { continue }
                let newPeer = newPeers[peerIndex]
                let oldPeer = original.peers[peerIndex]
                peerIndex += 1
                guard let peer = newPeer else { continue }
                section.update(from: TunnelConfiguration.fields(of: oldPeer), to: TunnelConfiguration.fields(of: peer))
            }
            updatedSections.append(section)
        }
        if renewalURL != nil && !sections.contains(where: { $0.kind == .tunnel }) {
            var section = Section(kind: .tunnel, fields: TunnelConfiguration.tunnelFields(renewalURL: renewalURL))
            section.body.append("")
            updatedSections.insert(section, at: 0)
        }
        var updatedLines = linesAboveSections + updatedSections.flatMap { $0.head + $0.body }
        for peer in unpairedPeers {
            while updatedLines.last?.isEmpty == true { updatedLines.removeLast() }
            let section = Section(kind: .peer, fields: TunnelConfiguration.fields(of: peer))
            updatedLines += [""] + section.head + section.body + [""]
        }
        let text = updatedLines.joined(separator: "\n")
        guard let updated = try? TunnelConfiguration(fromWgQuickConfig: text, called: name), updated == self else {
            wg_log(.error, staticMessage: "Unable to keep the comments of the configuration")
            return nil
        }
        return text
    }

    private static func commentingOutForkKeys(in text: String) -> String {
        var kind: SectionKind?
        var isMatchDomainsExplained = false
        var newLines = [String]()
        for line in lines(of: text) {
            if let newKind = sectionKind(of: line) {
                kind = newKind
                if newKind == .tunnel {
                    newLines.append("# The Old VPN App only: the web page where you get a new configuration.")
                }
            }
            let isMatchDomains = kind == .interface && key(of: line) == "dnsmatchdomains"
            if isMatchDomains && !isMatchDomainsExplained {
                newLines.append("# The Old VPN App only: use the DNS servers above only for names under these domains.")
                isMatchDomainsExplained = true
            }
            newLines.append((kind == .tunnel || isMatchDomains) && !withoutComment(line).isEmpty ? "# " + line : line)
        }
        return newLines.joined(separator: "\n")
    }

    private static func collate(interfaceAttributes attributes: [String: String]) throws -> InterfaceConfiguration {
        guard let privateKeyString = attributes["privatekey"] else {
            throw ParseError.interfaceHasNoPrivateKey
        }
        guard let privateKey = PrivateKey(base64Key: privateKeyString) else {
            throw ParseError.interfaceHasInvalidPrivateKey(privateKeyString)
        }
        var interface = InterfaceConfiguration(privateKey: privateKey)
        if let listenPortString = attributes["listenport"] {
            guard let listenPort = UInt16(listenPortString) else {
                throw ParseError.interfaceHasInvalidListenPort(listenPortString)
            }
            interface.listenPort = listenPort
        }
        if let addressesString = attributes["address"] {
            var addresses = [IPAddressRange]()
            for addressString in addressesString.splitToArray(trimmingCharacters: .whitespacesAndNewlines) {
                guard let address = IPAddressRange(from: addressString) else {
                    throw ParseError.interfaceHasInvalidAddress(addressString)
                }
                addresses.append(address)
            }
            interface.addresses = addresses
        }
        if let dnsString = attributes["dns"] {
            var dnsServers = [DNSServer]()
            var dnsSearch = [String]()
            for dnsServerString in dnsString.splitToArray(trimmingCharacters: .whitespacesAndNewlines) {
                if let dnsServer = DNSServer(from: dnsServerString) {
                    dnsServers.append(dnsServer)
                } else {
                    dnsSearch.append(dnsServerString)
                }
            }
            interface.dns = dnsServers
            interface.dnsSearch = dnsSearch
        }
        if let dnsMatchString = attributes["dnsmatchdomains"] {
            // macOS reads an empty match domain as "all names"
            interface.dnsMatchDomains = dnsMatchString.splitToArray(trimmingCharacters: .whitespacesAndNewlines).filter { !$0.isEmpty }
        }
        if let mtuString = attributes["mtu"] {
            guard let mtu = UInt16(mtuString) else {
                throw ParseError.interfaceHasInvalidMTU(mtuString)
            }
            interface.mtu = mtu
        }
        return interface
    }

    /// The `[Tunnel]` section holds what only this app uses to manage the tunnel.
    private static func collate(tunnelAttributes attributes: [String: String]) throws -> URL? {
        guard let renewalURLString = attributes["renewalurl"], !renewalURLString.isEmpty else { return nil }
        guard let renewalURL = renewalURL(from: renewalURLString) else {
            throw ParseError.tunnelHasInvalidRenewalURL(renewalURLString)
        }
        return renewalURL
    }

    /// Returns the URL if the app may open it as a renewal page: only https,
    /// because the configuration can come from someone else, without a user
    /// name, which can disguise the host, and without "#", which starts a
    /// comment in the configuration file.
    static func renewalURL(from string: String) -> URL? {
        guard !string.contains(where: { $0 == "#" || $0.isWhitespace }), let url = URL(string: string),
              url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil else { return nil }
        return url
    }

    private static func collate(peerAttributes attributes: [String: String]) throws -> PeerConfiguration {
        guard let publicKeyString = attributes["publickey"] else {
            throw ParseError.peerHasNoPublicKey
        }
        guard let publicKey = PublicKey(base64Key: publicKeyString) else {
            throw ParseError.peerHasInvalidPublicKey(publicKeyString)
        }
        var peer = PeerConfiguration(publicKey: publicKey)
        if let preSharedKeyString = attributes["presharedkey"] {
            guard let preSharedKey = PreSharedKey(base64Key: preSharedKeyString) else {
                throw ParseError.peerHasInvalidPreSharedKey(preSharedKeyString)
            }
            peer.preSharedKey = preSharedKey
        }
        if let allowedIPsString = attributes["allowedips"] {
            var allowedIPs = [IPAddressRange]()
            for allowedIPString in allowedIPsString.splitToArray(trimmingCharacters: .whitespacesAndNewlines) {
                guard let allowedIP = IPAddressRange(from: allowedIPString) else {
                    throw ParseError.peerHasInvalidAllowedIP(allowedIPString)
                }
                allowedIPs.append(allowedIP)
            }
            peer.allowedIPs = allowedIPs
        }
        if let endpointString = attributes["endpoint"] {
            guard let endpoint = Endpoint(from: endpointString) else {
                throw ParseError.peerHasInvalidEndpoint(endpointString)
            }
            peer.endpoint = endpoint
        }
        if let persistentKeepAliveString = attributes["persistentkeepalive"] {
            guard let persistentKeepAlive = UInt16(persistentKeepAliveString) else {
                throw ParseError.peerHasInvalidPersistentKeepAlive(persistentKeepAliveString)
            }
            peer.persistentKeepAlive = persistentKeepAlive
        }
        return peer
    }

}
