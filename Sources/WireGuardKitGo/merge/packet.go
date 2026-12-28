/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Andrea Alberti. All Rights Reserved.
 */

package merge

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// addrSpan returns the position of the source or destination address.
func addrSpan(pkt []byte, src bool) (from, to int, ok bool) {
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		if src {
			return 12, 16, true
		}
		return 16, 20, true
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		if src {
			return 8, 24, true
		}
		return 24, 40, true
	}
	return 0, 0, false
}

func packetAddr(pkt []byte, src bool) (netip.Addr, bool) {
	from, to, ok := addrSpan(pkt, src)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFromSlice(pkt[from:to])
}

// transport returns the protocol of the packet and the offset of its header.
// ok is false if the header is not in this packet, as in a later fragment.
func transport(pkt []byte) (proto byte, offset int, ok bool) {
	if pkt[0]>>4 == 4 {
		offset = int(pkt[0]&15) * 4
		first := binary.BigEndian.Uint16(pkt[6:])&0x1fff == 0
		return pkt[9], offset, first && offset >= 20 && offset <= len(pkt)
	}
	proto, offset = pkt[6], 40
	for {
		switch proto {
		case 0, 43, 60: // hop-by-hop options, routing, destination options
			if offset+8 > len(pkt) {
				return 0, 0, false
			}
			proto, offset = pkt[offset], offset+8+int(pkt[offset+1])*8
		case 44: // fragment
			if offset+8 > len(pkt) || binary.BigEndian.Uint16(pkt[offset+2:])&0xfff8 != 0 {
				return 0, 0, false
			}
			proto, offset = pkt[offset], offset+8
		default:
			return proto, offset, offset <= len(pkt)
		}
	}
}

func sum(b []byte, s uint32) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// updateChecksum corrects the checksum at pkt[at:] after a part that it covers
// changed from old to new (RFC 1624).
func updateChecksum(pkt []byte, at int, old, new []byte) {
	s := uint32(^binary.BigEndian.Uint16(pkt[at:]))
	for i := 0; i < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:]))
	}
	binary.BigEndian.PutUint16(pkt[at:], ^fold(sum(new, s)))
}

// rewriteAddr replaces the source or destination address of pkt and corrects
// the checksums. An ICMP error quotes a packet that went the other way: there,
// it replaces the opposite address, if that is the one being replaced here.
func rewriteAddr(pkt []byte, src bool, addr netip.Addr) {
	from, to, ok := addrSpan(pkt, src)
	if !ok || addr.BitLen() != (to-from)*8 {
		return
	}
	var oldBuf [16]byte
	old := oldBuf[:copy(oldBuf[:], pkt[from:to])]
	new := addr.AsSlice()
	copy(pkt[from:to], new)
	isV4 := len(new) == 4
	if isV4 {
		updateChecksum(pkt, 10, old, new)
	}

	proto, offset, ok := transport(pkt)
	if !ok {
		return
	}
	body := pkt[offset:]
	switch {
	case proto == protoTCP && len(body) >= 18:
		updateChecksum(body, 16, old, new)
	case proto == protoUDP && len(body) >= 8:
		if isV4 && body[6] == 0 && body[7] == 0 {
			return // sent without a checksum
		}
		updateChecksum(body, 6, old, new)
		if body[6] == 0 && body[7] == 0 {
			body[6], body[7] = 0xff, 0xff
		}
	case proto == protoICMP && isV4 && len(body) >= 8:
		if t := body[0]; t == 3 || t == 11 || t == 12 {
			// The checksum of the quoted header absorbs the change, so the
			// checksum of the ICMP message stays valid.
			rewriteQuoted(body[8:], !src, old, new)
		}
	case proto == protoICMPv6 && !isV4 && len(body) >= 8:
		updateChecksum(body, 2, old, new)
		if body[0] < 128 && rewriteQuoted(body[8:], !src, old, new) {
			updateChecksum(body, 2, old, new)
		}
	}
}

func rewriteQuoted(pkt []byte, src bool, old, new []byte) bool {
	from, to, ok := addrSpan(pkt, src)
	if !ok || to-from != len(old) || string(pkt[from:to]) != string(old) {
		return false
	}
	copy(pkt[from:to], new)
	if len(new) == 4 {
		updateChecksum(pkt, 10, old, new)
	}
	return true
}

// udpOverhead is the length of the headers that putUDP writes.
func udpOverhead(addr netip.Addr) int {
	if addr.Is4() {
		return 28
	}
	return 48
}

// putUDP writes a UDP packet with its IP header into buf and returns its length.
func putUDP(buf []byte, src, dst netip.AddrPort, id uint16, payload []byte) int {
	n := udpOverhead(src.Addr()) + len(payload)
	udpLen := 8 + len(payload)
	pkt := buf[:n]
	ipLen := n - udpLen
	for i := range pkt[:ipLen] {
		pkt[i] = 0
	}
	s, d := src.Addr().AsSlice(), dst.Addr().AsSlice()
	if src.Addr().Is4() {
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:], uint16(n))
		binary.BigEndian.PutUint16(pkt[4:], id)
		pkt[8], pkt[9] = 64, protoUDP
		copy(pkt[12:], s)
		copy(pkt[16:], d)
		binary.BigEndian.PutUint16(pkt[10:], ^fold(sum(pkt[:20], 0)))
	} else {
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:], uint16(udpLen))
		pkt[6], pkt[7] = protoUDP, 64
		copy(pkt[8:], s)
		copy(pkt[24:], d)
	}
	udp := pkt[ipLen:]
	binary.BigEndian.PutUint16(udp, src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(udpLen))
	udp[6], udp[7] = 0, 0
	copy(udp[8:], payload)
	c := ^fold(sum(udp, sum(d, sum(s, protoUDP+uint32(udpLen)))))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], c)
	return n
}

// parseUDP returns the addresses and the payload of an unfragmented UDP packet.
func parseUDP(pkt []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	s, ok1 := packetAddr(pkt, true)
	d, ok2 := packetAddr(pkt, false)
	if !ok1 || !ok2 {
		return
	}
	if pkt[0]>>4 == 4 && binary.BigEndian.Uint16(pkt[6:])&0x2000 != 0 {
		return // the first of several fragments
	}
	proto, offset, found := transport(pkt)
	if !found || proto != protoUDP || len(pkt) < offset+8 {
		return
	}
	udp := pkt[offset:]
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if n < 8 || n > len(udp) {
		return
	}
	return netip.AddrPortFrom(s, binary.BigEndian.Uint16(udp)), netip.AddrPortFrom(d, binary.BigEndian.Uint16(udp[2:])), udp[8:n], true
}
