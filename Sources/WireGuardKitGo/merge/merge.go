/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Andrea Alberti. All Rights Reserved.
 */

// Package merge runs several WireGuard devices behind one tun device.
//
// iOS allows one active VPN with one utun device. A Merger reads the packets
// of that device and gives each one to the member (a tunnel) whose allowed IPs
// match its destination most specifically, as a routing table does.
//
// The tun device has one address per IP version, the host address. Each server
// expects packets from the address that it gave to its tunnel, so the Merger
// replaces the host address with the member's address, and back. This is one to
// one, so it keeps no table of connections.
//
// If the endpoint of a member lies in the allowed IPs of another member, its
// encrypted packets go through that other member instead of the network.
package merge

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	bufferSize = 2048 // a packet; the MTU of the tun device must be below it
	queueSize  = 256  // packets per queue; when it is full, packets are dropped
	readOffset = 16   // the utun device needs 4 bytes before the packet
)

var (
	errTooLong   = errors.New("packet too long for the outer tunnel")
	errNoAddress = errors.New("the outer tunnel has no address of this IP version")
)

type packet struct {
	buf  *[bufferSize]byte
	n    int
	from netip.AddrPort // only for packets to a socket
}

var buffers = sync.Pool{New: func() interface{} { return new([bufferSize]byte) }}

// Config describes a member.
type Config struct {
	Name       string
	Addresses  []netip.Addr     // the first one of each IP version is used
	AllowedIPs []netip.Prefix   // of all its peers
	Endpoints  []netip.AddrPort // of all its peers, resolved

	DNS          []netip.Addr // its DNS servers
	MatchDomains []string     // the domains that these servers resolve

	Priority int // of two members with the same allowed IPs, the lower one gets the packets
}

// Stats counts the packets that a Merger dropped, and the DNS queries that it
// sent to another server than the host asked, with their answers. WrongSource
// counts packets from a tunnel whose source belongs to another tunnel.
type Stats struct {
	NoRoute, NoAddress, QueueFull, WrongSource uint64
	DNSRedirected, DNSAnswered, DNSDropped     uint64
}

type route struct {
	prefix netip.Prefix
	member *Member
}

// Merger distributes the packets of one tun device to its members.
type Merger struct {
	stats   Stats // first, for the alignment of the counters
	host    tun.Device
	hostDNS []netip.Addr
	dns     dnsTable
	ipID    uint32

	mu      sync.RWMutex
	members []*Member
	routes  []route // longest prefix first
	host4   netip.Addr
	host6   netip.Addr
}

// Member is one tunnel of a Merger: it provides the tun device and the bind
// for a WireGuard device.
type Member struct {
	merger *Merger
	config Config
	addr4  netip.Addr
	addr6  netip.Addr
	toWG   chan packet
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
	bind   *memberBind
	outer  map[*Member]bool // guarded by merger.mu: members that carry this one, directly or not
}

func firstAddr(addrs []netip.Addr, is4 bool) netip.Addr {
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() == is4 {
			return a
		}
	}
	return netip.Addr{}
}

// New starts to read packets from host, which has the given addresses and
// DNS servers.
func New(host tun.Device, hostAddresses, hostDNS []netip.Addr) *Merger {
	m := &Merger{host: host, hostDNS: hostDNS, host4: firstAddr(hostAddresses, true), host6: firstAddr(hostAddresses, false)}
	go m.readHost()
	return m
}

// Close closes the tun device. Close the WireGuard devices of the members first.
func (m *Merger) Close() error { return m.host.Close() }

// Stats returns the counters.
func (m *Merger) Stats() Stats {
	return Stats{
		NoRoute: atomic.LoadUint64(&m.stats.NoRoute), NoAddress: atomic.LoadUint64(&m.stats.NoAddress), QueueFull: atomic.LoadUint64(&m.stats.QueueFull),
		WrongSource: atomic.LoadUint64(&m.stats.WrongSource), DNSDropped: atomic.LoadUint64(&m.stats.DNSDropped),
		DNSRedirected: atomic.LoadUint64(&m.stats.DNSRedirected), DNSAnswered: atomic.LoadUint64(&m.stats.DNSAnswered),
	}
}

// Add adds a member. network carries its packets when no other member does.
func (m *Merger) Add(config Config, network conn.Bind) *Member {
	member := &Member{
		merger: m, config: config,
		addr4: firstAddr(config.Addresses, true), addr6: firstAddr(config.Addresses, false),
		toWG: make(chan packet, queueSize), events: make(chan tun.Event), closed: make(chan struct{}),
	}
	member.bind = &memberBind{member: member, network: network}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.members = append(m.members, member)
	m.update()
	return member
}

func (m *Merger) remove(member *Member) {
	m.mu.Lock()
	defer m.mu.Unlock()
	members := make([]*Member, 0, len(m.members))
	for _, other := range m.members {
		if other != member {
			members = append(members, other)
		}
	}
	m.members = members
	m.update()
}

// update computes the routes, and which member carries which. m.mu is locked.
func (m *Merger) update() {
	m.routes = nil
	for _, member := range m.members {
		member.outer = map[*Member]bool{}
		for _, prefix := range member.config.AllowedIPs {
			m.routes = append(m.routes, route{prefix.Masked(), member})
		}
	}
	sort.SliceStable(m.routes, func(i, j int) bool {
		a, b := m.routes[i], m.routes[j]
		if a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() > b.prefix.Bits()
		}
		return a.member.config.Priority < b.member.config.Priority
	})
	for _, member := range m.members {
		for _, endpoint := range member.config.Endpoints {
			outer := m.lookup(endpoint.Addr(), member)
			if outer == nil || outer.outer[member] {
				continue
			}
			// member, and whatever member carries, now also runs through outer.
			for _, inner := range m.members {
				if inner == member || inner.outer[member] {
					inner.outer[outer] = true
					for further := range outer.outer {
						inner.outer[further] = true
					}
				}
			}
		}
	}
}

// lookup returns the member with the most specific route to addr, except
// for the member itself. m.mu is locked.
func (m *Merger) lookup(addr netip.Addr, except *Member) *Member {
	addr = addr.Unmap()
	for _, r := range m.routes {
		if r.member != except && r.prefix.Contains(addr) {
			return r.member
		}
	}
	return nil
}

func (m *Merger) hostAddr(is4 bool) netip.Addr {
	if is4 {
		return m.host4
	}
	return m.host6
}

func (member *Member) addr(is4 bool) netip.Addr {
	if is4 {
		return member.addr4
	}
	return member.addr6
}

func (m *Merger) readHost() {
	buf := buffers.Get().(*[bufferSize]byte)
	for {
		n, err := m.host.Read(buf[:], readOffset)
		if err != nil {
			return
		}
		pkt := buf[readOffset : readOffset+n]
		dst, ok := packetAddr(pkt, false)
		if !ok {
			continue
		}
		member, drop := m.redirectQuery(pkt)
		if drop {
			continue
		}
		if member == nil {
			m.mu.RLock()
			member = m.lookup(dst, nil)
			m.mu.RUnlock()
		}
		if member == nil {
			atomic.AddUint64(&m.stats.NoRoute, 1)
			continue
		}
		own, host := member.addr(dst.Is4()), m.hostAddr(dst.Is4())
		if !own.IsValid() {
			atomic.AddUint64(&m.stats.NoAddress, 1)
			continue
		}
		if src, _ := packetAddr(pkt, true); src == host && own != host {
			rewriteAddr(pkt, true, own)
		}
		copy(buf[:], pkt)
		m.enqueue(member.toWG, packet{buf: buf, n: n})
		buf = buffers.Get().(*[bufferSize]byte)
	}
}

func (m *Merger) enqueue(queue chan packet, p packet) {
	select {
	case queue <- p:
	default:
		atomic.AddUint64(&m.stats.QueueFull, 1)
		buffers.Put(p.buf)
	}
}

// receive handles a decrypted packet of member. WireGuard has checked that its
// source is in the allowed IPs of the member. Another member can have more
// specific ones that contain it: then the packet is dropped, because the server
// of one tunnel must not speak for the network of another.
func (m *Merger) receive(member *Member, buf []byte, offset int) (int, error) {
	pkt := buf[offset:]
	dst, ok := packetAddr(pkt, false)
	if !ok {
		return len(pkt), nil
	}
	isAnswer := false
	own := member.addr(dst.Is4())
	if dst == own {
		if from, to, payload, ok := parseUDP(pkt); ok {
			if inner := m.socket(member, to.Port()); inner != nil {
				inner.deliver(from, payload)
				return len(pkt), nil
			}
		}
		isAnswer = m.restoreAnswer(member, pkt)
	}
	if !isAnswer {
		src, _ := packetAddr(pkt, true)
		m.mu.RLock()
		router := m.lookup(src, nil)
		m.mu.RUnlock()
		if router != member {
			atomic.AddUint64(&m.stats.WrongSource, 1)
			return len(pkt), nil
		}
	}
	if host := m.hostAddr(dst.Is4()); dst == own && host.IsValid() && host != own {
		rewriteAddr(pkt, false, host)
	}
	return m.host.Write(buf, offset)
}

// socket returns the bind that uses port and sends through outer. The port
// cannot belong to an app: the bind also holds it on the network socket.
func (m *Merger) socket(outer *Member, port uint16) *memberBind {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, member := range m.members {
		if member.outer[outer] && uint32(port) == atomic.LoadUint32(&member.bind.port) {
			return member.bind
		}
	}
	return nil
}

// TUN returns the tun device for the WireGuard device of this member. Closing
// it removes the member.
func (member *Member) TUN() tun.Device { return (*memberTUN)(member) }

// Bind returns the bind for the WireGuard device of this member.
func (member *Member) Bind() conn.Bind { return member.bind }

type memberTUN Member

func (t *memberTUN) Read(buf []byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case p := <-t.toWG:
		n := copy(buf[offset:], p.buf[:p.n])
		buffers.Put(p.buf)
		return n, nil
	}
}

func (t *memberTUN) Write(buf []byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
		return t.merger.receive((*Member)(t), buf, offset)
	}
}

func (t *memberTUN) Close() error {
	t.once.Do(func() {
		t.merger.remove((*Member)(t))
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *memberTUN) File() *os.File           { return nil }
func (t *memberTUN) Flush() error             { return t.merger.host.Flush() }
func (t *memberTUN) MTU() (int, error)        { return t.merger.host.MTU() }
func (t *memberTUN) Name() (string, error)    { return t.config.Name, nil }
func (t *memberTUN) Events() <-chan tun.Event { return t.events }

// memberBind sends through another member, or through the network.
type memberBind struct {
	member  *Member
	network conn.Bind
	port    uint32 // 0 = closed

	mu     sync.RWMutex
	queue  chan packet
	closed chan struct{}
}

func (b *memberBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fns, port, err := b.network.Open(port)
	if err != nil {
		return nil, 0, err
	}
	queue, closed := make(chan packet, queueSize), make(chan struct{})
	b.queue, b.closed = queue, closed
	atomic.StoreUint32(&b.port, uint32(port))
	receive := func(buf []byte) (int, conn.Endpoint, error) {
		select {
		case <-closed:
			return 0, nil, net.ErrClosed
		case p := <-queue:
			n := copy(buf, p.buf[:p.n])
			buffers.Put(p.buf)
			return n, conn.StdNetEndpoint(p.from), nil
		}
	}
	return append(fns, receive), port, nil
}

func (b *memberBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	atomic.StoreUint32(&b.port, 0)
	if b.closed != nil {
		close(b.closed)
		b.closed, b.queue = nil, nil
	}
	return b.network.Close()
}

func (b *memberBind) deliver(from netip.AddrPort, payload []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.queue == nil {
		return
	}
	buf := buffers.Get().(*[bufferSize]byte)
	b.member.merger.enqueue(b.queue, packet{buf: buf, n: copy(buf[:], payload), from: from})
}

func (b *memberBind) Send(payload []byte, endpoint conn.Endpoint) error {
	std, ok := endpoint.(conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	dst := netip.AddrPort(std)
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	m := b.member.merger
	m.mu.RLock()
	outer := m.lookup(dst.Addr(), b.member)
	if outer != nil && !b.member.outer[outer] {
		outer = nil // it would carry itself
	}
	m.mu.RUnlock()
	if outer == nil {
		return b.network.Send(payload, endpoint)
	}

	src := outer.addr(dst.Addr().Is4())
	if !src.IsValid() {
		return errNoAddress
	}
	if n := udpOverhead(src) + len(payload); n > bufferSize {
		return errTooLong
	}
	port := atomic.LoadUint32(&b.port)
	if port == 0 {
		return net.ErrClosed
	}
	buf := buffers.Get().(*[bufferSize]byte)
	n := putUDP(buf[:], netip.AddrPortFrom(src, uint16(port)), dst, uint16(atomic.AddUint32(&m.ipID, 1)), payload)
	m.enqueue(outer.toWG, packet{buf: buf, n: n})
	return nil
}

func (b *memberBind) SetMark(mark uint32) error { return b.network.SetMark(mark) }

func (b *memberBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.network.ParseEndpoint(s)
}
