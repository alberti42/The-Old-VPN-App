/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Andrea Alberti. All Rights Reserved.
 */

package merge

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var ip = netip.MustParseAddr

func pfx(ss ...string) (out []netip.Prefix) {
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}

// checksumsValid computes every checksum of pkt from scratch.
func checksumsValid(pkt []byte) bool {
	if pkt[0]>>4 == 4 && fold(sum(pkt[:int(pkt[0]&15)*4], 0)) != 0xffff {
		return false
	}
	proto, off, ok := transport(pkt)
	if !ok {
		return true
	}
	from, _, _ := addrSpan(pkt, true)
	_, to, _ := addrSpan(pkt, false)
	pseudo := sum(pkt[from:to], uint32(proto)+uint32(len(pkt)-off))
	if proto == protoICMP {
		pseudo = 0
	}
	return fold(sum(pkt[off:], pseudo)) == 0xffff
}

func setChecksum(pkt []byte, at int) {
	proto, off, _ := transport(pkt)
	from, _, _ := addrSpan(pkt, true)
	_, to, _ := addrSpan(pkt, false)
	pseudo := sum(pkt[from:to], uint32(proto)+uint32(len(pkt)-off))
	if proto == protoICMP {
		pseudo = 0
	}
	pkt[off+at], pkt[off+at+1] = 0, 0
	c := ^fold(sum(pkt[off:], pseudo))
	if c == 0 && proto == protoUDP {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[off+at:], c)
}

// makePacket turns a UDP packet into one of another protocol.
func makePacket(src, dst netip.Addr, proto byte, body []byte) []byte {
	buf := make([]byte, 4096)
	pkt := buf[:putUDP(buf, netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0), 7, body)]
	_, off, _ := transport(pkt)
	copy(pkt[off:], body)
	pkt = pkt[:off+len(body)]
	if src.Is4() {
		binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
		pkt[9], pkt[10], pkt[11] = proto, 0, 0
		binary.BigEndian.PutUint16(pkt[10:], ^fold(sum(pkt[:20], 0)))
	} else {
		binary.BigEndian.PutUint16(pkt[4:], uint16(len(body)))
		pkt[6] = proto
	}
	at := map[byte]int{protoTCP: 16, protoUDP: 6, protoICMP: 2, protoICMPv6: 2}[proto]
	setChecksum(pkt, at)
	return pkt
}

func TestRewriteKeepsChecksumsValid(t *testing.T) {
	r := mrand.New(mrand.NewSource(1))
	for i := 0; i < 20000; i++ {
		a, b, c := ip("10.0.0.4"), ip("192.0.2.9"), netip.AddrFrom4([4]byte{10, byte(r.Int()), byte(r.Int()), byte(r.Int())})
		protos := []byte{protoTCP, protoUDP, protoICMP}
		if i%2 == 1 {
			var raw [16]byte
			r.Read(raw[:])
			a, b, c = ip("fd00::4"), ip("2001:db8::9"), netip.AddrFrom16(raw)
			protos[2] = protoICMPv6
		}
		body := make([]byte, 20+r.Intn(200))
		r.Read(body)
		proto := protos[r.Intn(3)]
		if proto == protoUDP {
			binary.BigEndian.PutUint16(body[4:], uint16(len(body)))
		}
		quoted := false
		src := r.Intn(2) == 0
		if (proto == protoICMP || proto == protoICMPv6) && r.Intn(2) == 0 {
			body[0], quoted = 3, true
			body = append(body[:8], makePacket(b, a, protoTCP, make([]byte, 40))...) // the packet that b sent and a refused
		}
		pkt := makePacket(a, b, proto, body)
		if !checksumsValid(pkt) {
			t.Fatal("test packet is invalid")
		}
		old := a
		if !src {
			old = b
		}
		rewriteAddr(pkt, src, c)
		if got, _ := packetAddr(pkt, src); got != c || !checksumsValid(pkt) {
			t.Fatalf("packet %d: protocol %d, address %v, checksums valid: %v", i, proto, got, checksumsValid(pkt))
		}
		if quoted {
			_, off, _ := transport(pkt)
			inner := pkt[off+8:]
			if got, _ := packetAddr(inner, !src); got != c {
				t.Fatalf("quoted address is %v, want %v instead of %v", got, c, old)
			}
			if a.Is4() && fold(sum(inner[:20], 0)) != 0xffff {
				t.Fatal("quoted header checksum is invalid")
			}
		}
	}
}

func TestMalformedPackets(t *testing.T) {
	r := mrand.New(mrand.NewSource(2))
	for i := 0; i < 200000; i++ {
		pkt := make([]byte, r.Intn(90))
		r.Read(pkt)
		if len(pkt) > 0 {
			pkt[0] = []byte{0x45, 0x60, 0x4f, pkt[0]}[r.Intn(4)]
		}
		if len(pkt) > 9 && r.Intn(2) == 0 {
			pkt[6], pkt[9] = []byte{0, 43, 44, 58, 17}[r.Intn(5)], []byte{1, 6, 17}[r.Intn(3)]
		}
		rewriteAddr(pkt, i%2 == 0, ip("10.1.2.3"))
		rewriteAddr(pkt, i%2 == 0, ip("fd00::1"))
		parseUDP(pkt)
	}
}

type key struct{ private, public string }

func newKey(t *testing.T) key {
	var k [32]byte
	rand.Read(k[:])
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return key{hex.EncodeToString(k[:]), hex.EncodeToString(p)}
}

func start(t *testing.T, dev *device.Device, uapi string) {
	t.Helper()
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
}

// siteBind is the socket of a server inside the network behind another server:
// its packets leave and enter through the tun device of that server.
type siteBind struct {
	addr   netip.AddrPort
	in     chan packet
	out    chan<- []byte
	closed chan struct{}
}

func (b *siteBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	closed := make(chan struct{})
	b.closed = closed
	return []conn.ReceiveFunc{func(buf []byte) (int, conn.Endpoint, error) {
		select {
		case p := <-b.in:
			return copy(buf, p.buf[:p.n]), conn.StdNetEndpoint(p.from), nil
		case <-closed:
			return 0, nil, net.ErrClosed
		}
	}}, b.addr.Port(), nil
}

func (b *siteBind) Close() error {
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	return nil
}
func (b *siteBind) SetMark(uint32) error { return nil }
func (b *siteBind) Send(p []byte, ep conn.Endpoint) error {
	buf := make([]byte, 4096)
	b.out <- buf[:putUDP(buf, b.addr, netip.AddrPort(ep.(conn.StdNetEndpoint)), 1, p)]
	return nil
}
func (b *siteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return conn.StdNetEndpoint(a), err
}

// setup is a phone with the tunnel "office", and the tunnel "lab" whose server
// is reachable only inside the office network.
type setup struct {
	t                  *testing.T
	host               *tuntest.ChannelTUN
	merger             *Merger
	office, lab        *device.Device
	officeNet, labNet  chan []byte // what leaves the servers into their networks
	toOffice, toLab    chan<- []byte
	addOffice, addLab  func()
	officeWG           chan int // sizes of the packets from the lab server's socket
	officeAddr, labSrv netip.Addr
}

func newSetup(t *testing.T) *setup {
	s := &setup{t: t, host: tuntest.NewChannelTUN(), officeNet: make(chan []byte, 512), labNet: make(chan []byte, 512)}
	log := device.NewLogger(device.LogLevelError, "")
	officeKey, labKey, phoneOffice, phoneLab := newKey(t), newKey(t), newKey(t), newKey(t)
	s.officeAddr, s.labSrv = ip("10.20.0.4"), ip("198.51.100.7")

	officeTUN, labTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	officeSrv := device.NewDevice(officeTUN.TUN(), conn.NewStdNetBind(), log)
	start(t, officeSrv, fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.20.0.4/32\nallowed_ip=fd20::4/128\n", officeKey.private, phoneOffice.public))
	var officePort int
	cfg, _ := officeSrv.IpcGet()
	for _, line := range bytes.Split([]byte(cfg), []byte("\n")) {
		fmt.Sscanf(string(line), "listen_port=%d", &officePort)
	}
	bind := &siteBind{addr: netip.AddrPortFrom(s.labSrv, 51820), in: make(chan packet, 512), out: officeTUN.Outbound}
	labSrv := device.NewDevice(labTUN.TUN(), bind, log)
	start(t, labSrv, fmt.Sprintf("private_key=%s\nlisten_port=51820\npublic_key=%s\nallowed_ip=10.30.0.115/32\n", labKey.private, phoneLab.public))

	stop := make(chan struct{})
	go func() {
		for {
			select {
			case pkt := <-officeTUN.Inbound:
				if from, to, payload, ok := parseUDP(pkt); ok && to == bind.addr {
					var buf [bufferSize]byte
					bind.in <- packet{buf: &buf, n: copy(buf[:], payload), from: from}
				} else {
					s.officeNet <- pkt
				}
			case pkt := <-labTUN.Inbound:
				s.labNet <- pkt
			case <-stop:
				return
			}
		}
	}()
	s.toOffice, s.toLab = officeTUN.Outbound, labTUN.Outbound

	s.merger = New(s.host.TUN(), []netip.Addr{s.officeAddr, ip("fd20::4")}, []netip.Addr{ip("198.51.100.21"), ip("198.51.100.79")})
	officeEP := netip.AddrPortFrom(ip("127.0.0.1"), uint16(officePort))
	s.addOffice = func() {
		// Like at a real site, the allowed IPs contain the address of its own server.
		m := s.merger.Add(Config{Name: "office", Addresses: []netip.Addr{s.officeAddr, ip("fd20::4")},
			AllowedIPs: pfx("10.20.0.0/20", "198.51.100.0/24", "127.0.0.0/8", "fd20::/64"), Endpoints: []netip.AddrPort{officeEP},
			DNS: []netip.Addr{ip("198.51.100.21"), ip("198.51.100.79")}, MatchDomains: []string{"office.example"}}, conn.NewStdNetBind())
		s.office = device.NewDevice(m.TUN(), m.Bind(), log)
		start(t, s.office, fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.20.0.0/20\nallowed_ip=198.51.100.0/24\nallowed_ip=127.0.0.0/8\nallowed_ip=fd20::/64\n", phoneOffice.private, officeKey.public, officeEP))
	}
	s.addLab = func() {
		m := s.merger.Add(Config{Name: "lab", Addresses: []netip.Addr{ip("10.30.0.115")},
			AllowedIPs: pfx("10.30.0.0/24"), Endpoints: []netip.AddrPort{bind.addr},
			DNS: []netip.Addr{ip("10.30.0.53")}, MatchDomains: []string{"Lab.internal."}}, conn.NewStdNetBind())
		s.lab = device.NewDevice(m.TUN(), m.Bind(), log)
		start(t, s.lab, fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.30.0.0/24\n", phoneLab.private, labKey.public, bind.addr))
	}
	t.Cleanup(func() {
		for _, d := range []*device.Device{s.lab, s.office, labSrv, officeSrv} {
			if d != nil {
				d.Close()
			}
		}
		s.merger.Close()
		close(stop)
	})
	return s
}

// exchange sends a UDP packet from the phone to dst and answers it there. The
// server must see the address of its own tunnel, the phone its host address.
func (s *setup) exchange(dst, want netip.Addr, network chan []byte, reply chan<- []byte, size int) {
	s.t.Helper()
	host := s.merger.hostAddr(dst.Is4())
	payload := make([]byte, size)
	rand.Read(payload)
	buf := make([]byte, 4096)
	src, to := netip.AddrPortFrom(host, 5555), netip.AddrPortFrom(dst, 7)
	pkt := buf[:putUDP(buf, src, to, 1, payload)]
	deadline := time.After(20 * time.Second)
	s.host.Outbound <- pkt
	var got []byte
	select {
	case got = <-network:
	case <-deadline:
		s.t.Fatalf("no packet arrived for %v; dropped: %+v", dst, s.merger.Stats())
	}
	f, d, p, ok := parseUDP(got)
	if !ok || f != netip.AddrPortFrom(want, 5555) || d != to || !bytes.Equal(p, payload) || !checksumsValid(got) {
		s.t.Fatalf("the server of %v got a packet from %v to %v, valid: %v", dst, f, d, ok && checksumsValid(got))
	}
	answer := make([]byte, 4096)
	reply <- answer[:putUDP(answer, d, f, 2, payload)]
	select {
	case got = <-s.host.Inbound:
	case <-deadline:
		s.t.Fatalf("no answer arrived from %v", dst)
	}
	f, d, p, ok = parseUDP(got)
	if !ok || f != to || d != src || !bytes.Equal(p, payload) || !checksumsValid(got) {
		s.t.Fatalf("the phone got a packet from %v to %v, valid: %v", f, d, ok && checksumsValid(got))
	}
}

func (s *setup) both() {
	s.t.Helper()
	for _, size := range []int{0, 100, 1200} {
		s.exchange(ip("10.20.0.1"), s.officeAddr, s.officeNet, s.toOffice, size)
		s.exchange(ip("10.30.0.1"), ip("10.30.0.115"), s.labNet, s.toLab, size)
		s.exchange(ip("fd20::1"), ip("fd20::4"), s.officeNet, s.toOffice, size)
	}
}

func TestNestedTunnels(t *testing.T) {
	s := newSetup(t)
	s.addOffice()
	s.addLab()
	s.both()
	// A network change reopens the sockets.
	for _, d := range []*device.Device{s.office, s.lab} {
		if err := d.BindUpdate(); err != nil {
			t.Fatal(err)
		}
	}
	s.both()
	// The lab tunnel is switched off and on; the office tunnel stays on.
	s.lab.Close()
	s.exchange(ip("10.20.0.1"), s.officeAddr, s.officeNet, s.toOffice, 50)
	s.addLab()
	s.both()
	if st := s.merger.Stats(); st != (Stats{}) {
		t.Errorf("dropped packets: %+v", st)
	}
}

func query(id uint16, name string) []byte {
	msg := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(append(msg, byte(len(label))), label...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

func TestDNS(t *testing.T) {
	s := newSetup(t)
	s.addOffice()
	s.addLab()
	for i, c := range []struct {
		name, asked, server string
		network             chan []byte
		reply               chan<- []byte
	}{
		{"vault.lab.internal", "198.51.100.21", "10.30.0.53", s.labNet, s.toLab},
		{"VAULT.LAB.Internal", "198.51.100.79", "10.30.0.53", s.labNet, s.toLab},
		{"lab.internal", "198.51.100.21", "10.30.0.53", s.labNet, s.toLab},
		{"www.office.example", "198.51.100.79", "198.51.100.79", s.officeNet, s.toOffice},
		{"notlab.internal", "198.51.100.21", "198.51.100.21", s.officeNet, s.toOffice},
	} {
		buf := make([]byte, 2048)
		client, asked := netip.AddrPortFrom(s.officeAddr, uint16(6000+i)), netip.AddrPortFrom(ip(c.asked), 53)
		q := query(uint16(i), c.name)
		s.host.Outbound <- buf[:putUDP(buf, client, asked, 1, q)]
		receive := func(from chan []byte) []byte {
			select {
			case pkt := <-from:
				return pkt
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: nothing arrived", c.name)
				return nil
			}
		}
		got := receive(c.network)
		from, to, payload, ok := parseUDP(got)
		if !ok || to != netip.AddrPortFrom(ip(c.server), 53) || !bytes.Equal(payload, q) || !checksumsValid(got) {
			t.Fatalf("%s went to %v", c.name, to)
		}
		answer := append([]byte(nil), q...)
		answer[2] |= 0x80
		reply := make([]byte, 2048)
		c.reply <- reply[:putUDP(reply, to, from, 1, answer)]
		got = receive(s.host.Inbound)
		from, to, payload, ok = parseUDP(got)
		if !ok || from != asked || to != client || !bytes.Equal(payload, answer) || !checksumsValid(got) {
			t.Fatalf("%s: the answer comes from %v to %v", c.name, from, to)
		}
	}
	if st := s.merger.Stats(); st != (Stats{DNSRedirected: 3, DNSAnswered: 3}) {
		t.Errorf("%+v", st)
	}
}

func TestQueryName(t *testing.T) {
	r := mrand.New(mrand.NewSource(3))
	for i := 0; i < 100000; i++ {
		msg := query(1, "a.example.internal")
		msg[r.Intn(len(msg))] = byte(r.Int())
		queryName(msg[:r.Intn(len(msg)+1)])
	}
	if name, ok := queryName(query(1, "A.example")); !ok || name != "a.example" {
		t.Error(name, ok)
	}
}

func TestInnerTunnelFirst(t *testing.T) {
	s := newSetup(t)
	s.addLab() // sends its first handshake to nowhere and repeats it after 5 s
	time.Sleep(200 * time.Millisecond)
	s.addOffice()
	s.both()
}

func TestRouting(t *testing.T) {
	m := &Merger{}
	add := func(name string, endpoint string, allowed ...string) *Member {
		return m.Add(Config{Name: name, AllowedIPs: pfx(allowed...), Endpoints: []netip.AddrPort{netip.MustParseAddrPort(endpoint)}}, nil)
	}
	a := add("a", "203.0.113.1:1", "0.0.0.0/0")
	b := add("b", "10.1.0.1:1", "10.2.0.0/16", "203.0.113.0/24") // a and b contain each other's server
	c := add("c", "10.2.0.1:1", "10.2.3.0/24")
	for dst, want := range map[string]*Member{"8.8.8.8": a, "10.2.0.1": b, "10.2.3.4": c, "fd00::1": nil} {
		if got := m.lookup(ip(dst), nil); got != want {
			t.Errorf("%s goes to %v", dst, got)
		}
	}
	if a.outer[a] || b.outer[b] || a.outer[b] == b.outer[a] {
		t.Errorf("a in b: %v, b in a: %v", a.outer[b], b.outer[a])
	}
	if !c.outer[b] || c.outer[a] != b.outer[a] {
		t.Error("c must run through b, and through a only if b does")
	}
	(*memberTUN)(b).Close()
	if m.lookup(ip("10.2.0.1"), nil) != a || c.outer[b] || !c.outer[a] {
		t.Error("b is still in use")
	}
}

func TestPriority(t *testing.T) {
	m := &Merger{}
	add := func(name string, priority int, prefix string) *Member {
		member := &Member{merger: m, config: Config{Name: name, Priority: priority, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(prefix)}}}
		m.members = append(m.members, member)
		return member
	}
	add("late", 2, "10.0.0.0/8")
	first := add("first", 0, "10.0.0.0/8")
	specific := add("specific", 3, "10.1.0.0/16")
	m.update()
	if got := m.lookup(ip("10.2.0.1"), nil); got != first {
		t.Errorf("same prefix: %v", got.config.Name)
	}
	if got := m.lookup(ip("10.1.0.1"), nil); got != specific {
		t.Errorf("longer prefix: %v", got.config.Name)
	}
}

// Two members have a DNS server at the same address.
func TestDNSSameServer(t *testing.T) {
	m := &Merger{hostDNS: []netip.Addr{ip("10.0.0.53")}}
	for i, domain := range []string{"a.example", "b.example"} {
		m.members = append(m.members, &Member{merger: m, config: Config{Priority: i, DNS: m.hostDNS, MatchDomains: []string{domain},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}})
	}
	m.update()
	for i, name := range []string{"www.a.example", "www.b.example"} {
		buf := make([]byte, 2048)
		pkt := buf[:putUDP(buf, netip.MustParseAddrPort("10.9.0.1:6000"), netip.MustParseAddrPort("10.0.0.53:53"), 1, query(1, name))]
		if got, _ := m.redirectQuery(pkt); got != m.members[i] {
			t.Errorf("%s went to the wrong member", name)
		}
	}
}

// two starts a Merger with the tunnels office, which has the host's address
// and DNS server, and lab, whose match domain is lab.internal.
func two(t *testing.T, hostDNS string, office, lab Config) (host *tuntest.ChannelTUN, m *Merger, o, l *Member) {
	host = tuntest.NewChannelTUN()
	m = New(host.TUN(), office.Addresses, []netip.Addr{netip.MustParseAddr(hostDNS)})
	t.Cleanup(func() { m.Close() })
	lab.MatchDomains = []string{"lab.internal"}
	lab.Priority = 1
	return host, m, m.Add(office, &siteBind{}), m.Add(lab, &siteBind{})
}

func addrs(ss ...string) (out []netip.Addr) {
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return
}

func udpPacket(from, to string, payload []byte) []byte {
	buf := make([]byte, 2048)
	return buf[:putUDP(buf, netip.MustParseAddrPort(from), netip.MustParseAddrPort(to), 1, payload)]
}

func queued(member *Member) []byte {
	select {
	case p := <-member.toWG:
		return p.buf[:p.n]
	case <-time.After(300 * time.Millisecond):
		return nil
	}
}

// fromTunnel passes a decrypted packet of member on, and returns what the host gets.
func fromTunnel(t *testing.T, host *tuntest.ChannelTUN, m *Merger, member *Member, pkt []byte) []byte {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := m.receive(member, append(make([]byte, readOffset), pkt...), readOffset)
		done <- err
	}()
	select {
	case got := <-host.Inbound:
		return got
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-host.Inbound:
			return got
		case <-time.After(50 * time.Millisecond):
			return nil
		}
	}
}

// The DNS server of a match domain can be reachable only through another tunnel.
func TestDNSServerBehindOtherTunnel(t *testing.T) {
	for _, server := range []string{"10.20.0.53", "10.20.0.54"} { // the one that iOS asks, and another one
		host, m, office, lab := two(t, "10.20.0.53",
			Config{Addresses: addrs("10.20.0.4"), AllowedIPs: pfx("10.20.0.0/16"), DNS: addrs("10.20.0.53")},
			Config{Addresses: addrs("10.30.0.115"), AllowedIPs: pfx("10.30.0.0/24"), DNS: addrs(server)})
		host.Outbound <- udpPacket("10.20.0.4:6000", "10.20.0.53:53", query(1, "vault.lab.internal"))
		pkt := queued(office)
		if pkt == nil || queued(lab) != nil {
			t.Fatalf("%s: the query did not go through the tunnel that routes to the server", server)
		}
		if from, to, _, _ := parseUDP(pkt); to.Addr().String() != server || from.Addr().String() != "10.20.0.4" || !checksumsValid(pkt) {
			t.Fatalf("%s: query %v -> %v", server, from, to)
		}
		answer := query(1, "vault.lab.internal")
		answer[2] |= 0x80
		got := fromTunnel(t, host, m, office, udpPacket(server+":53", "10.20.0.4:6000", answer))
		if from, _, _, ok := parseUDP(got); !ok || from.String() != "10.20.0.53:53" {
			t.Fatalf("%s: answer from %v", server, from)
		}
	}
}

// Without a server that it can go to, a query must not reach another tunnel.
func TestDNSNotSentToOtherTunnel(t *testing.T) {
	host, m, office, lab := two(t, "fd20::53",
		Config{Addresses: addrs("10.20.0.4", "fd20::4"), AllowedIPs: pfx("0.0.0.0/0", "::/0"), DNS: addrs("fd20::53")},
		Config{Addresses: addrs("10.30.0.115"), AllowedIPs: pfx("10.30.0.0/24"), DNS: addrs("10.30.0.53")})
	host.Outbound <- udpPacket("[fd20::4]:6000", "[fd20::53]:53", query(1, "vault.lab.internal"))
	if queued(office) != nil || queued(lab) != nil || m.Stats().DNSDropped != 1 {
		t.Fatalf("query for a private name was not dropped: %+v", m.Stats())
	}
	host.Outbound <- udpPacket("[fd20::4]:6000", "[fd20::53]:53", query(2, "example.com"))
	if queued(office) == nil {
		t.Fatal("query for another name was dropped")
	}
}

// The server of a tunnel must not send packets from the network of another tunnel.
func TestSourceOfOtherTunnel(t *testing.T) {
	host, m, office, wide := two(t, "10.20.0.53",
		Config{Addresses: addrs("10.20.0.4"), AllowedIPs: pfx("10.20.0.0/16"), DNS: addrs("10.20.0.53")},
		Config{Addresses: addrs("10.8.0.2"), AllowedIPs: pfx("0.0.0.0/0")})
	for _, to := range []string{"10.8.0.2:5555", "10.20.0.4:5555"} {
		if got := fromTunnel(t, host, m, wide, udpPacket("10.20.0.53:53", to, []byte("forged"))); got != nil {
			t.Errorf("forged packet to %s reached the host", to)
		}
	}
	if m.Stats().WrongSource != 2 {
		t.Errorf("%+v", m.Stats())
	}
	if fromTunnel(t, host, m, wide, udpPacket("192.0.2.1:53", "10.8.0.2:5555", []byte("x"))) == nil {
		t.Error("packet of the wide tunnel dropped")
	}
	if fromTunnel(t, host, m, office, udpPacket("10.20.0.53:53", "10.20.0.4:5555", []byte("x"))) == nil {
		t.Error("packet of the other tunnel dropped")
	}
}

// Two tunnels with the same DNS server address: the answer comes from the one
// that was asked, although the other one routes to that address.
func TestDNSSameServerAnswer(t *testing.T) {
	host, m, office, lab := two(t, "10.0.0.53",
		Config{Addresses: addrs("10.20.0.4"), AllowedIPs: pfx("10.0.0.0/8"), DNS: addrs("10.0.0.53")},
		Config{Addresses: addrs("10.30.0.115"), AllowedIPs: pfx("10.0.0.0/8"), DNS: addrs("10.0.0.53")})
	host.Outbound <- udpPacket("10.20.0.4:6000", "10.0.0.53:53", query(3, "vault.lab.internal"))
	if queued(lab) == nil || queued(office) != nil {
		t.Fatal("query not sent to the tunnel of the match domain")
	}
	answer := query(3, "vault.lab.internal")
	answer[2] |= 0x80
	got := fromTunnel(t, host, m, lab, udpPacket("10.0.0.53:53", "10.30.0.115:6000", answer))
	if from, to, _, ok := parseUDP(got); !ok || from.String() != "10.0.0.53:53" || to.String() != "10.20.0.4:6000" {
		t.Fatalf("answer %v -> %v", from, to)
	}
}
