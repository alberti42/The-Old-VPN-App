/* SPDX-License-Identifier: MIT
 *
 * RouteBind: a copy of wireguard-go's StdNetBind whose sockets follow the
 * routing table.
 *
 * macOS sends the UDP packets of a Network Extension VPN out through the
 * physical interface, even when the routing table sends the endpoint into
 * another VPN (for example a full-tunnel eduVPN). Before sending, RouteBind
 * asks the kernel which interface the routing table chooses for the
 * endpoint (RTM_GET, as `route get` does) and binds the socket to that
 * interface with IP_BOUND_IF / IPV6_BOUND_IF. It repeats the lookup at most
 * once per second, so it follows the other VPN when it reconnects on a new
 * utun interface. If the route leads into this tunnel's own interface, or
 * the lookup fails, the socket is unbound and macOS chooses as before.
 */

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

const routeRecheckInterval = time.Second

type boundSocket struct {
	conn      *net.UDPConn
	is6       bool
	mu        sync.Mutex
	ifIndex   int // interface the socket is bound to; 0 = unbound
	checkedAt time.Time
}

type RouteBind struct {
	mu        sync.Mutex
	ipv4      *boundSocket
	ipv6      *boundSocket
	ownIfName string // this tunnel's own utun interface
	logger    *device.Logger
}

// The kernel sends the reply to a route lookup to every routing socket. All
// tunnels of the process have the same pid, so they share the sequence number.
var rtmSeq int32

var _ conn.Bind = (*RouteBind)(nil)

func NewRouteBind(ownIfName string, logger *device.Logger) *RouteBind {
	return &RouteBind{ownIfName: ownIfName, logger: logger}
}

func (*RouteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	return conn.StdNetEndpoint(e), err
}

func listenNet(network string, port int) (*net.UDPConn, int, error) {
	c, err := net.ListenUDP(network, &net.UDPAddr{Port: port})
	if err != nil {
		return nil, 0, err
	}
	return c, c.LocalAddr().(*net.UDPAddr).Port, nil
}

func (bind *RouteBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()

	var err error
	var tries int

	if bind.ipv4 != nil || bind.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

again:
	port := int(uport)
	var ipv4, ipv6 *net.UDPConn

	ipv4, port, err = listenNet("udp4", port)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}

	ipv6, port, err = listenNet("udp6", port)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
		ipv4.Close()
		tries++
		goto again
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		ipv4.Close()
		return nil, 0, err
	}
	var fns []conn.ReceiveFunc
	if ipv4 != nil {
		bind.ipv4 = &boundSocket{conn: ipv4}
		fns = append(fns, makeReceive(ipv4))
	}
	if ipv6 != nil {
		bind.ipv6 = &boundSocket{conn: ipv6, is6: true}
		fns = append(fns, makeReceive(ipv6))
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}
	return fns, uint16(port), nil
}

func (bind *RouteBind) Close() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()

	var err1, err2 error
	if bind.ipv4 != nil {
		err1 = bind.ipv4.conn.Close()
		bind.ipv4 = nil
	}
	if bind.ipv6 != nil {
		err2 = bind.ipv6.conn.Close()
		bind.ipv6 = nil
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (*RouteBind) SetMark(mark uint32) error { return nil }

func makeReceive(c *net.UDPConn) conn.ReceiveFunc {
	return func(buff []byte) (int, conn.Endpoint, error) {
		n, ap, err := c.ReadFromUDPAddrPort(buff)
		return n, conn.StdNetEndpoint(ap), err
	}
}

func (bind *RouteBind) Send(buff []byte, endpoint conn.Endpoint) error {
	nend, ok := endpoint.(conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	addrPort := netip.AddrPort(nend)

	bind.mu.Lock()
	s := bind.ipv4
	if addrPort.Addr().Is6() {
		s = bind.ipv6
	}
	bind.mu.Unlock()

	if s == nil {
		return syscall.EAFNOSUPPORT
	}
	bind.follow(s, addrPort.Addr())
	_, err := s.conn.WriteToUDPAddrPort(buff, addrPort)
	return err
}

// follow binds s to the interface the routing table chooses for dst.
func (bind *RouteBind) follow(s *boundSocket, dst netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.checkedAt.IsZero() && now.Sub(s.checkedAt) < routeRecheckInterval {
		return
	}
	s.checkedAt = now

	want, err := bind.routeIfIndex(dst)
	if err != nil {
		bind.logger.Errorf("RouteBind: route lookup for %v failed: %v", dst, err)
		want = 0
	}
	if want != 0 {
		own, err := net.InterfaceByName(bind.ownIfName)
		if err != nil {
			bind.logger.Errorf("RouteBind: lookup of the tunnel's own interface failed: %v", err)
		}
		if err != nil || own.Index == want {
			want = 0 // never send the tunnel's packets into itself
		}
	}
	if want == s.ifIndex {
		return
	}

	rc, err := s.conn.SyscallConn()
	if err != nil {
		bind.logger.Errorf("RouteBind: %v", err)
		return
	}
	var serr error
	rc.Control(func(fd uintptr) {
		if s.is6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, want)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, want)
		}
	})
	if serr != nil {
		bind.logger.Errorf("RouteBind: binding socket to interface %d failed: %v", want, serr)
		return
	}
	name := "(none)"
	if want != 0 {
		if ifc, err := net.InterfaceByIndex(want); err == nil {
			name = ifc.Name
		}
	}
	bind.logger.Verbosef("RouteBind: socket for %v now bound to interface %s (index %d)", dst, name, want)
	s.ifIndex = want
}

// routeIfIndex returns the index of the interface the kernel routing table
// chooses for dst, by sending an RTM_GET message on a routing socket.
func (bind *RouteBind) routeIfIndex(dst netip.Addr) (int, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)

	var sa []byte
	if dst.Is4() {
		sa = make([]byte, unix.SizeofSockaddrInet4)
		sa[0] = unix.SizeofSockaddrInet4
		sa[1] = unix.AF_INET
		a := dst.As4()
		copy(sa[4:8], a[:])
	} else {
		sa = make([]byte, unix.SizeofSockaddrInet6)
		sa[0] = unix.SizeofSockaddrInet6
		sa[1] = unix.AF_INET6
		a := dst.As16()
		copy(sa[8:24], a[:])
	}

	seq := atomic.AddInt32(&rtmSeq, 1)
	hdrLen := int(unsafe.Sizeof(unix.RtMsghdr{}))
	msg := make([]byte, hdrLen+len(sa))
	hdr := (*unix.RtMsghdr)(unsafe.Pointer(&msg[0]))
	hdr.Msglen = uint16(len(msg))
	hdr.Version = unix.RTM_VERSION
	hdr.Type = unix.RTM_GET
	hdr.Addrs = unix.RTA_DST | unix.RTA_IFP
	hdr.Pid = int32(os.Getpid())
	hdr.Seq = seq
	copy(msg[hdrLen:], sa)

	if _, err := unix.Write(fd, msg); err != nil {
		return 0, err
	}
	tv := unix.NsecToTimeval(int64(500 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return 0, err
		}
		if n < hdrLen {
			continue
		}
		r := (*unix.RtMsghdr)(unsafe.Pointer(&buf[0]))
		if r.Type != unix.RTM_GET || r.Pid != hdr.Pid || r.Seq != seq {
			continue // another process's routing message
		}
		if r.Errno != 0 {
			return 0, syscall.Errno(r.Errno)
		}
		return int(r.Index), nil
	}
}
