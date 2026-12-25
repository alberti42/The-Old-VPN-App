/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Andrea Alberti. All Rights Reserved.
 */

package merge

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// iOS accepts one list of DNS servers for a VPN and may ask any of them for
// any name. The Merger therefore reads the name in each query to one of these
// servers. If it is under a match domain of a member that has other servers,
// the query goes to a server of that member, and the answer comes back with
// the address of the server that iOS asked. Queries over TCP are not redirected.

const (
	dnsTimeout    = 10 * time.Second
	maxDNSQueries = 1024
)

type dnsKey struct {
	member *Member
	server netip.Addr
	port   uint16 // of the client
	id     uint16
}

type dnsQuery struct {
	asked netip.Addr
	at    time.Time
}

type dnsTable struct {
	mu      sync.Mutex
	queries map[dnsKey]dnsQuery
}

func (t *dnsTable) add(k dnsKey, asked netip.Addr) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.queries == nil {
		t.queries = map[dnsKey]dnsQuery{}
	}
	if len(t.queries) >= maxDNSQueries {
		for old, q := range t.queries {
			if now.Sub(q.at) > dnsTimeout {
				delete(t.queries, old)
			}
		}
		if len(t.queries) >= maxDNSQueries {
			t.queries = map[dnsKey]dnsQuery{}
		}
	}
	t.queries[k] = dnsQuery{asked, now}
}

func (t *dnsTable) take(k dnsKey) (netip.Addr, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	q, ok := t.queries[k]
	delete(t.queries, k)
	return q.asked, ok && time.Since(q.at) <= dnsTimeout
}

// queryName returns the name in the first question of a DNS query, in lower case.
func queryName(msg []byte) (string, bool) {
	if len(msg) < 12 || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:]) == 0 {
		return "", false
	}
	var name strings.Builder
	for rest := msg[12:]; len(rest) > 0; {
		n := int(rest[0])
		if n == 0 {
			return strings.ToLower(name.String()), true
		}
		if n > 63 || n >= len(rest) || name.Len() > 255 {
			break
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(rest[1 : 1+n])
		rest = rest[1+n:]
	}
	return "", false
}

func normalDomain(domain string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
}

// matchLength returns the length of the longest match domain that contains name, or 0.
func (member *Member) matchLength(name string) (length int) {
	for _, domain := range member.config.MatchDomains {
		if domain = normalDomain(domain); len(domain) > length && (name == domain || strings.HasSuffix(name, "."+domain)) {
			length = len(domain)
		}
	}
	return
}

// redirectQuery changes the server in a DNS query from the host, if another
// member resolves the name, and returns that member.
func (m *Merger) redirectQuery(pkt []byte) *Member {
	from, to, payload, ok := parseUDP(pkt)
	if !ok || to.Port() != 53 {
		return nil
	}
	index := -1
	for i, server := range m.hostDNS {
		if server == to.Addr() {
			index = i
		}
	}
	if index < 0 {
		return nil
	}
	name, ok := queryName(payload)
	if !ok {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *Member
	length := 0
	for _, member := range m.members {
		if n := member.matchLength(name); n > length && len(member.config.DNS) > 0 {
			best, length = member, n
		}
	}
	if best == nil {
		return nil
	}
	var servers []netip.Addr
	for _, server := range best.config.DNS {
		if server = server.Unmap(); server == to.Addr() {
			return best // iOS asked the right one
		} else if server.Is4() == to.Addr().Is4() {
			servers = append(servers, server)
		}
	}
	if len(servers) == 0 {
		return nil
	}
	// When iOS repeats a query with its next server, use the member's next one.
	server := servers[index%len(servers)]
	m.dns.add(dnsKey{best, server, from.Port(), binary.BigEndian.Uint16(payload)}, to.Addr())
	rewriteAddr(pkt, false, server)
	atomic.AddUint64(&m.stats.DNSRedirected, 1)
	return best
}

// restoreAnswer puts the server that the host asked back into the answer.
func (m *Merger) restoreAnswer(member *Member, pkt []byte) {
	from, to, payload, ok := parseUDP(pkt)
	if !ok || from.Port() != 53 || len(payload) < 2 {
		return
	}
	if asked, ok := m.dns.take(dnsKey{member, from.Addr(), to.Port(), binary.BigEndian.Uint16(payload)}); ok {
		rewriteAddr(pkt, true, asked)
		atomic.AddUint64(&m.stats.DNSAnswered, 1)
	}
}
