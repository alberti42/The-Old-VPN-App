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
// the address of the server that iOS asked. If that member has no server that
// the query can go to, the query is dropped, so that the name does not reach
// another tunnel. Queries over TCP are not redirected.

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

// take returns the server that the host asked, if k is the answer to a query in the table.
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

// routes returns whether addr is in the allowed IPs of the member.
func (member *Member) routes(addr netip.Addr) bool {
	for _, prefix := range member.config.AllowedIPs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// redirectQuery finds the member that resolves the name in a DNS query from
// the host, and changes the server in the query to one of that member. It
// returns the member that carries the query: the same one if the server is in
// its allowed IPs, or else the one that routes to the server. It returns nil
// for any other packet, and drop if no server of the member can be asked.
func (m *Merger) redirectQuery(pkt []byte) (carrier *Member, drop bool) {
	from, to, payload, ok := parseUDP(pkt)
	if !ok || to.Port() != 53 {
		return nil, false
	}
	index := -1
	for i, server := range m.hostDNS {
		if server == to.Addr() {
			index = i
		}
	}
	if index < 0 {
		return nil, false
	}
	name, ok := queryName(payload)
	if !ok {
		return nil, false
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
		return nil, false
	}
	type choice struct {
		server  netip.Addr
		carrier *Member
	}
	var choices []choice
	for _, server := range best.config.DNS {
		server = server.Unmap()
		if server.Is4() != to.Addr().Is4() {
			continue
		}
		c := choice{server, best}
		if !best.routes(server) {
			c.carrier = m.lookup(server, nil)
		}
		if c.carrier == nil {
			continue
		}
		if server == to.Addr() { // iOS asked the right one
			choices = []choice{c}
			break
		}
		choices = append(choices, c)
	}
	if len(choices) == 0 {
		atomic.AddUint64(&m.stats.DNSDropped, 1)
		return nil, true
	}
	// When iOS repeats a query with its next server, use the member's next one.
	c := choices[index%len(choices)]
	if c.server != to.Addr() {
		rewriteAddr(pkt, false, c.server)
		atomic.AddUint64(&m.stats.DNSRedirected, 1)
	} else if m.lookup(c.server, nil) == c.carrier {
		return c.carrier, false // the answer needs no change, and receive accepts it
	}
	m.dns.add(dnsKey{c.carrier, c.server, from.Port(), binary.BigEndian.Uint16(payload)}, to.Addr())
	return c.carrier, false
}

// restoreAnswer puts the server that the host asked back into the answer. It
// returns whether the packet is the answer to a query in the table.
func (m *Merger) restoreAnswer(member *Member, pkt []byte) bool {
	from, to, payload, ok := parseUDP(pkt)
	if !ok || from.Port() != 53 || len(payload) < 2 {
		return false
	}
	asked, ok := m.dns.take(dnsKey{member, from.Addr(), to.Port(), binary.BigEndian.Uint16(payload)})
	if ok && asked != from.Addr() {
		rewriteAddr(pkt, true, asked)
		atomic.AddUint64(&m.stats.DNSAnswered, 1)
	}
	return ok
}
