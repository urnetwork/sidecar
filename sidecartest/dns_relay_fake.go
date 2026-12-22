//go:build !sidecar_http

// A name server a test stands in front of a real one: URnetwork's own ns1 or ns2, whose process a test
// may not alter. It answers at the server's documentation address on a FakeDnsNetwork by asking the real
// server, so the product's own reads and a FakeValidatingResolver's both pass through it, and it can
// fail, drop or forge an answer, for one asker or for all, or hold still while its zone moves on: a
// secondary a serial behind. Its log has every question and who asked. Safe for concurrent use.

package sidecartest

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar"
)

type FakeDnsRelaySettings struct {
	// the name server's name, for the log and for a fault's Server
	Name    string
	Address netip.Addr
	Network *FakeDnsNetwork
	// nil is real time
	Clock Clock
	// the real server
	Authority FakeDnsAuthority
}

// The relay. Make one with NewFakeDnsRelay, and Close it.
type FakeDnsRelay struct {
	settings *FakeDnsRelaySettings
	clock    Clock
	faults   fakeDnsFaults
	listener *fakeDnsListener

	stateLock sync.Mutex
	queries   []FakeDnsQuery
	// the last answer to each question, with and without DNSSEC
	questionReplies map[fakeRelayQuestion]*dns.Msg
	held            bool
}

type fakeRelayQuestion struct {
	name   string
	rrtype uint16
	dnssec bool
}

// Listens on loopback and takes the server's address on the network.
func NewFakeDnsRelay(settings *FakeDnsRelaySettings) (*FakeDnsRelay, error) {
	self := &FakeDnsRelay{settings: settings, clock: settings.Clock, questionReplies: map[fakeRelayQuestion]*dns.Msg{}}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	listener, err := newFakeDnsListener(func(transport string, source net.Addr, query *dns.Msg) *dns.Msg {
		reply, err := self.answer(context.Background(), transport, settings.Network.sourceLabel(transport, source), query)
		if err != nil {
			return nil
		}
		return reply
	})
	if err != nil {
		return nil, err
	}
	self.listener = listener
	settings.Network.Add(netip.AddrPortFrom(settings.Address, 53), listener.endpoint, self)
	return self, nil
}

func (self *FakeDnsRelay) Close() {
	self.settings.Network.Remove(netip.AddrPortFrom(self.settings.Address, 53))
	self.listener.close()
}

// This relay as a resolver's server.
func (self *FakeDnsRelay) Server() FakeResolverServer {
	return FakeResolverServer{Name: self.settings.Name, Authority: self}
}

func (self *FakeDnsRelay) AddFault(fault FakeDnsFault) *FakeDnsFaultHandle {
	return self.faults.add(fault)
}

// Stops at what it last answered: a question asked before gets that answer again, and one never asked goes
// to the real server. Ask whatever must be old before holding.
func (self *FakeDnsRelay) Hold() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = true
}

// Goes back to the real server's answers.
func (self *FakeDnsRelay) Release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = false
}

// Every question, in order.
func (self *FakeDnsRelay) Queries() []FakeDnsQuery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.queries)
}

// See FakeDnsAuthority.
func (self *FakeDnsRelay) ExchangeDns(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
	return self.answer(ctx, "in process", from, query)
}

func (self *FakeDnsRelay) answer(ctx context.Context, transport string, from string, query *dns.Msg) (*dns.Msg, error) {
	entry := FakeDnsQuery{At: self.clock.Now(), Server: self.settings.Name, Transport: transport, From: from, RecursionDesired: query.RecursionDesired}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queries = append(self.queries, entry)
	}()
	if len(query.Question) != 1 {
		// nothing to match a fault or a memory by: the real server's to judge
		return self.settings.Authority.ExchangeDns(ctx, from, query)
	}
	options := query.IsEdns0()
	key := fakeRelayQuestion{name: dns.CanonicalName(query.Question[0].Name), rrtype: query.Question[0].Qtype, dnssec: options != nil && options.Do()}
	entry.Name, entry.Type, entry.Dnssec = key.name, dns.TypeToString[key.rrtype], key.dnssec
	fault := self.faults.take(self.settings.Name, transport, from, query.Question[0])
	if fault != nil {
		entry.Fault = fault.Kind
	}
	reply, err := fault.apply(query, func() (*dns.Msg, error) {
		held := func() *dns.Msg {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if !self.held {
				return nil
			}
			return self.questionReplies[key]
		}()
		if held != nil {
			reply := held.Copy()
			reply.Id = query.Id
			reply.Question = slices.Clone(query.Question)
			return reply, nil
		}
		reply, err := self.settings.Authority.ExchangeDns(ctx, from, query)
		if err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.held {
			self.questionReplies[key] = reply.Copy()
		}
		return reply, nil
	})
	if err != nil {
		entry.Rcode = "no answer"
		return nil, err
	}
	entry.Rcode = dns.RcodeToString[reply.Rcode]
	return reply, nil
}
