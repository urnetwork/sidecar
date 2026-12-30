// Package realhosts keeps a test program off the network. A client in a test dials its stand-in only, which listens on
// this device or answers in memory. A test whose settings leave a real endpoint in would otherwise send its keys there,
// and pass or fail with the network it runs on.
//
// A test program that imports the package is under its guard before any variable of the package under test is set, so a
// resolver or transport kept in one is guarded too. No lookup leaves the program: the resolver that every dialer without
// one of its own takes answers from here, a name of this device with its loopback address and any other with none, so a
// dial fails before its first packet with the host's name. A name in this device's hosts file keeps the address it has
// there. http.DefaultTransport, and what is cloned from it, dials no address of another device either. A transport of the
// product's own that is given an address, not a name, isn't covered, and neither is a resolver of its own.
//
// StandInsOnly adds that a test fails for asking, also where the code under test keeps the error for itself.
//
// It imports nothing of ur's, so any package's tests may import it. No program that ships does.
package realhosts

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

// Every real host that this program's tests asked for, in order.
var asked = &record{}

// The tests running now that were asked to reach real hosts (Live).
var liveTests atomic.Int32

// The hosts asked for. Safe for concurrent use.
type record struct {
	stateLock sync.Mutex
	hosts     []string
}

func init() {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network string, address string) (net.Conn, error) {
		if 0 < liveTests.Load() {
			return dialer.DialContext(ctx, network, address)
		}
		resolver, server := net.Pipe()
		go asked.answer(server)
		return resolver, nil
	}}
	if transport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport.DialContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
			if at, err := netip.ParseAddrPort(address); err == nil && !at.Addr().IsLoopback() && !at.Addr().IsUnspecified() && liveTests.Load() == 0 {
				asked.add(address)
				return nil, fmt.Errorf("a test dialed %s, which is no stand-in of its own", address)
			}
			return dialer.DialContext(ctx, network, address)
		}
	}
}

func (self *record) add(host string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hosts = append(self.hosts, host)
}

// How many were asked for so far.
func (self *record) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.hosts)
}

// Those asked for after the first count, each once.
func (self *record) after(count int) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hosts := slices.Clone(self.hosts[count:])
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// Answers the resolver's queries on conn until it closes it. The resolver speaks the stream form of DNS to a connection
// that isn't a packet's: each message after its length, in 2 bytes.
func (self *record) answer(conn net.Conn) {
	defer conn.Close()
	for {
		length := [2]byte{}
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		message := dnsmessage.Message{}
		if err := message.Unpack(query); err != nil || len(message.Questions) != 1 {
			return
		}
		reply := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: message.ID, Response: true, RecursionDesired: message.RecursionDesired, RecursionAvailable: true},
			Questions: message.Questions,
		}
		question := message.Questions[0]
		host := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			resource := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class}}
			switch question.Type {
			case dnsmessage.TypeA:
				resource.Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
				reply.Answers = append(reply.Answers, resource)
			case dnsmessage.TypeAAAA:
				resource.Body = &dnsmessage.AAAAResource{AAAA: netip.IPv6Loopback().As16()}
				reply.Answers = append(reply.Answers, resource)
			}
		} else {
			reply.RCode = dnsmessage.RCodeNameError
			if isReal(host) {
				self.add(host)
			}
		}
		packed, err := reply.AppendPack(make([]byte, 2, 512))
		if err != nil {
			return
		}
		binary.BigEndian.PutUint16(packed, uint16(len(packed)-2))
		if _, err := conn.Write(packed); err != nil {
			return
		}
	}
}

// Whether host could be a real one: a name under a public suffix that isn't one of the names set aside for examples (RFC
// 2606), as a test's stand-in has.
func isReal(host string) bool {
	suffix, listed := publicsuffix.PublicSuffix(host)
	if !listed && !strings.Contains(suffix, ".") {
		return false
	}
	return !slices.ContainsFunc([]string{"example.com", "example.net", "example.org"}, func(example string) bool {
		return host == example || strings.HasSuffix(host, "."+example)
	})
}

// StandInsOnly fails the test at its end for each real host that a client asked for since.
func StandInsOnly(t testing.TB) {
	t.Helper()
	before := asked.count()
	t.Cleanup(func() {
		for _, host := range asked.after(before) {
			t.Errorf("a client asked for the real host %s: a test dials its stand-in only", host)
		}
	})
}

// Live lets the program reach real hosts until the test ends. It is for the few tests that a person starts by hand
// against a real service, after the test has seen the switch that asks for it.
func Live(t testing.TB) {
	t.Helper()
	liveTests.Add(1)
	t.Cleanup(func() { liveTests.Add(-1) })
}

// CheckUnreached dials url, which must fail with the host's name, and holds the record to it: a real host stands there,
// a stand-in's name doesn't.
func CheckUnreached(t testing.TB, url string, wantReal bool) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := asked.count()
	response, err := http.DefaultTransport.RoundTrip(request)
	if err == nil {
		response.Body.Close()
		t.Fatalf("%s was reached", url)
	}
	host := request.URL.Hostname()
	if !strings.Contains(err.Error(), host) {
		t.Errorf("%s: %v", url, err)
	}
	hosts := asked.after(before)
	recorded := slices.ContainsFunc(hosts, func(asked string) bool { return strings.HasPrefix(asked, host) })
	if recorded != wantReal || !wantReal && len(hosts) != 0 {
		t.Errorf("%s: asked for %q", url, hosts)
	}
}

// Check holds the program to the guard: a real host is named by the dial that fails and by the record, a stand-in's name
// by the dial alone, and neither is reached; this device's own names are.
func Check(t testing.TB) {
	t.Helper()
	for _, c := range []struct {
		url      string
		wantReal bool
	}{
		{url: "https://192.0.2.7/", wantReal: true},
		{url: "https://api.example/"},
		{url: "https://templates.example.com/"},
		{url: "https://nothing.invalid/"},
	} {
		CheckUnreached(t, c.url, c.wantReal)
	}
	addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", "api.localhost")
	if err != nil || len(addresses) == 0 || slices.ContainsFunc(addresses, func(address netip.Addr) bool { return !address.IsLoopback() }) {
		t.Errorf("this device's own name: %v, %v", addresses, err)
	}
}
