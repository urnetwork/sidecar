// Keeps this package's tests off the network (`go help test` runs both of its packages, sidecar and sidecar_test, in one
// program). A client in a test dials its stand-in only, which listens on this device or answers in memory. A test whose
// settings leave a real endpoint in would otherwise send its keys there, and pass or fail with the network it runs on.
//
// No lookup leaves the program: the resolver that every dialer without one of its own takes answers from here, a name of
// this device with its loopback address and any other with none, so a dial fails before its first packet with the host's
// name. http.DefaultTransport, and what is cloned from it, dials no address of another device either. A transport of the
// product's own that is given an address, not a name, isn't covered.
//
// testStandInsOnly adds that a test fails for asking, also where the code under test keeps the error for itself.

package sidecar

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
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

// Every real host that this program's tests asked for, in order.
var testRealHosts = &testRealHostRecord{}

// The hosts asked for. Safe for concurrent use.
type testRealHostRecord struct {
	stateLock sync.Mutex
	hosts     []string
}

func init() {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		resolver, server := net.Pipe()
		go testRealHosts.answer(server)
		return resolver, nil
	}}
	if transport, ok := http.DefaultTransport.(*http.Transport); ok {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		transport.DialContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
			if at, err := netip.ParseAddrPort(address); err == nil && !at.Addr().IsLoopback() && !at.Addr().IsUnspecified() {
				testRealHosts.add(address)
				return nil, fmt.Errorf("a test dialed %s, which is no stand-in of its own", address)
			}
			return dialer.DialContext(ctx, network, address)
		}
	}
}

func (self *testRealHostRecord) add(host string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hosts = append(self.hosts, host)
}

// How many were asked for so far.
func (self *testRealHostRecord) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.hosts)
}

// Those asked for after the first count, each once.
func (self *testRealHostRecord) after(count int) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hosts := slices.Clone(self.hosts[count:])
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// Answers the resolver's queries on conn until it closes it. The resolver speaks the stream form of DNS to a connection
// that isn't a packet's: each message after its length, in 2 bytes.
func (self *testRealHostRecord) answer(conn net.Conn) {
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
			if testRealHost(host) {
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
func testRealHost(host string) bool {
	suffix, listed := publicsuffix.PublicSuffix(host)
	if !listed && !strings.Contains(suffix, ".") {
		return false
	}
	return !slices.ContainsFunc([]string{"example.com", "example.net", "example.org"}, func(example string) bool {
		return host == example || strings.HasSuffix(host, "."+example)
	})
}

// Fails the test at its end for each real host that a client asked for since. The shared worlds of the cloud, enclave,
// plan and provider tests call it as they are made.
func testStandInsOnly(t testing.TB) {
	t.Helper()
	before := testRealHosts.count()
	t.Cleanup(func() {
		for _, host := range testRealHosts.after(before) {
			t.Errorf("a client asked for the real host %s: a test dials its stand-in only", host)
		}
	})
}

// StandInsOnlyForTest is testStandInsOnly for the tests of package sidecar_test.
func StandInsOnlyForTest(t testing.TB) {
	t.Helper()
	testStandInsOnly(t)
}

// Dials url, which must fail with the host's name, and holds the record to it: a real host stands there, a stand-in's
// name doesn't.
func testHostUnreached(t *testing.T, url string, isReal bool) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := testRealHosts.count()
	response, err := http.DefaultTransport.RoundTrip(request)
	if err == nil {
		response.Body.Close()
		t.Fatalf("%s was reached", url)
	}
	host := request.URL.Hostname()
	if !strings.Contains(err.Error(), host) {
		t.Errorf("%s: %v", url, err)
	}
	if asked := testRealHosts.after(before); isReal != slices.ContainsFunc(asked, func(asked string) bool { return strings.HasPrefix(asked, host) }) || !isReal && len(asked) != 0 {
		t.Errorf("%s: asked for %q", url, asked)
	}
}

// A real host is named by the dial that fails and by the record, a stand-in's name by the dial alone, and neither is
// reached; this device's own names are. TestNoTestReachesACloud has the names of real hosts.
func TestNoTestReachesARealHost(t *testing.T) {
	for _, c := range []struct {
		url    string
		isReal bool
	}{
		{url: "https://192.0.2.7/", isReal: true},
		{url: "https://api.example/"},
		{url: "https://templates.example.com/"},
		{url: "https://nothing.invalid/"},
	} {
		testHostUnreached(t, c.url, c.isReal)
	}
	addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", "api.localhost")
	if err != nil || len(addresses) == 0 || slices.ContainsFunc(addresses, func(address netip.Addr) bool { return !address.IsLoopback() }) {
		t.Errorf("this device's own name: %v, %v", addresses, err)
	}
}
