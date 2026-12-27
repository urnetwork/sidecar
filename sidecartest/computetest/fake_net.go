//go:build !js

// computetest.FakeEvidenceNet (CTEST-M15-01; DESIGN-COMPUTE §5.7): the hosts of several fakes as one network, so a
// provider's API, its seller's price list, NRAS and the collateral vendors are reached the way the real ones are:
//
//	broker   a computeservice.ComputeTunnelDialer (Resolve, Dial): each host at a documentation address of its own on
//	         443, which reaches the fake's listener
//	device   DialTls, the evidence tunnel's own shape, for a test with no broker in the path, trusting the fakes' test
//	         authorities alone; and RootCAs, what a device's TLS inside a real tunnel must trust
//	server   HttpClient, for what the broker asks itself (the provider's instance list and invoke, a vendor's
//	         collateral)
//
// Every lookup and dial is recorded, and a host can be cut off (SetUnreachable), counted each time it refuses. A host
// no fake serves fails with ErrFakeHostUnserved.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/computeservice"
)

// A host SetUnreachable cut off.
var ErrFakeHostUnreachable = errors.New("computetest: the fake's host is cut off")

// A fake that serves hosts over TLS on one listener: FakeTeeEvidence and FakeInferenceProvider.
type FakeHostServer interface {
	fakeHttps() *fakeHttpsServer
}

func (self *FakeTeeEvidence) fakeHttps() *fakeHttpsServer {
	return self.server
}

func (self *FakeInferenceProvider) fakeHttps() *fakeHttpsServer {
	return self.https
}

// One lookup or dial.
type FakeEvidenceNetCall struct {
	Host string
	// The address the broker dialed, invalid for a lookup and for a device's own dial.
	Address netip.AddrPort
	// Whether this was a lookup.
	Lookup bool
	Err    error
}

// See the file header.
type FakeEvidenceNet struct {
	servers []*fakeHttpsServer
	rootCAs *x509.CertPool

	stateLock sync.Mutex
	// each host's address, given at its first use
	hostAddresses map[string]netip.Addr
	unreachable   map[string]bool
	refusedCounts map[string]int
	calls         []*FakeEvidenceNetCall
}

var _ computeservice.ComputeTunnelDialer = (*FakeEvidenceNet)(nil)

// The servers' hosts as one network, those a server adds later included.
func NewFakeEvidenceNet(servers ...FakeHostServer) *FakeEvidenceNet {
	self := &FakeEvidenceNet{
		rootCAs:       x509.NewCertPool(),
		hostAddresses: map[string]netip.Addr{},
		unreachable:   map[string]bool{},
		refusedCounts: map[string]int{},
	}
	for _, server := range servers {
		https := server.fakeHttps()
		self.servers = append(self.servers, https)
		self.rootCAs.AddCert(https.authority.root)
	}
	return self
}

// The pool that trusts these fakes' test authorities and nothing else.
func (self *FakeEvidenceNet) RootCAs() *x509.CertPool {
	return self.rootCAs
}

// Cuts host off, or brings it back.
func (self *FakeEvidenceNet) SetUnreachable(host string, unreachable bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unreachable[strings.ToLower(host)] = unreachable
}

// How many lookups and dials of host were refused while it was cut off.
func (self *FakeEvidenceNet) UnreachableCount(host string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusedCounts[strings.ToLower(host)]
}

// Every lookup and dial, oldest first.
func (self *FakeEvidenceNet) Calls() []*FakeEvidenceNetCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*FakeEvidenceNetCall{}
	for _, call := range self.calls {
		copied := *call
		calls = append(calls, &copied)
	}
	return calls
}

// The server of host, or why there is none now, the call recorded.
func (self *FakeEvidenceNet) reach(call *FakeEvidenceNetCall) (*fakeHttpsServer, error) {
	call.Host = strings.ToLower(call.Host)
	index := slices.IndexFunc(self.servers, func(server *fakeHttpsServer) bool { return server.handler(call.Host) != nil })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
	switch {
	case index < 0:
		call.Err = fmt.Errorf("%w: %q", ErrFakeHostUnserved, call.Host)
	case self.unreachable[call.Host]:
		self.refusedCounts[call.Host] += 1
		call.Err = fmt.Errorf("%w: %q", ErrFakeHostUnreachable, call.Host)
	default:
		return self.servers[index], nil
	}
	return nil, call.Err
}

// See computeservice.ComputeTunnelDialer: host's one address, in 192.0.2.0/24.
func (self *FakeEvidenceNet) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	call := &FakeEvidenceNetCall{Host: host, Lookup: true}
	if _, err := self.reach(call); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	address, ok := self.hostAddresses[call.Host]
	if !ok {
		if 200 <= len(self.hostAddresses) {
			return nil, errors.New("computetest: more hosts than the documentation block holds")
		}
		address = netip.AddrFrom4([4]byte{192, 0, 2, byte(len(self.hostAddresses) + 20)})
		self.hostAddresses[call.Host] = address
	}
	return []netip.Addr{address}, nil
}

// See computeservice.ComputeTunnelDialer: the listener behind an address Resolve gave.
func (self *FakeEvidenceNet) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	self.stateLock.Lock()
	host := ""
	for name, given := range self.hostAddresses {
		if given == address.Addr() && address.Port() == 443 {
			host = name
		}
	}
	self.stateLock.Unlock()
	server, err := self.reach(&FakeEvidenceNetCall{Host: host, Address: address})
	if err != nil {
		return nil, err
	}
	return server.dial(ctx)
}

// A device's own TLS to address's host, handshaken, as sidecar.AttestTunnel.DialTls gives it.
func (self *FakeEvidenceNet) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	conn, err := self.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: self.rootCAs, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// Dials address's host on whatever port it names.
func (self *FakeEvidenceNet) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	server, err := self.reach(&FakeEvidenceNetCall{Host: host})
	if err != nil {
		return nil, err
	}
	return server.dial(ctx)
}

// A client that reaches these hosts alone, keeping no connection and following no redirect.
func (self *FakeEvidenceNet) HttpClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:       self.DialContext,
			TLSClientConfig:   &tls.Config{RootCAs: self.rootCAs, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
