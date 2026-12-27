//go:build !sidecar_http && !js

package sidecartest

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A policy host in process: what it answers for each domain, or a refusal.
type testPolicyHost struct {
	bodies map[string]string
	count  int
}

func (self *testPolicyHost) RoundTrip(request *http.Request) (*http.Response, error) {
	self.count += 1
	body, ok := self.bodies[request.URL.Host]
	if !ok || request.URL.Path != "/.well-known/mta-sts.txt" {
		return nil, errors.New("the policy host does not serve this name")
	}
	return &http.Response{
		StatusCode: http.StatusOK, Status: "200 OK", Request: request,
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

// A sender over the DNS tree, with the MX hosts it can reach by address.
type testMtaWorld struct {
	*testDnsTree
	policies   *testPolicyHost
	addressMxs map[netip.Addr]*ScriptedMx
	mta        *RetryingMta
}

func newTestMtaWorld(t *testing.T, adjust func(settings *RetryingMtaSettings)) *testMtaWorld {
	t.Helper()
	world := &testMtaWorld{testDnsTree: newTestDnsTree(t), policies: &testPolicyHost{bodies: map[string]string{}}, addressMxs: map[netip.Addr]*ScriptedMx{}}
	settings := DefaultRetryingMtaSettings()
	settings.Clock = world.clock
	settings.Resolve = world.resolver.Resolve
	settings.PolicyTransport = world.policies
	settings.Roots = x509.NewCertPool()
	settings.Dial = func(ctx context.Context, mxHost string, address netip.AddrPort) (net.Conn, error) {
		mx := world.addressMxs[address.Addr()]
		if mx == nil {
			return nil, fmt.Errorf("%s refuses the connection", address)
		}
		client, server := NewMxPipe(&net.TCPAddr{IP: net.ParseIP("203.0.113.200"), Port: 40000}, net.TCPAddrFromAddrPort(address))
		go mx.ServeMx(server)
		return client, nil
	}
	if adjust != nil {
		adjust(settings)
	}
	world.mta = NewRetryingMta(settings)
	return world
}

// An MX host in shop.example, trusted by the sender.
func (self *testMtaWorld) addMx(t *testing.T, label string, address string, script *MxScript) *ScriptedMx {
	t.Helper()
	mx, err := NewScriptedMx(label+".shop.example", script, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := self.host.ReplaceRecord("shop.example", label, "A", address); err != nil {
		t.Fatal(err)
	}
	self.addressMxs[netip.MustParseAddr(address)] = mx
	self.mta.settings.Roots.AddCert(mx.Certificate())
	return mx
}

func (self *testMtaWorld) setRecord(t *testing.T, owner string, recordType string, values ...string) {
	t.Helper()
	if err := self.host.ReplaceRecord("shop.example", owner, recordType, values...); err != nil {
		t.Fatal(err)
	}
}

// Sends one message now.
func (self *testMtaWorld) send(t *testing.T, to string) *RetryingMtaMail {
	t.Helper()
	ids := self.mta.Submit("kim@sender.example", []string{to}, []byte("Subject: hello\r\n\r\nhello\r\n"))
	self.mta.RunDue(t.Context())
	return self.mta.Mail(ids[0])
}

// Moves the clock to each due attempt until until, and returns the message as it stands.
func (self *testMtaWorld) retryUntil(t *testing.T, id int, until time.Time) *RetryingMtaMail {
	t.Helper()
	for {
		next, ok := self.mta.NextTime()
		if !ok || next.After(until) {
			return self.mta.Mail(id)
		}
		self.clock.Advance(max(0, next.Sub(self.clock.Now())))
		self.mta.RunDue(t.Context())
	}
}

// An MX host with an address of each family is tried at both, IPv4 first, by a sender that has both, and at one by a
// sender with IPv4 alone.
func TestRetryingMtaAddressTypes(t *testing.T) {
	for _, test := range []struct {
		types []uint16
		state RetryingMtaState
		tried []string
	}{
		{types: []uint16{dns.TypeA, dns.TypeAAAA}, state: RetryingMtaDelivered, tried: []string{"192.0.2.31", "2001:db8::31"}},
		{types: []uint16{dns.TypeA}, state: RetryingMtaQueued, tried: []string{"192.0.2.31"}},
	} {
		world := newTestMtaWorld(t, func(settings *RetryingMtaSettings) { settings.AddressTypes = test.types })
		ipv4, ipv6 := netip.MustParseAddr("192.0.2.31"), netip.MustParseAddr("2001:db8::31")
		world.addressMxs[ipv6] = world.addMx(t, "mx1", ipv4.String(), nil)
		// the host answers at its IPv6 address alone
		delete(world.addressMxs, ipv4)
		world.setRecord(t, "mx1", "AAAA", ipv6.String())
		world.setRecord(t, "@", "MX", "10 mx1.shop.example.")
		mail := world.send(t, "dana@shop.example")
		tried := []string{}
		for _, attempt := range mail.Attempts {
			tried = append(tried, attempt.Address.String())
		}
		if mail.State != test.state || !slices.Equal(tried, test.tried) {
			t.Fatalf("a sender that asks for %v left the message %s after %+v", test.types, mail.State, mail.Attempts)
		}
	}
}

// A sender holding a day-old enforced policy will not deliver to the domain's new MX until the policy turns
// to none under a new id, or runs out where the host has gone.
func TestRetryingMtaCachedPolicy(t *testing.T) {
	for _, turnsToNone := range []bool{true, false} {
		world := newTestMtaWorld(t, nil)
		oldMx := world.addMx(t, "mx1", "192.0.2.31", nil)
		newMx := world.addMx(t, "mx2", "192.0.2.32", nil)
		world.setRecord(t, "@", "MX", "10 mx1.shop.example.")
		world.setRecord(t, "_mta-sts", "TXT", "v=STSv1; id=one")
		world.policies.bodies["mta-sts.shop.example"] = "version: STSv1\nmode: enforce\nmx: mx1.shop.example\nmax_age: 86400\n"
		first := world.send(t, "ana@shop.example")
		if first.State != RetryingMtaDelivered || first.Attempts[0].PolicyId != "one" || first.Attempts[0].PolicyMode != "enforce" || !first.Attempts[0].TlsVerified || len(oldMx.Transactions()) != 1 {
			t.Fatalf("under the policy %+v", first)
		}
		start := world.clock.Now()
		world.setRecord(t, "@", "MX", "10 mx2.shop.example.")
		if turnsToNone {
			world.clock.Advance(2 * time.Hour)
		} else {
			delete(world.policies.bodies, "mta-sts.shop.example")
			if err := world.host.RemoveRecord("shop.example", "_mta-sts", "TXT"); err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(6 * time.Minute)
		}
		held := world.send(t, "ana@shop.example")
		if held.State != RetryingMtaQueued || !errors.Is(held.Attempts[0].Err, ErrRetryingMtaTls) || !errors.Is(held.Attempts[0].Err, ErrRetryingMtaDeferred) || held.Attempts[0].MxHost != "mx2.shop.example" {
			t.Fatalf("to an MX the policy does not name %+v", held)
		}
		if turnsToNone {
			world.setRecord(t, "_mta-sts", "TXT", "v=STSv1; id=two")
			world.policies.bodies["mta-sts.shop.example"] = "version: STSv1\nmode: none\nmax_age: 86400\n"
		}
		done := world.retryUntil(t, held.Id, start.Add(3*24*time.Hour))
		last := done.Attempts[len(done.Attempts)-1]
		if done.State != RetryingMtaDelivered || last.MxHost != "mx2.shop.example" || len(newMx.Transactions()) != 1 || len(oldMx.Transactions()) != 1 {
			t.Fatalf("after the policy ended %+v", done)
		}
		waited := last.At.Sub(start)
		if turnsToNone && (last.PolicyMode != "none" || last.PolicyId != "two" || 24*time.Hour <= waited) {
			t.Errorf("the new id was read late: %+v after %s", last, waited)
		}
		if !turnsToNone && (last.PolicyMode != "" || waited < 24*time.Hour) {
			t.Errorf("the old policy did not last its max_age: %+v after %s", last, waited)
		}
		if fetches := world.mta.PolicyFetches(); turnsToNone && len(fetches) != 2 || !turnsToNone && len(fetches) != 1 || world.policies.count != len(fetches) {
			t.Errorf("%d policy fetches, %d requests", len(fetches), world.policies.count)
		}
	}
}

// The sender reads a policy file by RFC 8461 and refuses one that breaks it, and a wildcard is one label.
func TestRetryingMtaPolicyFile(t *testing.T) {
	policy, err := parseRetryingMtaPolicy("version: STSv1\r\nmode: enforce\r\nmode: none\r\nmx: MX1.shop.example\r\nmx: *.mail.shop.example\r\nmax_age: 86400\r\nother: x\r\n\r\n")
	if err != nil || policy.Mode != "enforce" || policy.MaxAge != 24*time.Hour {
		t.Fatalf("the policy was read as %+v, %v", policy, err)
	}
	for mxHost, matches := range map[string]bool{
		"mx1.shop.example": true, "a.mail.shop.example": true, "A.mail.shop.example.": true,
		"mail.shop.example": false, "a.b.mail.shop.example": false, "mx2.shop.example": false, "shop.example": false,
	} {
		if policy.MatchesMx(mxHost) != matches {
			t.Errorf("%s matches: %v", mxHost, !matches)
		}
	}
	for _, body := range []string{
		"", "mode: enforce\nmx: a.example\nmax_age: 60\n", "version: STSv1\nmode: strict\nmx: a.example\nmax_age: 60\n",
		"version: STSv1\nmode: enforce\nmax_age: 60\n", "version: STSv1\nmode: enforce\nmx: a.example\n", "<html>\n",
	} {
		if _, err := parseRetryingMtaPolicy(body); !errors.Is(err, ErrRetryingMtaPolicy) {
			t.Errorf("%q gave %v", body, err)
		}
	}
	if _, err := parseRetryingMtaPolicy("version: STSv1\nmode: none\nmax_age: 60\n"); err != nil {
		t.Errorf("mode none needs no mx: %v", err)
	}
}

// A temporary refusal is tried again on the schedule for five days, then given back; a permanent one at once;
// and one delivered goes once.
func TestRetryingMtaSchedule(t *testing.T) {
	world := newTestMtaWorld(t, nil)
	script := DefaultMxScript()
	script.RcptReplies["busy"] = "451 4.7.1 try later"
	script.RcptReplies["gone"] = "550 5.1.1 no such person"
	mx := world.addMx(t, "mx1", "192.0.2.31", script)
	world.setRecord(t, "@", "MX", "10 mx1.shop.example.", "5 down.shop.example.")
	world.setRecord(t, "down", "A", "192.0.2.39")
	start := world.clock.Now()
	gone := world.send(t, "gone@shop.example")
	if last := gone.Attempts[len(gone.Attempts)-1]; gone.State != RetryingMtaBounced || last.Reply != "550 5.1.1 no such person" || !errors.Is(last.Err, ErrRetryingMtaBounced) {
		t.Errorf("a permanent refusal gave %+v", gone)
	}
	// the MX that refuses the connection is tried first each time
	if gone.Attempts[0].MxHost != "down.shop.example" || !errors.Is(gone.Attempts[0].Err, ErrRetryingMtaDeferred) {
		t.Errorf("the first MX gave %+v", gone.Attempts[0])
	}
	busy := world.send(t, "busy@shop.example")
	busy = world.retryUntil(t, busy.Id, start.Add(10*24*time.Hour))
	times := []time.Duration{}
	for _, attempt := range busy.Attempts {
		if attempt.MxHost == "mx1.shop.example" {
			times = append(times, attempt.At.Sub(start))
		}
	}
	if want := []time.Duration{0, 15 * time.Minute, 45 * time.Minute, 105 * time.Minute, 225 * time.Minute, 465 * time.Minute, 705 * time.Minute}; !slices.Equal(times[:len(want)], want) {
		t.Errorf("tried after %v", times)
	}
	if last := busy.Attempts[len(busy.Attempts)-1]; busy.State != RetryingMtaBounced || last.At.Sub(start) != 5*24*time.Hour {
		t.Errorf("given back %+v after %s", last, last.At.Sub(start))
	}
	if ok := world.send(t, "ana@shop.example"); ok.State != RetryingMtaDelivered || len(mx.Transactions()) != 1 {
		t.Errorf("a plain delivery gave %+v and %d transactions", ok, len(mx.Transactions()))
	}
	world.mta.RunDue(t.Context())
	if len(mx.Transactions()) != 1 {
		t.Error("a delivered message went again")
	}
}

// Domains that take no mail, DNS that fails for now, and TLS that a policy or a TLSA record forbids.
func TestRetryingMtaRefusals(t *testing.T) {
	world := newTestMtaWorld(t, func(settings *RetryingMtaSettings) { settings.Dane = true })
	mx := world.addMx(t, "mx1", "192.0.2.31", nil)
	if mail := world.send(t, "x@unregistered.example"); mail.State != RetryingMtaBounced {
		t.Errorf("a domain nobody has gave %+v", mail)
	}
	world.setRecord(t, "@", "MX", "0 .")
	if mail := world.send(t, "x@shop.example"); mail.State != RetryingMtaBounced {
		t.Errorf("a null MX gave %+v", mail)
	}
	world.setRecord(t, "@", "MX", "10 mx1.shop.example.")
	world.resolver.Flush(".")
	fault := world.resolver.AddFault(FakeDnsFault{Kind: FakeDnsFaultServfail, Name: "shop.example.", Count: 1})
	failed := world.send(t, "x@shop.example")
	if failed.State != RetryingMtaQueued || fault.ActedCount() != 1 {
		t.Errorf("a failed lookup gave %+v", failed)
	}
	if mail := world.retryUntil(t, failed.Id, world.clock.Now().Add(time.Hour)); mail.State != RetryingMtaDelivered || mail.TryCount != 2 {
		t.Errorf("the next try gave %+v", mail)
	}
	other, err := NewMxCertificate("mx1.shop.example", false)
	if err != nil {
		t.Fatal(err)
	}
	world.setRecord(t, "_25._tcp.mx1", "TLSA", "3 1 1 "+hex.EncodeToString(MxTlsaFor(other.Leaf).Data))
	world.resolver.Flush(".")
	if mail := world.send(t, "x@shop.example"); mail.State != RetryingMtaQueued || !errors.Is(mail.Attempts[0].Err, ErrRetryingMtaTls) {
		t.Errorf("a TLSA record of another key gave %+v", mail)
	}
	world.setRecord(t, "_25._tcp.mx1", "TLSA", "3 1 1 "+hex.EncodeToString(MxTlsaFor(mx.Certificate()).Data))
	world.resolver.Flush(".")
	if mail := world.send(t, "x@shop.example"); mail.State != RetryingMtaDelivered || !mail.Attempts[0].TlsVerified {
		t.Errorf("a matching TLSA record gave %+v", mail)
	}
	if ids := NewRetryingMta(DefaultRetryingMtaSettings()).Submit("a@sender.example", []string{"x@shop.example", "y@shop.example"}, nil); !slices.Equal(ids, []int{1, 2}) {
		t.Errorf("ids %v", ids)
	}
	bare := NewRetryingMta(DefaultRetryingMtaSettings())
	bare.Submit("a@sender.example", []string{"x@shop.example"}, nil)
	bare.RunDue(t.Context())
	if attempts := bare.Mail(1).Attempts; !errors.Is(attempts[0].Err, ErrRetryingMtaUnscripted) {
		t.Errorf("an MTA given no resolver gave %+v", attempts)
	}
}

// Run waits on the clock for each attempt.
func TestRetryingMtaRunsOnClock(t *testing.T) {
	world := newTestMtaWorld(t, nil)
	mx := world.addMx(t, "mx1", "192.0.2.31", nil)
	world.setRecord(t, "@", "MX", "10 mx1.shop.example.")
	world.resolver.AddFault(FakeDnsFault{Kind: FakeDnsFaultNoAnswer, Name: "shop.example.", Count: 1})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- world.mta.Run(ctx) }()
	world.mta.Submit("kim@sender.example", []string{"ana@shop.example"}, []byte("Subject: hello\r\n\r\nhello\r\n"))
	// the first attempt fails, and the next waits on the clock
	if err := world.clock.AwaitDeadline(ctx, world.clock.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(15 * time.Minute)
	mail, err := world.mta.AwaitMail(t.Context(), 1)
	if err != nil || mail.State != RetryingMtaDelivered || mail.TryCount != 2 || len(mx.Transactions()) != 1 {
		t.Errorf("after the wait %+v, %v", mail, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run ended with %v", err)
	}
}
