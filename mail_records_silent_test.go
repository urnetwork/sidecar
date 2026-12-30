//go:build !js && !sidecar_http && !ios_extension

package sidecar_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A sender's resolver over a signed world: the name servers' addresses by Forward, the rest DNSSEC-checked.
type testSilentZoneDoh struct {
	*sidecartest.MxWorld
}

// One documentation address for either name server.
func (self testSilentZoneDoh) Forward(_ context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	query := new(dns.Msg).SetQuestion(dns.Fqdn(domain), uint16(qType))
	reply := new(dns.Msg).SetReply(query)
	if qType == dnsmessage.TypeA {
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: dns.Fqdn(domain), Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
	}
	wire, err := reply.Pack()
	return wire, err == nil
}

// A name server that says the name does not exist.
func testDenyingNameServer(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		packet := make([]byte, dns.MinMsgSize)
		count, err := server.Read(packet)
		query := new(dns.Msg)
		if err != nil || query.Unpack(packet[:count]) != nil {
			return
		}
		reply := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
		reply.Authoritative = true
		if wire, err := reply.Pack(); err == nil {
			server.Write(wire)
		}
	}()
	return client, nil
}

// With port 53 blocked, a selector signs only once a validated DoH answer shows the device's key, and a name server
// that answers is never overruled.
func TestMailRecordsSelectorWithoutNameServers(t *testing.T) {
	blocked := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("port 53 blocked")
	}
	for _, unsigned := range []bool{false, true} {
		clock := sidecartest.NewFakeClock(testMailWatchTime)
		settings := sidecartest.DefaultMxWorldSettings()
		settings.Clock = clock
		world, err := sidecartest.NewMxWorld(settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := world.AddZone("root.example.", &sidecartest.MxWorldZoneOptions{Unsigned: unsigned}); err != nil {
			t.Fatal(err)
		}
		anchors, err := sidecar.NewSmtpDnssecAnchors(world.TrustAnchorDs())
		if err != nil {
			t.Fatal(err)
		}
		dial := blocked
		resolver := &sidecar.MailSenderResolver{Doh: testSilentZoneDoh{world}, Anchors: anchors,
			DialAuthority: func(ctx context.Context, network string, endpoint string) (net.Conn, error) {
				return dial(ctx, network, endpoint)
			}}
		current, name, publicKey := sidecar.NewSmtpDkimKeysOverResolverForTest(t, "root.example", resolver, clock)
		if current() == nil {
			t.Fatal("signed on a denial")
		}
		world.SetTxt(name, "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(publicKey))
		if unsigned {
			if current() == nil {
				t.Fatal("signed on an unchecked answer")
			}
			continue
		}
		dial = testDenyingNameServer
		if current() == nil {
			t.Fatal("a name server's denial was overruled")
		}
		dial = blocked
		if err := current(); err != nil {
			t.Fatalf("the validated key did not sign: %v", err)
		}
	}
}
