//go:build !sidecar_http && !js && !ios_extension

// MAILDNS-16, QD-2239. Real device certificate manager, local test CA, authenticated zone transport fake,
// receiver HTTP target and synthetic socket transport. No public DNS or external service.
package sidecar

import (
	"net"
	"net/http"
	"slices"
	"testing"
	"time"
)

const testMailPolicyHost = "mta-sts.customer.example"

// Start with a single verified host and matching TXT and policy identifiers.
func testMailPolicyZone(network Id) *DnsZone {
	zone := &DnsZone{NetworkId: network, Root: tlsCertTestRoot + ".", Label: tlsCertTestLabel, Version: 7}
	zone.RecordSets = []DnsZoneRecordSet{{Name: "_mta-sts." + zone.Apex(), Kind: "system", Type: "TXT", Values: []string{"\"v=STSv1; id=20260304050607\""}}}
	zone.CustomHosts = []DnsCustomHost{{
		Host: testMailPolicyHost, Owner: "mta-sts." + zone.Apex(), State: DnsCustomHostStateActive, CaaMode: DnsCustomHostModeWeak, Ready: true,
		MailPolicy: &DnsMailPolicy{Id: "20260304050607", Mx: []string{"mx." + tlsCertTestLabel + "." + tlsCertTestRoot}},
	}}
	return zone
}

// The same subject and checked names must authorize the CSR. The orderer does not come back for a
// replacement during grace, even if the receiver still holds a valid grant.
func TestMailMtaStsCustomOrderNames(t *testing.T) {
	zone := testMailPolicyZone(testNetworkId)
	grant := func(owner string) bool { return owner == "mta-sts" }
	names := tlsDeviceZoneNames(zone, "", grant)
	if !slices.Equal(names.CustomHosts, []string{testMailPolicyHost}) || names.CustomHostOwners[testMailPolicyHost] != "mta-sts" {
		t.Fatalf("wrong order names %+v", names)
	}
	if len(tlsDeviceZoneNames(zone, "scope", grant).CustomHosts) != 0 ||
		len(tlsDeviceZoneNames(zone, "", func(string) bool { return false }).CustomHosts) != 0 {
		t.Fatal("scope or non-receiver obtained an order")
	}
	zone.CustomHosts[0].MailPolicy = nil
	if len(tlsDeviceZoneNames(zone, "", grant).CustomHosts) != 0 {
		t.Fatal("ordinary custom name obtained the system order")
	}
}

// Any inconsistent authority, timestamp or exchange must suppress the entire policy.
func TestMailMtaStsCustomInvalidSnapshot(t *testing.T) {
	now := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	for _, test := range []struct {
		name   string
		change func(*DnsZone)
	}{
		{name: "id mismatch", change: func(z *DnsZone) { z.CustomHosts[0].MailPolicy.Id = "20260304050608" }},
		{name: "duplicate TXT", change: func(z *DnsZone) { z.RecordSets = append(z.RecordSets, z.RecordSets[0]) }},
		{name: "wrong TXT kind", change: func(z *DnsZone) { z.RecordSets[0].Kind = "user" }},
		{name: "impossible date", change: func(z *DnsZone) {
			z.RecordSets[0].Values[0] = "\"v=STSv1; id=20260230000000\""
			z.CustomHosts[0].MailPolicy.Id = "20260230000000"
		}},
		{name: "unquoted TXT", change: func(z *DnsZone) { z.RecordSets[0].Values[0] = "v=STSv1; id=20260304050607" }},
		{name: "unversioned", change: func(z *DnsZone) { z.Version = 0 }},
		{name: "unknown network", change: func(z *DnsZone) { z.NetworkId = Id{} }},
		{name: "unready", change: func(z *DnsZone) { z.CustomHosts[0].Ready = false }},
		{name: "inactive", change: func(z *DnsZone) { z.CustomHosts[0].State = "pending" }},
		{name: "ambiguous", change: func(z *DnsZone) {
			z.CustomHosts = append(z.CustomHosts, DnsCustomHost{Host: "MTA-STS.customer.example."})
		}},
		{name: "ordinary owner", change: func(z *DnsZone) { z.CustomHosts[0].Owner = "blog." + z.Apex() }},
		{name: "wrong host", change: func(z *DnsZone) { z.CustomHosts[0].Host = "app.customer.example" }},
		{name: "operator root", change: func(z *DnsZone) { z.CustomHosts[0].Host = "mta-sts." + tlsCertTestRoot }},
		{name: "unknown mode", change: func(z *DnsZone) { z.CustomHosts[0].CaaMode = "" }},
		{name: "wrong network MX", change: func(z *DnsZone) { z.CustomHosts[0].MailPolicy.Mx = []string{"mx.other.example"} }},
		{name: "two network MX", change: func(z *DnsZone) { p := z.CustomHosts[0].MailPolicy; p.Mx = append(p.Mx, p.Mx[0]) }},
		{name: "strong CAA lost", change: func(z *DnsZone) {
			z.CustomHosts[0].CaaMode = DnsCustomHostModeStrong
			z.CustomHosts[0].MailPolicy.Mx = []string{"mx.customer.example"}
		}},
		{name: "both modes", change: func(z *DnsZone) { z.CustomHosts[0].MailPolicy.Departed = now.UnixMilli() }},
		{name: "future loss", change: func(z *DnsZone) {
			p := z.CustomHosts[0].MailPolicy
			p.Mx = nil
			p.Departed = now.Add(time.Millisecond).UnixMilli()
		}},
	} {
		zone := testMailPolicyZone(testNetworkId)
		test.change(zone)
		if len(zone.MailPolicies(now, nil)) != 0 {
			t.Errorf("accepted %s", test.name)
		}
	}
	for _, mx := range [][]string{nil, {"*.customer.example"}, {"mx.other.example"}, {"mx.evilcustomer.example"}, {"mx.customer.example."}, {"mx.customer.example\r\nmode: none"}, {"MX.customer.example"}, {"mx.customer.example", "mx.customer.example"}, {testMailPolicyHost}} {
		zone := testMailPolicyZone(testNetworkId)
		mapping := &zone.CustomHosts[0]
		mapping.CaaMode = DnsCustomHostModeStrong
		mapping.EffectiveCaaChainOk = true
		mapping.MailPolicy.Mx = mx
		if len(zone.MailPolicies(now, nil)) != 0 {
			t.Errorf("accepted strict MX %q", mx)
		}
	}
}

// Exercise the policy handler and certificate source against the same local zone.
type testMailPolicyReceiver struct {
	tls     *tlsCertFixture
	block   *testDnsBlock
	source  *mailMtaStsHosts
	handler *MailMtaStsHandler
}

// Issue a real test leaf, then mutate the returned record to check isolation of the cached copy.
func newTestMailPolicyReceiver(t *testing.T) *testMailPolicyReceiver {
	t.Helper()
	fixture := newAttachedTlsCertFixture(t)
	fixture.ensureIssued()
	fixture.setCustomHosts(testMailPolicyHost)
	fixture.mustSync()
	fixture.api.issue(fixture.api.lastRow().CertId, tlsCertTestLifetime)
	fixture.mustSync()
	fixture.setCustomHosts()
	zone := testMailPolicyZone(fixture.networkId)
	block := newTestDnsBlock(zone)
	client := newTestDnsClient(t, block, fixture.clock, fixture.networkId)
	got, err := client.fetchZone(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got.CustomHosts[0].MailPolicy.Mx[0] = "tampered.example"
	got.CustomHosts[0].MailPolicy.Id = "changed"
	source := &mailMtaStsHosts{
		dns: client, manager: fixture.manager, settings: DefaultMtaStsSettings(),
		current: func() (NetworkLabelRow, bool) {
			return NetworkLabelRow{NetworkId: fixture.networkId, Root: tlsCertTestRoot, Label: tlsCertTestLabel}, true
		},
	}
	handler := NewMailMtaStsHandler(func() []string { return []string{tlsCertTestLabel + "." + tlsCertTestRoot} }, nil)
	handler.custom = source
	return &testMailPolicyReceiver{tls: fixture, block: block, source: source, handler: handler}
}

// Replace the synthetic reply and refresh through the authenticated DNS client.
func (self *testMailPolicyReceiver) fetch(t *testing.T, zone *DnsZone) {
	t.Helper()
	self.block.stateLock.Lock()
	self.block.zone = zone
	self.block.stateLock.Unlock()
	if _, err := self.source.dns.fetchZone(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The HTTP answer and advertised certificate must agree even after the authority disappears.
func (self *testMailPolicyReceiver) expect(t *testing.T, mode string, mx ...string) {
	t.Helper()
	reply := testMtaStsGet(self.handler, http.MethodGet, testMailPolicyHost, mailMtaStsPath)
	certs := self.source.CustomCertificates()
	if mode == "" {
		if reply.Code != http.StatusNotFound || len(certs) != 0 {
			t.Fatalf("lost authority served %d with %d names", reply.Code, len(certs))
		}
		return
	}
	got, age, hosts, err := testParseMtaStsPolicy(reply.Body.String())
	if err != nil || reply.Code != http.StatusOK || got != mode || age != 86400 || !slices.Equal(hosts, mx) ||
		len(certs) != 1 || certs[0].Name != testMailPolicyHost || certs[0].Certificate == nil {
		t.Fatalf("expected %s %v, got %d %q, %d certs, parse error %v", mode, mx, reply.Code, reply.Body.String(), len(certs), err)
	}
}

// Exercise the actual system publish, including SNI and the HTTP path. A label-only handler has no such
// authority. A custom-domain response must not shorten the first-party policy.
func TestMailMtaStsCustomSystemPublish(t *testing.T) {
	receiver := newTestMailPolicyReceiver(t)
	fixture := receiver.tls
	registrations := &testTlsListenRegistrations{edgeNetworkId: NewId()}
	component, parts := newTlsListenTestComponent(t, fixture, registrations)
	receiver.source.manager = component.manager
	publish, err := component.serveSystemPublish(t.Context(), receiver.handler, nil, parts)
	if err != nil {
		t.Fatal(err)
	}
	defer publish.Close()
	update, _ := publish.front.update(fixture.clock.Now())
	if !slices.Equal(update.CertifiedNames, []string{testMailPolicyHost}) || len(update.AcmeNames) != 0 {
		t.Fatalf("system registration %+v", update)
	}
	registration := registrations.registrations[0]
	visit := func() net.Conn {
		return tlsListenTestVisit(t, registration, testMailPolicyHost, fixture.clock.Now().Add(time.Hour))
	}
	response, body := tlsFrontTestDo(t, tlsListenTestClient(t, testMailPolicyHost, visit), tlsListenTestRequest(t, testMailPolicyHost, mailMtaStsPath))
	mode, age, hosts, err := testParseMtaStsPolicy(body)
	if err != nil || response.StatusCode != http.StatusOK || mode != "enforce" || age != 86400 || !slices.Equal(hosts, []string{"mx." + tlsCertTestLabel + "." + tlsCertTestRoot}) {
		t.Fatalf("system HTTPS returned %d %q (%v)", response.StatusCode, body, err)
	}
	if got := testMtaStsGet(NewMailMtaStsHandler(testMtaStsZones, nil), http.MethodGet, testMailPolicyHost, mailMtaStsPath); got.Code != http.StatusNotFound {
		t.Fatal("generic handler served customer")
	}
	apex := tlsCertTestLabel + "." + tlsCertTestRoot
	if got := testMtaStsGet(receiver.handler, http.MethodGet, "mta-sts."+apex, mailMtaStsPath); got.Body.String() != MtaStsPolicy("mx."+apex, nil) {
		t.Fatal("network policy changed")
	}
}

// Both explicit removal and loss of verification carry the authoritative departure time. The receiver
// learns neither the private reason nor any list of other domains to keep serving.
func TestMailMtaStsCustomRemoval(t *testing.T) {
	receiver := newTestMailPolicyReceiver(t)
	receiver.expect(t, "enforce", "mx."+tlsCertTestLabel+"."+tlsCertTestRoot)
	receiver.depart(t, testMailPolicyZone(receiver.tls.networkId))
}

// A verified customer exchange list must also stop enforcing when verification lapses.
func TestMailMtaStsCustomVerificationLoss(t *testing.T) {
	receiver := newTestMailPolicyReceiver(t)
	zone := testMailPolicyZone(receiver.tls.networkId)
	mapping := &zone.CustomHosts[0]
	mapping.CaaMode = DnsCustomHostModeStrong
	mapping.EffectiveCaaChainOk = true
	mapping.MailPolicy.Mx = []string{"mx-a.customer.example", "mx-b.customer.example"}
	zone.Version++
	mapping.MailPolicy.Id = "20260304050608"
	zone.RecordSets[0].Values[0] = "\"v=STSv1; id=20260304050608\""
	receiver.fetch(t, zone)
	receiver.expect(t, "enforce", "mx-a.customer.example", "mx-b.customer.example")
	receiver.depart(t, zone)
}

// Follow withdrawal through the grace period and forbid certificate renewal throughout.
func (self *testMailPolicyReceiver) depart(t *testing.T, zone *DnsZone) {
	t.Helper()
	client := self.source.dns
	_, changed, _ := self.source.snapshot()
	client.notice(&dnsHints{wake: make(chan struct{}, 1)}, PushNotice{Topic: PushTopicDns, Version: zone.Version + 1})
	select {
	case <-changed:
	default:
		t.Fatal("DNS hint did not invalidate the registration")
	}
	self.expect(t, "")
	if _, err := client.fetchZone(t.Context()); err == nil {
		t.Fatal("restored a stale policy before the removal arrived")
	}
	self.expect(t, "")
	removed := cloneDnsZone(zone)
	removed.Version++
	policy := removed.CustomHosts[0].MailPolicy
	policy.Id = "20260304050609"
	policy.Departed = self.tls.clock.Now().UnixMilli()
	policy.Mx = nil
	removed.RecordSets[0].Values[0] = "\"v=STSv1; id=20260304050609\""
	self.fetch(t, removed)
	self.expect(t, "none")
	if hosts := tlsDeviceZoneNames(removed, "", func(string) bool { return true }).CustomHosts; len(hosts) != 0 {
		t.Fatal("a departing domain allowed a new certificate")
	}
	// A restart immediately before the cutoff must leave the original expiry in place.
	cutoff := time.UnixMilli(policy.Departed).Add(24 * time.Hour)
	self.tls.clock.advance(cutoff.Sub(self.tls.clock.Now()) - time.Millisecond)
	self.expect(t, "")
	self.source.dns = newTestDnsClient(t, self.block, self.tls.clock, self.tls.networkId)
	self.fetch(t, removed)
	self.expect(t, "none")
	if _, _, end := self.source.snapshot(); !end.Equal(cutoff) {
		t.Fatalf("withdrawal ends %v, want %v", end, cutoff)
	}
	self.tls.clock.advance(time.Millisecond)
	self.expect(t, "")
	self.fetch(t, removed)
	self.expect(t, "")
}

// Neither a stale network label nor a later withdrawal date may extend the serving window.
func TestMailMtaStsCustomOwnership(t *testing.T) {
	receiver := newTestMailPolicyReceiver(t)
	receiver.expect(t, "enforce", "mx."+tlsCertTestLabel+"."+tlsCertTestRoot)
	current := receiver.source.current
	row, _ := current()
	receiver.source.current = func() (NetworkLabelRow, bool) { return row, false }
	receiver.expect(t, "")
	receiver.source.current = func() (NetworkLabelRow, bool) { return row, true }
	row.NetworkId = NewId()
	receiver.expect(t, "")
	row, _ = current()
	row.Label = "different"
	receiver.expect(t, "")
	receiver.source.current = current
	zone := testMailPolicyZone(receiver.tls.networkId)
	zone.Version++
	policy := zone.CustomHosts[0].MailPolicy
	policy.Id = "20260304050608"
	policy.Mx = nil
	policy.Departed = receiver.tls.clock.Now().Add(-time.Hour).UnixMilli()
	zone.RecordSets[0].Values[0] = "\"v=STSv1; id=20260304050608\""
	receiver.fetch(t, zone)
	receiver.expect(t, "")
	zone.Version++
	policy.Departed = receiver.tls.clock.Now().UnixMilli()
	policy.Id = "20260304050609"
	zone.RecordSets[0].Values[0] = "\"v=STSv1; id=20260304050609\""
	if _, err := receiver.source.dns.fetchZone(t.Context()); err == nil {
		t.Fatal("a new id moved an existing withdrawal")
	}
	receiver.expect(t, "")
}

// Once the existing leaf is gone a departing name cannot obtain a replacement.
func TestMailMtaStsCustomIssuedLeafOnly(t *testing.T) {
	receiver := newTestMailPolicyReceiver(t)
	zone := testMailPolicyZone(receiver.tls.networkId)
	zone.Version++
	policy := zone.CustomHosts[0].MailPolicy
	policy.Mx = nil
	policy.Departed = receiver.tls.clock.Now().UnixMilli()
	receiver.block.stateLock.Lock()
	receiver.block.zone = zone
	receiver.block.stateLock.Unlock()
	if _, err := receiver.source.dns.fetchZone(t.Context()); err == nil {
		t.Fatal("departure reused the enforcement id")
	}
	receiver.expect(t, "")
	policy.Id = "20260304050608"
	zone.RecordSets[0].Values[0] = "\"v=STSv1; id=20260304050608\""
	receiver.fetch(t, zone)
	receiver.expect(t, "none")
	calls := receiver.tls.api.orderCount()
	receiver.tls.api.removeRow(receiver.tls.api.lastRow().CertId)
	receiver.tls.mustSync()
	receiver.expect(t, "")
	if calls != receiver.tls.api.orderCount() {
		t.Fatal("reordered the departing certificate")
	}
}

// The desktop also holds an ordinary 443 grant. It cannot use that grant as an alternative challenge
// path for a policy certificate.
type testMailPolicyDevices struct{ *tlsCustomLeaseDevices }

// Grant ordinary HTTPS to expose accidental fallback to an unrelated challenge.
func (self *testMailPolicyDevices) Holds443(ownerLabel string) bool { return true }

// Only the attested receiver and its delegated DNS challenge can authorize this order.
func TestMailMtaStsCustomDnsChallenge(t *testing.T) {
	fixture := newAttachedTlsCertFixture(t)
	fixture.setCustomHosts(testMailPolicyHost)
	fixture.mustSync()
	row := fixture.api.lastRow()
	row.Owner, row.CustomHost, row.HostReady = "mta-sts", testMailPolicyHost, true
	devices := &testMailPolicyDevices{tlsCustomLeaseDevices: &tlsCustomLeaseDevices{sidecarId: fixture.sidecarId, identityPublicKey: testTlsIdentityPublicKey(fixture.identity)}}
	account := &TlsCustomAccount{Domain: "customer.example", AcmeName: "acme.customer.example"}
	orderer := &TlsCustomDomainOrderer{deps: &TlsCustomDomainOrdererDeps{
		Devices: devices, Roots: []string{tlsCertTestRoot}, Alpn: &struct{ TlsCustomAlpnPath }{},
	}}
	if reason := orderer.checkRow(account, row); reason != "" {
		t.Fatalf("receiver CSR refused %q", reason)
	}
	if path := orderer.challengePath(t.Context(), account, row); path != "" {
		t.Fatalf("used %s without DNS delegation", path)
	}
	orderer.deps.Resolver = &tlsCustomLeaseResolver{server: &tlsCustomLeaseServer{account: account}}
	if path := orderer.challengePath(t.Context(), account, row); path != TlsAcmeChallengeDns {
		t.Fatalf("challenge %s", path)
	}
	if reason := orderer.checkRow(&TlsCustomAccount{Domain: "example"}, row); reason != TlsCustomReasonCsr {
		t.Fatal("a parent domain's account sufficed")
	}
	row.NetworkId = NewId()
	if reason := orderer.checkRow(account, row); reason != TlsCustomReasonAttestation {
		t.Fatal("cross-network CSR accepted")
	}
	row.NetworkId = fixture.networkId
	devices.sidecarId = NewId()
	if reason := orderer.checkRow(account, row); reason != TlsCustomReasonAttestation {
		t.Fatal("another receiver sufficed")
	}
	row.Owner = "blog"
	if reason := orderer.checkRow(account, row); reason != TlsCustomReasonCsr || orderer.challengePath(t.Context(), account, row) != "" {
		t.Fatal("ordinary owner obtained the reserved challenge")
	}
	row.CustomHost = "blog.customer.example"
	if path := orderer.challengePath(t.Context(), account, row); path != TlsAcmeChallengeTlsAlpn {
		t.Fatalf("ordinary challenge changed to %s", path)
	}
}
