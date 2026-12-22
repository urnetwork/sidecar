//go:build !sidecar_http && !js

package sidecartest

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The two receivers over one tree, with a network's zone as DESIGN.md section 15.9.1 writes it: a strict
// root, a label with psd=n, and wildcards that answer every name under the label with a mail host and an SPF
// record. b1 sends, so it has records of its own; b2 only receives, and the wildcards alone answer for it.
type testDmarcWorld struct {
	*testDnsTree
	oldReceiver *DmarcReceiver
	newReceiver *DmarcReceiver
	signer      *MailDkimSigner
}

func newTestDmarcWorld(t *testing.T) *testDmarcWorld {
	t.Helper()
	tree := newTestDnsTree(t)
	signer, err := NewMailDkimSigner("b1.label.zone.example", "s1", MailDkimRsaSha256, MailDkimRsaKey(2048))
	if err != nil {
		t.Fatal(err)
	}
	add := func(domain string, owner string, value string) {
		t.Helper()
		if err := tree.host.AddRecord(domain, owner, "TXT", value); err != nil {
			t.Fatal(err)
		}
	}
	for _, domain := range []string{"zone.example", "reports.example"} {
		if err := errors.Join(tree.host.AddZone(domain, FakeDnsHostZoneSettings{Signed: true}), tree.registry.Delegate(domain, tree.host)); err != nil {
			t.Fatal(err)
		}
	}
	add("zone.example", "_dmarc", "v=DMARC1; p=reject; sp=reject; np=reject; adkim=s; aspf=s; rua=mailto:root@rpt.reports.example")
	add("zone.example", "_dmarc.label", "v=DMARC1; p=reject; sp=reject; np=reject; adkim=s; aspf=s; psd=n; rua=mailto:token@rpt.reports.example")
	add("zone.example", "*.label", "v=spf1 -all")
	add("zone.example", "b1.label", "v=spf1 ip4:192.0.2.25 -all")
	for _, owner := range []string{"*.label", "b1.label"} {
		if err := tree.host.AddRecord("zone.example", owner, "MX", "10 mx.label.zone.example."); err != nil {
			t.Fatal(err)
		}
	}
	add("zone.example", "s1._domainkey.b1.label", signer.KeyRecord())
	add("reports.example", "*._report._dmarc.rpt", "v=DMARC1")
	receiver := func(standard DmarcStandard) *DmarcReceiver {
		settings := DefaultDmarcReceiverSettings(standard)
		settings.Clock = tree.clock
		settings.Resolve = tree.resolver.Resolve
		return NewDmarcReceiver(settings)
	}
	return &testDmarcWorld{testDnsTree: tree, oldReceiver: receiver(DmarcRfc7489), newReceiver: receiver(DmarcRfc9989), signer: signer}
}

func testDmarcMessage(from string) []byte {
	return []byte("From: <" + from + ">\r\nTo: <kim@receiver.example>\r\nSubject: hello\r\nMessage-ID: <1@" + from[strings.Index(from, "@")+1:] + ">\r\nDate: Fri, 02 Jan 2026 03:04:05 +0000\r\n\r\nhello\r\n")
}

// A receive-only burner's _dmarc is answered with the wildcard's SPF record: each receiver discards it and
// finds a strict policy of its own, the root's by the suffix list and the network's by the walk.
func TestDmarcReceiversFindStrictPolicies(t *testing.T) {
	world := newTestDmarcWorld(t)
	cases := []struct {
		receiver     *DmarcReceiver
		walkedNames  []string
		policyDomain string
		organization string
		address      string
	}{
		{receiver: world.oldReceiver, walkedNames: []string{"_dmarc.b2.label.zone.example", "_dmarc.zone.example"}, policyDomain: "zone.example", organization: "zone.example", address: "root@rpt.reports.example"},
		{receiver: world.newReceiver, walkedNames: []string{"_dmarc.b2.label.zone.example", "_dmarc.label.zone.example"}, policyDomain: "label.zone.example", organization: "label.zone.example", address: "token@rpt.reports.example"},
	}
	for _, c := range cases {
		discovery, err := c.receiver.Discover(t.Context(), "b2.label.zone.example")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(discovery.WalkedNames, c.walkedNames) || discovery.PolicyDomain != c.policyDomain || discovery.OrganizationalDomain != c.organization ||
			discovery.Policy != "reject" || discovery.PolicyTag != "sp" || !discovery.StrictDkim || !discovery.StrictSpf {
			t.Errorf("%s found %+v", c.receiver.settings.Standard, discovery)
		}
		if len(discovery.Discards) != 1 || discovery.Discards[0].Text != "v=spf1 -all" || discovery.Discards[0].Name != "_dmarc.b2.label.zone.example" {
			t.Errorf("%s discarded %+v", c.receiver.settings.Standard, discovery.Discards)
		}
		if len(discovery.Destinations) != 1 || discovery.Destinations[0].Address != c.address || !discovery.Destinations[0].Authorized ||
			discovery.Destinations[0].CheckedName != c.policyDomain+"._report._dmarc.rpt.reports.example" {
			t.Errorf("%s reports to %+v", c.receiver.settings.Standard, discovery.Destinations)
		}
	}
}

// Both take the burner's own mail and refuse a forger's, and tally each under the policy they found.
func TestDmarcReceiversJudgeMail(t *testing.T) {
	world := newTestDmarcWorld(t)
	signed, err := world.signer.Sign(testDmarcMessage("b1@b1.label.zone.example"))
	if err != nil {
		t.Fatal(err)
	}
	own := &DmarcMail{Source: netip.MustParseAddr("192.0.2.25"), Helo: "out.zone.example", MailFrom: "b1@b1.label.zone.example", Message: signed}
	// relayed on: the address no longer matches, the signature still does
	relayed := &DmarcMail{Source: netip.MustParseAddr("203.0.113.9"), Helo: "relay.example", MailFrom: "b1@b1.label.zone.example", Message: signed}
	altered := &DmarcMail{Source: relayed.Source, Helo: relayed.Helo, MailFrom: relayed.MailFrom, Message: append(slices.Clone(signed), "added\r\n"...)}
	forged := &DmarcMail{Source: relayed.Source, Helo: "forger.example", MailFrom: "x@plain.example", Message: testDmarcMessage("b1@b1.label.zone.example")}
	if err := world.host.ReplaceRecord("plain.example", "@", "TXT", "v=spf1 ip4:203.0.113.9 -all"); err != nil {
		t.Fatal(err)
	}
	for _, receiver := range []*DmarcReceiver{world.oldReceiver, world.newReceiver} {
		cases := []struct {
			mail        *DmarcMail
			spf         string
			spfAligned  bool
			dkimAligned bool
			disposition string
		}{
			{mail: own, spf: "pass", spfAligned: true, dkimAligned: true, disposition: "none"},
			{mail: own, spf: "pass", spfAligned: true, dkimAligned: true, disposition: "none"},
			{mail: relayed, spf: "fail", dkimAligned: true, disposition: "none"},
			{mail: altered, spf: "fail", disposition: "reject"},
			{mail: forged, spf: "pass", disposition: "reject"},
		}
		for i, c := range cases {
			verdict, err := receiver.Judge(t.Context(), c.mail)
			if err != nil {
				t.Fatal(err)
			}
			if verdict.SpfResult != c.spf || verdict.SpfAligned != c.spfAligned || verdict.DkimAligned != c.dkimAligned || verdict.Disposition != c.disposition ||
				verdict.Temporary || verdict.Pass != (c.spfAligned || c.dkimAligned) || verdict.Accepted() != verdict.Pass {
				t.Errorf("%s judged message %d %+v", receiver.settings.Standard, i, verdict)
			}
		}
		aggregates := receiver.Aggregates()
		if len(aggregates) != 4 || aggregates[0].Count != 2 || aggregates[3].Disposition != "reject" || aggregates[3].SpfDomain != "plain.example" {
			t.Errorf("%s would report %+v", receiver.settings.Standard, aggregates)
		}
	}
	if _, err := world.newReceiver.Judge(t.Context(), &DmarcMail{Source: own.Source, Helo: own.Helo, Message: []byte("Subject: none\r\n\r\n")}); !errors.Is(err, ErrDmarcReceiverAuthor) {
		t.Errorf("a message with no author gave %v", err)
	}
}

// Where the two documents differ, and what each does with odd records.
func TestDmarcReceiversPolicies(t *testing.T) {
	world := newTestDmarcWorld(t)
	set := func(owner string, values ...string) {
		t.Helper()
		if err := world.host.ReplaceRecord("shop.example", owner, "TXT", values...); err != nil {
			t.Fatal(err)
		}
	}
	const deep = "a.b.c.d.e.f.g.h.i.shop.example"
	cases := []struct {
		name         string
		records      []string
		authorDomain string
		// each receiver's policy domain and policy with its tag, "-" for none, and whether it is lowered
		oldPolicy  string
		newPolicy  string
		oldLowered bool
		newLowered bool
	}{
		{name: "a Team's own", records: []string{"v=DMARC1; p=quarantine"}, authorDomain: "shop.example", oldPolicy: "shop.example quarantine p", newPolicy: "shop.example quarantine p"},
		{name: "a scope under it", records: []string{"v=DMARC1; p=quarantine"}, authorDomain: "www.shop.example", oldPolicy: "shop.example quarantine p", newPolicy: "shop.example quarantine p"},
		{name: "np for a name that does not exist", records: []string{"v=DMARC1; p=none; sp=quarantine; np=reject"}, authorDomain: "ghost.shop.example", oldPolicy: "shop.example quarantine sp", newPolicy: "shop.example reject np"},
		{name: "sp for one that does", records: []string{"v=DMARC1; p=none; sp=quarantine; np=reject"}, authorDomain: "www.shop.example", oldPolicy: "shop.example quarantine sp", newPolicy: "shop.example quarantine sp"},
		{name: "test mode", records: []string{"v=DMARC1; p=reject; t=y"}, authorDomain: "shop.example", oldPolicy: "shop.example reject p", newPolicy: "shop.example reject p", newLowered: true},
		{name: "pct", records: []string{"v=DMARC1; p=reject; pct=0"}, authorDomain: "shop.example", oldPolicy: "shop.example reject p", newPolicy: "shop.example reject p", oldLowered: true},
		{name: "two records", records: []string{"v=DMARC1; p=reject", "v=DMARC1; p=none"}, authorDomain: "shop.example", oldPolicy: "-", newPolicy: "-"},
		{name: "a record beside another TXT", records: []string{"note", "v=DMARC1; p=reject"}, authorDomain: "shop.example", oldPolicy: "shop.example reject p", newPolicy: "shop.example reject p"},
		{name: "a broken policy with reports", records: []string{"v=DMARC1; p=whatever; rua=mailto:a@shop.example"}, authorDomain: "shop.example", oldPolicy: "shop.example none p", newPolicy: "shop.example none p"},
		{name: "a broken policy without", records: []string{"v=DMARC1; p=whatever"}, authorDomain: "shop.example", oldPolicy: "-", newPolicy: "-"},
		{name: "a deep name", records: []string{"v=DMARC1; p=reject"}, authorDomain: deep, oldPolicy: "shop.example reject p", newPolicy: "shop.example reject p"},
	}
	show := func(discovery *DmarcDiscovery) string {
		if discovery.Record == "" {
			return "-"
		}
		return discovery.PolicyDomain + " " + discovery.Policy + " " + discovery.PolicyTag
	}
	for _, c := range cases {
		set("_dmarc", c.records...)
		world.resolver.Flush(".")
		old, oldErr := world.oldReceiver.Discover(t.Context(), c.authorDomain)
		new, newErr := world.newReceiver.Discover(t.Context(), c.authorDomain)
		if err := errors.Join(oldErr, newErr); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if show(old) != c.oldPolicy || old.Lowered != c.oldLowered {
			t.Errorf("%s: rfc 7489 found %s, lowered %v; want %s, %v", c.name, show(old), old.Lowered, c.oldPolicy, c.oldLowered)
		}
		if show(new) != c.newPolicy || new.Lowered != c.newLowered {
			t.Errorf("%s: rfc 9989 found %s, lowered %v; want %s, %v", c.name, show(new), new.Lowered, c.newPolicy, c.newLowered)
		}
		if c.authorDomain == deep && (len(new.WalkedNames) != 8 || new.WalkedNames[1] != "_dmarc.e.f.g.h.i.shop.example") {
			t.Errorf("the walk from a deep name was %v", new.WalkedNames)
		}
	}
	// a public suffix's own record covers a name nobody registered, and names the organization below it
	if err := world.registry.AddRecord("example", "_dmarc", "TXT", "v=DMARC1; p=none; np=reject; psd=y"); err != nil {
		t.Fatal(err)
	}
	world.resolver.Flush(".")
	discovery, err := world.newReceiver.Discover(t.Context(), "mail.ghost.example")
	if err != nil || show(discovery) != "example reject np" || discovery.OrganizationalDomain != "ghost.example" {
		t.Errorf("under a public suffix: %+v, %v", discovery, err)
	}
}

// A lookup that fails for now asks the sender to try again rather than judge, and a destination that does not
// accept a domain's reports is not authorized.
func TestDmarcReceiversLookupsFail(t *testing.T) {
	world := newTestDmarcWorld(t)
	fault := world.resolver.AddFault(FakeDnsFault{Kind: FakeDnsFaultServfail, Name: "_dmarc.label.zone.example"})
	forged := &DmarcMail{Source: netip.MustParseAddr("203.0.113.9"), Helo: "forger.example", MailFrom: "x@plain.example", Message: testDmarcMessage("b1@b1.label.zone.example")}
	verdict, err := world.newReceiver.Judge(t.Context(), forged)
	if err != nil || !verdict.Temporary || verdict.Accepted() || fault.ActedCount() != 1 {
		t.Errorf("a failed policy lookup gave %+v, %v", verdict, err)
	}
	if verdict, err = world.oldReceiver.Judge(t.Context(), forged); err != nil || verdict.Temporary || verdict.Disposition != "reject" {
		t.Errorf("the receiver that never asks that name gave %+v, %v", verdict, err)
	}
	if len(world.newReceiver.Aggregates()) != 0 || len(world.newReceiver.Verdicts()) != 1 {
		t.Error("a message sent away is in the report")
	}
	if err := world.host.AddRecord("shop.example", "_dmarc", "TXT", "v=DMARC1; p=none; rua=mailto:a@shop.example,mailto:b@plain.example!10m"); err != nil {
		t.Fatal(err)
	}
	discovery, err := world.newReceiver.Discover(t.Context(), "shop.example")
	if err != nil || len(discovery.Destinations) != 2 || !discovery.Destinations[0].Authorized || discovery.Destinations[0].CheckedName != "" ||
		discovery.Destinations[1].Authorized || discovery.Destinations[1].Address != "b@plain.example" {
		t.Errorf("destinations %+v, %v", discovery, err)
	}
	broken := DefaultDmarcReceiverSettings(DmarcRfc9989)
	broken.Resolve = func(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error) {
		return nil, ErrFakeDnsNoAnswer
	}
	if _, err := NewDmarcReceiver(broken).Discover(t.Context(), "shop.example"); !errors.Is(err, ErrFakeDnsNoAnswer) {
		t.Errorf("a silent resolver gave %v", err)
	}
}
