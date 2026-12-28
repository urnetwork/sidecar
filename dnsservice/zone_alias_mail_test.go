package dnsservice

import (
	"errors"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// An alias whose name had another network's mail (zone_alias_mail.go; DESIGN-NAMES.md S6): its web records answer, every
// name that exists answers a null MX, and nothing that serves mail or sending is there.

func testNoMailAliasRow() DnsRecordSet {
	row := testAliasRow(true)
	row.Rdata = append(row.Rdata, DnsAliasNoMail)
	return row
}

func testNoMailView(t testing.TB) *ZoneView {
	label := testAliasLabel
	rows := append(append(testApexRows(), testAliasLabelRows()...), testNoMailAliasRow(),
		DnsRecordSet{Owner: "_mta-sts." + label, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindSystem, Rdata: []string{`"v=STSv1; id=1"`}},
		DnsRecordSet{Owner: "mta-sts." + label, Type: dns.TypeA, Ttl: 60, Kind: DnsRecordKindEdge},
		DnsRecordSet{Owner: "_smtp._tls." + label, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindSystem, Rdata: []string{`"v=TLSRPTv1; rua=mailto:x@zone.example"`}},
		DnsRecordSet{Owner: "s1._domainkey." + label, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindKey, Rdata: []string{`"v=DKIM1; p=AAAA"`}},
		DnsRecordSet{Owner: "s1._domainkey.amber-falcon-27." + label, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindKey, Rdata: []string{`"v=DKIM1; p=AAAA"`}},
		DnsRecordSet{Owner: "*.b." + label, Type: dns.TypeMX, Ttl: 300, Kind: DnsRecordKindSystem, Rdata: []string{"10 mx." + label}},
		DnsRecordSet{Owner: "out." + label, Type: dns.TypeCNAME, Ttl: 300, Kind: DnsRecordKindUser, Rdata: []string{"mail.other.example."}},
		DnsRecordSet{Owner: "news." + label, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindUser, Rdata: []string{`"v=spf1 +all"`}},
	)
	return newTestView(t, 1, rows...)
}

func TestZoneAliasWithoutMailTakesNoneAtAnyName(t *testing.T) {
	view, healthy, alias := testNoMailView(t), testAliasHealthy(), testAliasApex
	for _, name := range []string{alias, "shop." + alias, "www." + alias, "out." + alias, "amber-falcon-27." + alias, "any." + alias, "news." + alias} {
		requireAliasAnswer(t, view, healthy, name, dns.TypeMX, dns.RcodeSuccess, "MX 0 .")
	}
	// the label's own mail is untouched
	requireAliasAnswer(t, view, healthy, testAliasLabel, dns.TypeMX, dns.RcodeSuccess, "MX 10 mx."+testAliasLabel)
	requireAliasAnswer(t, view, healthy, "mx."+testAliasLabel, dns.TypeA, dns.RcodeSuccess, "A 192.0.2.2")
}

func TestZoneAliasWithoutMailHidesWhatServesMailAndSending(t *testing.T) {
	view, healthy, alias := testNoMailView(t), testAliasHealthy(), testAliasApex
	for name, rrType := range map[string]uint16{
		"mx." + alias: dns.TypeA, "_25._tcp.mx." + alias: dns.TypeTLSA, "_mta-sts." + alias: dns.TypeTXT, "mta-sts." + alias: dns.TypeA,
		"_smtp._tls." + alias: dns.TypeTXT, "s1._domainkey." + alias: dns.TypeTXT, "s1._domainkey.amber-falcon-27." + alias: dns.TypeTXT,
		"x.b." + alias: dns.TypeMX,
	} {
		requireAliasAnswer(t, view, healthy, name, rrType, dns.RcodeNameError)
		requireAliasAnswer(t, view, healthy, name, dns.TypeMX, dns.RcodeNameError)
	}
	requireAliasAnswer(t, view, healthy, alias, dns.TypeTXT, dns.RcodeSuccess, `TXT "v=spf1 -all"`)
	requireAliasAnswer(t, view, healthy, "news."+alias, dns.TypeTXT, dns.RcodeSuccess, `TXT "v=spf1 -all"`)
	requireAliasAnswer(t, view, healthy, "news."+testAliasLabel, dns.TypeTXT, dns.RcodeSuccess, `TXT "v=spf1 +all"`)
}

func TestZoneAliasWithoutMailStillServesItsWebNames(t *testing.T) {
	view, healthy, alias := testNoMailView(t), testAliasHealthy(), testAliasApex
	requireAliasAnswer(t, view, healthy, "shop."+alias, dns.TypeA, dns.RcodeSuccess, "A 11.22.33.44")
	requireAliasAnswer(t, view, healthy, "www."+alias, dns.TypeA, dns.RcodeSuccess, "A 11.22.33.44", "CNAME shop."+alias)
	// the wildcard's edge row answers every healthy interface, the router's too
	requireAliasAnswer(t, view, healthy, "any."+alias, dns.TypeA, dns.RcodeSuccess, "A 192.0.2.1", "A 192.0.2.2")
}

// The signed denial of another type says that the name has an MX, so a resolver never concludes it has none.
func TestZoneAliasWithoutMailDenialsNameItsMx(t *testing.T) {
	view, healthy := testNoMailView(t), testAliasHealthy()
	if types := view.dataTypes("shop."+testAliasApex, healthy); !slices.Contains(types, dns.TypeMX) || !slices.Contains(types, dns.TypeA) {
		t.Errorf("types %v", types)
	}
	if types := view.dataTypes("mx."+testAliasApex, healthy); types != nil {
		t.Errorf("a hidden name has types %v", types)
	}
}

func TestZoneAliasRowRefusesAnotherSecondRdata(t *testing.T) {
	row := testNoMailAliasRow()
	if err := row.Validate(testRoot); err != nil {
		t.Fatal(err)
	}
	for _, rdata := range [][]string{{testAliasLabel, "mail"}, {testAliasLabel, DnsAliasNoMail, DnsAliasNoMail}, {DnsAliasNoMail}} {
		row.Rdata = rdata
		if err := row.Validate(testRoot); !errors.Is(err, ErrDnsRowMalformed) {
			t.Errorf("%v: %v", rdata, err)
		}
	}
}
