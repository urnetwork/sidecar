package dnsservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A record from its presentation form.
func zskTestRecord(t testing.TB, text string) dns.RR {
	t.Helper()
	record, err := dns.NewRR(text)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// Signing settings with no jitter, so a signature's times are exact.
func zskTestSettings(t testing.TB) *DnsSettings {
	t.Helper()
	settings := signingTestSettings(t, 1000)
	settings.Signing.JitterSeconds = 0
	return settings
}

// The signer signs in-root RRsets under the window's key tag, each verifying with the window's DNSKEY
// for the ZSK, with its inception the offset before its own clock and its expiration a lifetime after,
// cut to the window's end while that is ahead.
func TestDnsZskLocalSignsInRootRrsetsThatVerify(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	clock := newTestClock(testSigningNow)
	local, err := NewDnsZskLocal(signing.zsk, settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	rrsets := [][]dns.RR{
		{zskTestRecord(t, testRoot+" 3600 IN SOA ns1.zone.example. hostmaster.zone.example. 7 7200 3600 1209600 60")},
		{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7"), zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.8")},
	}
	notAfter := testSigningNow.Add(13 * 24 * time.Hour)
	rrsigs, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, signing.zskRecord, notAfter, rrsets)
	if err != nil {
		t.Fatal(err)
	}
	if len(rrsigs) != len(rrsets) {
		t.Fatalf("%d signatures for %d RRsets", len(rrsigs), len(rrsets))
	}
	for index, rrsig := range rrsigs {
		if err := rrsig.Verify(signing.zskRecord, rrsets[index]); err != nil {
			t.Errorf("RRset %d: %v", index, err)
		}
		if rrsig.KeyTag != signing.zskRecord.KeyTag() || rrsig.SignerName != testRoot || rrsig.TypeCovered != rrsets[index][0].Header().Rrtype {
			t.Errorf("RRset %d: %v", index, rrsig)
		}
		if rrsig.Inception != uint32(testSigningNow.Add(-time.Hour).Unix()) {
			t.Errorf("RRset %d: inception %d", index, rrsig.Inception)
		}
		if rrsig.Expiration != uint32(testSigningNow.Add(dnsSeconds(settings.Signing.LifetimeSeconds)).Unix()) {
			t.Errorf("RRset %d: expiration %d", index, rrsig.Expiration)
		}
	}
	// a window ending within the lifetime cuts it
	soon := testSigningNow.Add(36 * time.Hour)
	rrsigs, err = local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, signing.zskRecord, soon, rrsets[:1])
	if err != nil {
		t.Fatal(err)
	}
	if rrsigs[0].Expiration != uint32(soon.Unix()) {
		t.Errorf("expiration %d, window end %d", rrsigs[0].Expiration, soon.Unix())
	}
	if !signing.zsk.PublicKey.Equal(local.Public()) {
		t.Error("another public key")
	}
}

// What a signer never signs is refused before anything is taken from its bucket: another root, an owner
// outside its root, the DNSKEY RRset, records of more than one RRset, a type no RRSIG covers, a class
// other than IN, a purpose it does not know, no RRsets or more than an answer holds, and a key that is
// no zone signing key. A key other than its own is unavailable, not refused.
func TestDnsZskLocalRefusesWhatItNeverSigns(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	settings.SignaturesPerSecond = 1
	settings.CnameChainMaxCount = 1
	local, err := NewDnsZskLocal(signing.zsk, settings, newTestClock(testSigningNow))
	if err != nil {
		t.Fatal(err)
	}
	notAfter := testSigningNow.Add(13 * 24 * time.Hour)
	good := []dns.RR{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7")}
	asKsk := *signing.zskRecord
	asKsk.Flags = dns.ZONE | dns.SEP
	revoked := *signing.zskRecord
	revoked.Flags = dns.ZONE | dns.REVOKE
	otherAlgorithm := *signing.zskRecord
	otherAlgorithm.Algorithm = dns.ECDSAP256SHA256
	cases := []struct {
		name    string
		purpose DnsSignPurpose
		root    string
		zsk     *dns.DNSKEY
		rrsets  [][]dns.RR
	}{
		{name: "another root", purpose: DnsSignPurposeAnswer, root: "other.example.", zsk: signing.zskRecord, rrsets: [][]dns.RR{good}},
		{name: "an owner outside the root", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{zskTestRecord(t, "www.other.example. 300 IN A 192.0.2.7")}}},
		{name: "the DNSKEY RRset", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{signing.kskRecord, signing.zskRecord}}},
		{name: "mixed owners", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{good[0], zskTestRecord(t, "mail.net1."+testRoot+" 300 IN A 192.0.2.8")}}},
		{name: "mixed types", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{good[0], zskTestRecord(t, "www.net1."+testRoot+" 300 IN AAAA 2001:db8::7")}}},
		{name: "mixed ttls", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{good[0], zskTestRecord(t, "www.net1."+testRoot+" 301 IN A 192.0.2.8")}}},
		{name: "an RRSIG", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{&dns.RRSIG{Hdr: dns.RR_Header{Name: testRoot, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60}, TypeCovered: dns.TypeA}}}},
		{name: "class CH", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{{zskTestRecord(t, "www.net1."+testRoot+" 300 CH A 192.0.2.7")}}},
		{name: "a purpose it does not know", purpose: "probe", root: testRoot, zsk: signing.zskRecord, rrsets: [][]dns.RR{good}},
		{name: "no RRsets", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord},
		{name: "more RRsets than an answer holds", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: signing.zskRecord,
			rrsets: [][]dns.RR{good, good, good, good, good}},
		{name: "no key", purpose: DnsSignPurposeAnswer, root: testRoot, rrsets: [][]dns.RR{good}},
		{name: "a key with the SEP bit", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: &asKsk, rrsets: [][]dns.RR{good}},
		{name: "a revoked key", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: &revoked, rrsets: [][]dns.RR{good}},
		{name: "another algorithm", purpose: DnsSignPurposeAnswer, root: testRoot, zsk: &otherAlgorithm, rrsets: [][]dns.RR{good}},
	}
	for _, c := range cases {
		if _, err := local.SignRrsets(context.Background(), c.purpose, c.root, c.zsk, notAfter, c.rrsets); !errors.Is(err, ErrDnsSignerRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	other := testDnskey(t, testRoot, dns.ZONE, testP384Key(t, testOtherKeyScalarHex))
	_, err = local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, other, notAfter, [][]dns.RR{good})
	if !errors.Is(err, ErrDnsSignerUnavailable) || !errors.Is(err, errDnsSignerOtherKey) || errors.Is(err, ErrDnsSignerRefused) {
		t.Errorf("another key: %v", err)
	}
	// none of those drew on the bucket, which holds one second's worth and one answer's
	if _, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, signing.zskRecord, notAfter, [][]dns.RR{good, good, good, good}); err != nil {
		t.Errorf("a full answer after the refusals: %v", err)
	}
}

// Answers and self-checks each have a bucket of their own, each request takes all it asks or nothing,
// and each refills on the signer's clock.
func TestDnsZskLocalCapsEachPurposeApartAndAllOrNothing(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	// an answer holds at most 4 RRsets, so each bucket holds 4: answers refill at 2 a second, checks at 3
	settings.CnameChainMaxCount = 1
	settings.SignaturesPerSecond = 2
	settings.Signer.CheckPerSecond = 3
	clock := newTestClock(testSigningNow)
	local, err := NewDnsZskLocal(signing.zsk, settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := testSigningNow.Add(13 * 24 * time.Hour)
	rrset := []dns.RR{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7")}
	sign := func(purpose DnsSignPurpose, count int) error {
		rrsets := [][]dns.RR{}
		for range count {
			rrsets = append(rrsets, rrset)
		}
		_, err := local.SignRrsets(context.Background(), purpose, testRoot, signing.zskRecord, notAfter, rrsets)
		return err
	}
	if err := sign(DnsSignPurposeAnswer, 3); err != nil {
		t.Fatal(err)
	}
	if err := sign(DnsSignPurposeAnswer, 2); !errors.Is(err, ErrDnsSignerCapped) {
		t.Errorf("two answers with one left: %v", err)
	}
	if err := sign(DnsSignPurposeAnswer, 1); err != nil {
		t.Errorf("the one left after a refusal that took nothing: %v", err)
	}
	if err := sign(DnsSignPurposeAnswer, 1); !errors.Is(err, ErrDnsSignerCapped) {
		t.Errorf("an answer past the cap: %v", err)
	}
	// the checks' bucket is untouched by the answers'
	if err := sign(DnsSignPurposeCheck, 4); err != nil {
		t.Errorf("checks with answers capped: %v", err)
	}
	if err := sign(DnsSignPurposeCheck, 1); !errors.Is(err, ErrDnsSignerCapped) {
		t.Errorf("a check past its cap: %v", err)
	}
	clock.advance(time.Second)
	if err := sign(DnsSignPurposeAnswer, 2); err != nil {
		t.Errorf("answers a second on: %v", err)
	}
	if err := sign(DnsSignPurposeAnswer, 1); !errors.Is(err, ErrDnsSignerCapped) {
		t.Errorf("answers past a second's refill: %v", err)
	}
	if err := sign(DnsSignPurposeCheck, 3); err != nil {
		t.Errorf("checks a second on: %v", err)
	}
}

// A local key never changes, and a key that is no P-384 key, or none, makes no signer.
func TestDnsZskLocalKeyNeverChanges(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	local, err := NewDnsZskLocal(signing.zsk, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-local.Changed():
		t.Error("a local key changed")
	default:
	}
	if _, err := NewDnsZskLocal(nil, settings, nil); !errors.Is(err, ErrDnsKeyRefused) {
		t.Errorf("no key: %v", err)
	}
}

// Two requests miekg would not sign, which the fuzz target found reaching the key: records whose owners
// differ only in case, which miekg's RRset check compares as written, and a DNSKEY whose flags give a key
// tag of 0, under which miekg signs nothing. Each is refused, never an error from the key itself, which
// the service would answer 500 and an edge read as the signer down.
func TestDnsZskLocalRefusesWhatMiekgWouldNotSign(t *testing.T) {
	settings := zskTestSettings(t)
	// a synthetic key, and flags with the zone bit and neither SEP nor REVOKE, whose tag is 0
	key := testP384Key(t, "020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202")
	local, err := NewDnsZskLocal(key, settings, newTestClock(testSigningNow))
	if err != nil {
		t.Fatal(err)
	}
	notAfter := testSigningNow.Add(13 * 24 * time.Hour)
	record := testDnskey(t, testRoot, dns.ZONE, key)
	rrset := []dns.RR{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7")}
	tagZero := *record
	tagZero.Flags = 334
	if tagZero.KeyTag() != 0 || tagZero.Flags&dns.ZONE == 0 || tagZero.Flags&(dns.SEP|dns.REVOKE) != 0 {
		t.Fatalf("flags %d give tag %d", tagZero.Flags, tagZero.KeyTag())
	}
	if _, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, &tagZero, notAfter, [][]dns.RR{rrset}); !errors.Is(err, ErrDnsSignerRefused) {
		t.Errorf("a key whose tag is 0: %v", err)
	}
	cased := []dns.RR{rrset[0], zskTestRecord(t, "WWW.net1."+testRoot+" 300 IN A 192.0.2.8")}
	if _, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, record, notAfter, [][]dns.RR{cased}); !errors.Is(err, ErrDnsSignerRefused) {
		t.Errorf("owners differing in case: %v", err)
	}
	if _, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, record, notAfter, [][]dns.RR{rrset}); err != nil {
		t.Errorf("the same key under its own flags: %v", err)
	}
}

// A call whose context has ended signs nothing and takes nothing from the bucket: a signer whose
// process ends mid-connection answers no request after.
func TestDnsZskLocalSignsNothingForAnEndedContext(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	settings.CnameChainMaxCount = 1
	settings.SignaturesPerSecond = 1
	local, err := NewDnsZskLocal(signing.zsk, settings, newTestClock(testSigningNow))
	if err != nil {
		t.Fatal(err)
	}
	notAfter := testSigningNow.Add(13 * 24 * time.Hour)
	rrset := []dns.RR{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7")}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if rrsigs, err := local.SignRrsets(ended, DnsSignPurposeAnswer, testRoot, signing.zskRecord, notAfter, [][]dns.RR{rrset}); !errors.Is(err, ErrDnsSignerUnavailable) || rrsigs != nil {
		t.Errorf("an ended context: %v %v", rrsigs, err)
	}
	if _, err := local.SignRrsets(context.Background(), DnsSignPurposeAnswer, testRoot, signing.zskRecord, notAfter, [][]dns.RR{rrset, rrset, rrset, rrset}); err != nil {
		t.Errorf("the full bucket after: %v", err)
	}
}
