package dnsservice

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Seeds: a request as an edge sends it, its answer, a key answer, and requests a signer refuses.
func addFuzzDnsSignerSeeds(f *testing.F, signing *testSigning, settings *DnsSettings) {
	request := wireTestRequest(f, signing)
	valid, err := encodeDnsSignerSignRequest(request)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	local, err := NewDnsZskLocal(signing.zsk, settings, newTestClock(testSigningNow))
	if err != nil {
		f.Fatal(err)
	}
	rrsigs, err := local.SignRrsets(f.Context(), request.purpose, request.root, request.zsk, request.notAfter, request.rrsets)
	if err != nil {
		f.Fatal(err)
	}
	answer, err := encodeDnsSignerSignAnswer(rrsigs)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(answer)
	key, err := encodeDnsSignerKeyAnswer(signing.zskRecord.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(key)
	for _, rrsets := range [][][]dns.RR{
		{{signing.kskRecord, signing.zskRecord}},
		{{zskTestRecord(f, "www.other.example. 300 IN A 192.0.2.7")}},
		{{zskTestRecord(f, "www.net1."+testRoot+" 300 IN A 192.0.2.7"), zskTestRecord(f, "mail.net1."+testRoot+" 300 IN A 192.0.2.8")}},
		{{zskTestRecord(f, "*.net1."+testRoot+" 60 IN TXT \"wild\"")}},
	} {
		refused := *request
		refused.rrsets = rrsets
		data, err := encodeDnsSignerSignRequest(&refused)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"format":1,"purpose":"check","root":"zone.example.","rrsets":["AA=="]}`))
	f.Add([]byte(strings.Repeat("[", 64)))
}

// §22.6's DNS feed row, for the signer's socket: any bytes, read as a sign request, a sign answer and a
// key answer, panic nothing. A request that reads holds one answer's RRsets at most, each of whole
// records, and reads back the same once written again; and the signer's core, given it, signs RRSIGs
// that verify or refuses with one of its three errors, never anything else, so a request the service
// reads is never answered 500.
func FuzzDnsSignerWire(f *testing.F) {
	signing := newTestSigning(f, testRoot)
	settings := zskTestSettings(f)
	addFuzzDnsSignerSeeds(f, signing, settings)
	request := wireTestRequest(f, signing)
	f.Fuzz(func(t *testing.T, data []byte) {
		decodeDnsSignerSignAnswer(data, request, settings)
		decodeDnsSignerKeyAnswer(data, settings)
		read, err := decodeDnsSignerSignRequest(data, settings)
		if err != nil {
			if !errors.Is(err, ErrDnsSignerMalformed) {
				t.Fatalf("a request that does not read fails as %v", err)
			}
			return
		}
		if len(read.rrsets) == 0 || dnsAnswerRrsetMaxCount(settings) < len(read.rrsets) {
			t.Fatalf("%d RRsets read", len(read.rrsets))
		}
		for _, rrset := range read.rrsets {
			if len(rrset) == 0 {
				t.Fatal("an empty RRset read")
			}
		}
		again, err := encodeDnsSignerSignRequest(read)
		if err != nil {
			// a record miekg reads but cannot write, which an edge never sends
			return
		}
		reread, err := decodeDnsSignerSignRequest(again, settings)
		if err != nil {
			t.Fatalf("a request written again does not read: %v", err)
		}
		if strings.Join(wireTestTexts(reread.rrsets), "\n") != strings.Join(wireTestTexts(read.rrsets), "\n") {
			t.Fatal("a request written again reads otherwise")
		}
		local, err := NewDnsZskLocal(signing.zsk, settings, newTestClock(testSigningNow))
		if err != nil {
			t.Fatal(err)
		}
		rrsigs, err := local.SignRrsets(t.Context(), read.purpose, read.root, read.zsk, read.notAfter, read.rrsets)
		if err != nil {
			if !errors.Is(err, ErrDnsSignerRefused) && !errors.Is(err, ErrDnsSignerUnavailable) && !errors.Is(err, ErrDnsSignerCapped) {
				t.Fatalf("the signer failed as %v", err)
			}
			return
		}
		// a signature names the key by the tag of the DNSKEY the request named, whose flags the window
		// sets, so it verifies against that DNSKEY
		for index, rrsig := range rrsigs {
			if err := rrsig.Verify(read.zsk, read.rrsets[index]); err != nil {
				t.Fatalf("RRset %d's signature does not verify: %v", index, err)
			}
		}
	})
}
