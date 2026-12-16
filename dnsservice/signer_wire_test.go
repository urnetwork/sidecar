package dnsservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A sign request as an edge sends it: an answer's A RRset and its denial's SOA.
func wireTestRequest(t testing.TB, signing *testSigning) *dnsSignerRequest {
	t.Helper()
	return &dnsSignerRequest{
		purpose:  DnsSignPurposeAnswer,
		root:     testRoot,
		zsk:      signing.zskRecord,
		notAfter: testSigningNow.Add(13 * 24 * time.Hour),
		rrsets: [][]dns.RR{
			{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7"), zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.8")},
			{zskTestRecord(t, testRoot+" 3600 IN SOA ns1.zone.example. hostmaster.zone.example. 7 7200 3600 1209600 60")},
		},
	}
}

// A request's records in presentation form, RRset by RRset, for comparing.
func wireTestTexts(rrsets [][]dns.RR) []string {
	texts := []string{}
	for _, rrset := range rrsets {
		for _, record := range rrset {
			texts = append(texts, record.String())
		}
		texts = append(texts, "|")
	}
	return texts
}

// A request reads back as it was sent, its RRsets record for record.
func TestDnsSignerSignRequestRoundTrips(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	request := wireTestRequest(t, signing)
	data, err := encodeDnsSignerSignRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeDnsSignerSignRequest(data, settings)
	if err != nil {
		t.Fatal(err)
	}
	if read.purpose != request.purpose || read.root != request.root || !read.notAfter.Equal(request.notAfter.Truncate(time.Second)) {
		t.Errorf("read %+v", read)
	}
	if read.zsk.Flags != signing.zskRecord.Flags || read.zsk.PublicKey != signing.zskRecord.PublicKey || read.zsk.KeyTag() != signing.zskRecord.KeyTag() {
		t.Errorf("key %v", read.zsk)
	}
	if got, want := strings.Join(wireTestTexts(read.rrsets), "\n"), strings.Join(wireTestTexts(request.rrsets), "\n"); got != want {
		t.Errorf("rrsets\n%s\nwant\n%s", got, want)
	}
}

// A request this release cannot read is malformed: not JSON, a format it does not know, no RRsets or
// more than an answer holds, records that do not read whole, a root that is no name, a body past the
// bound. A field a newer release adds is ignored.
func TestDnsSignerSignRequestRefusesWhatItCannotRead(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	data, err := encodeDnsSignerSignRequest(wireTestRequest(t, signing))
	if err != nil {
		t.Fatal(err)
	}
	edit := func(change func(body map[string]any)) []byte {
		body := map[string]any{}
		if err := json.Unmarshal(data, &body); err != nil {
			t.Fatal(err)
		}
		change(body)
		edited, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return edited
	}
	record, err := packDnsSignerRecords([]dns.RR{zskTestRecord(t, "www.net1."+testRoot+" 300 IN A 192.0.2.7")})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		data []byte
	}{
		{name: "not json", data: []byte("{")},
		{name: "format zero", data: edit(func(body map[string]any) { body["format"] = 0 })},
		{name: "a newer format", data: edit(func(body map[string]any) { body["format"] = dnsSignerFormat + 1 })},
		{name: "no rrsets", data: edit(func(body map[string]any) { body["rrsets"] = []any{} })},
		{name: "too many rrsets", data: edit(func(body map[string]any) {
			rrsets := []any{}
			for range dnsAnswerRrsetMaxCount(settings) + 1 {
				rrsets = append(rrsets, record)
			}
			body["rrsets"] = rrsets
		})},
		{name: "an empty rrset", data: edit(func(body map[string]any) { body["rrsets"] = []any{[]byte{}} })},
		{name: "a truncated record", data: edit(func(body map[string]any) { body["rrsets"] = []any{record[:len(record)-1]} })},
		{name: "bytes after the records", data: edit(func(body map[string]any) { body["rrsets"] = []any{append(bytes.Clone(record), 0)} })},
		{name: "a root that is no name", data: edit(func(body map[string]any) { body["root"] = "zone..example." })},
		{name: "a root not fully qualified", data: edit(func(body map[string]any) { body["root"] = "zone.example" })},
		{name: "past the bound", data: append(bytes.Clone(data), bytes.Repeat([]byte(" "), settings.Signer.MessageMaxByteCount)...)},
	}
	for _, c := range cases {
		if _, err := decodeDnsSignerSignRequest(c.data, settings); !errors.Is(err, ErrDnsSignerMalformed) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	newer := edit(func(body map[string]any) { body["priority"] = "high" })
	if _, err := decodeDnsSignerSignRequest(newer, settings); err != nil {
		t.Errorf("a field a newer release adds: %v", err)
	}
}

// An answer is read only as one RRSIG for each RRset asked, in order, over that RRset, by the key asked
// under the root asked.
func TestDnsSignerSignAnswerHoldsEachSignatureToItsRrset(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	request := wireTestRequest(t, signing)
	local, err := NewDnsZskLocal(signing.zsk, settings, newTestClock(testSigningNow))
	if err != nil {
		t.Fatal(err)
	}
	rrsigs, err := local.SignRrsets(t.Context(), request.purpose, request.root, request.zsk, request.notAfter, request.rrsets)
	if err != nil {
		t.Fatal(err)
	}
	data, err := encodeDnsSignerSignAnswer(rrsigs)
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeDnsSignerSignAnswer(data, request, settings)
	if err != nil {
		t.Fatal(err)
	}
	for index, rrsig := range read {
		if err := rrsig.Verify(signing.zskRecord, request.rrsets[index]); err != nil {
			t.Errorf("RRset %d: %v", index, err)
		}
	}
	changed := func(change func(rrsigs []*dns.RRSIG) []*dns.RRSIG) []byte {
		copies := []*dns.RRSIG{}
		for _, rrsig := range rrsigs {
			copies = append(copies, dns.Copy(rrsig).(*dns.RRSIG))
		}
		data, err := encodeDnsSignerSignAnswer(change(copies))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	cases := []struct {
		name string
		data []byte
	}{
		{name: "one too few", data: changed(func(rrsigs []*dns.RRSIG) []*dns.RRSIG { return rrsigs[:1] })},
		{name: "out of order", data: changed(func(rrsigs []*dns.RRSIG) []*dns.RRSIG { return []*dns.RRSIG{rrsigs[1], rrsigs[0]} })},
		{name: "another key tag", data: changed(func(rrsigs []*dns.RRSIG) []*dns.RRSIG {
			rrsigs[0].KeyTag += 1
			return rrsigs
		})},
		{name: "another signer", data: changed(func(rrsigs []*dns.RRSIG) []*dns.RRSIG {
			rrsigs[0].SignerName = "other.example."
			return rrsigs
		})},
		{name: "another owner", data: changed(func(rrsigs []*dns.RRSIG) []*dns.RRSIG {
			rrsigs[0].Hdr.Name = "mail.net1." + testRoot
			return rrsigs
		})},
		{name: "not json", data: []byte("[")},
		{name: "a newer format", data: []byte(`{"format":2,"rrsigs":[]}`)},
	}
	for _, c := range cases {
		if _, err := decodeDnsSignerSignAnswer(c.data, request, settings); !errors.Is(err, ErrDnsSignerMalformed) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	notRrsig, err := json.Marshal(&dnsSignerSignAnswer{Format: dnsSignerFormat, Rrsigs: [][]byte{mustPackDnsSignerRecords(t, request.rrsets[0][:1]), mustPackDnsSignerRecords(t, request.rrsets[1])}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeDnsSignerSignAnswer(notRrsig, request, settings); !errors.Is(err, ErrDnsSignerMalformed) {
		t.Errorf("records that are no RRSIGs: %v", err)
	}
}

func mustPackDnsSignerRecords(t testing.TB, records []dns.RR) []byte {
	t.Helper()
	data, err := packDnsSignerRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// GET /key's answer reads back as the key's canonical DNSKEY field, and a key that is no P-384 point of
// the one algorithm, or a newer format, is refused.
func TestDnsSignerKeyAnswerRoundTrips(t *testing.T) {
	signing := newTestSigning(t, testRoot)
	settings := zskTestSettings(t)
	data, err := encodeDnsSignerKeyAnswer(signing.zskRecord.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	text, err := decodeDnsSignerKeyAnswer(data, settings)
	if err != nil || text != signing.zskRecord.PublicKey {
		t.Errorf("read %q %v", text, err)
	}
	for _, body := range []string{
		`{"format":1,"algorithm":13,"public_key":"` + signing.zskRecord.PublicKey + `"}`,
		`{"format":2,"algorithm":14,"public_key":"` + signing.zskRecord.PublicKey + `"}`,
		`{"format":1,"algorithm":14,"public_key":"AAAA"}`,
		`{"format":1,"algorithm":14,"public_key":"` + strings.Repeat("A", 128) + `"}`,
		`{"format":1`,
	} {
		if _, err := decodeDnsSignerKeyAnswer([]byte(body), settings); !errors.Is(err, ErrDnsSignerMalformed) {
			t.Errorf("%s: %v", body, err)
		}
	}
}
