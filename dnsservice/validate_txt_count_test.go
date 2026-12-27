package dnsservice

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// The bytes of TXT sets are their strings' alone, over every record of every set, without quotes or lengths.
func TestDnsTxtByteCountCountsTheText(t *testing.T) {
	const apex = "abcdefghij.zone.example."
	txt := func(rdata ...string) DnsRecordSet {
		return DnsRecordSet{Owner: apex, Type: dns.TypeTXT, Ttl: 300, Kind: DnsRecordKindUser, Rdata: rdata}
	}
	for _, test := range []struct {
		sets []DnsRecordSet
		want int
	}{
		{nil, 0},
		{[]DnsRecordSet{txt(`"v=spf1 -all"`)}, 11},
		{[]DnsRecordSet{txt(`"v=spf1 -all"`), txt(`"ab" "cd"`, `"e"`)}, 16},
		{[]DnsRecordSet{txt(`"` + strings.Repeat("x", 255) + `" "y"`)}, 256},
	} {
		if got, err := DnsTxtByteCount(test.sets...); err != nil || got != test.want {
			t.Errorf("%+v hold %d bytes, want %d: %v", test.sets, got, test.want, err)
		}
	}
	mx := DnsRecordSet{Owner: apex, Type: dns.TypeMX, Ttl: 300, Kind: DnsRecordKindSystem, Rdata: []string{"0 ."}}
	if _, err := DnsTxtByteCount(mx); err == nil {
		t.Error("an MX set counts as text")
	}
}
