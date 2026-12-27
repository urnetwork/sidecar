//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package mailworld

import (
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A burned label's zone passes with its null MX and its one copy row alone: one row short, one too many, a row of
// another kind or data, or one under the label, and the check says so.
func TestS10BurnedLabelHoldsItsTwoRowsAlone(t *testing.T) {
	const name = "maple-1234.net1.example"
	nullMx := dnsservice.DnsRecordSet{Owner: name + ".", Type: dns.TypeMX, Kind: dnsservice.DnsRecordKindSystem, Rdata: []string{"0 ."}}
	copyRow := dnsservice.DnsRecordSet{Owner: name + ".", Type: dnsservice.DnsCopyType, Kind: dnsservice.DnsRecordKindCopy}
	with := func(row dnsservice.DnsRecordSet, change func(row *dnsservice.DnsRecordSet)) dnsservice.DnsRecordSet {
		changed := row.Clone()
		change(&changed)
		return changed
	}
	for _, item := range []struct {
		name   string
		rows   []dnsservice.DnsRecordSet
		passes bool
	}{
		{name: "both", rows: []dnsservice.DnsRecordSet{copyRow, nullMx}, passes: true},
		{name: "none"},
		{name: "no copy", rows: []dnsservice.DnsRecordSet{nullMx}},
		{name: "no null MX", rows: []dnsservice.DnsRecordSet{copyRow, copyRow}},
		{name: "one more", rows: []dnsservice.DnsRecordSet{nullMx, copyRow, with(nullMx, func(row *dnsservice.DnsRecordSet) { row.Type = dns.TypeTXT })}},
		{name: "a person's row", rows: []dnsservice.DnsRecordSet{copyRow, with(nullMx, func(row *dnsservice.DnsRecordSet) { row.Kind = dnsservice.DnsRecordKindUser })}},
		{name: "another host", rows: []dnsservice.DnsRecordSet{copyRow, with(nullMx, func(row *dnsservice.DnsRecordSet) { row.Rdata = []string{"10 mx.net1.example."} })}},
		{name: "under the label", rows: []dnsservice.DnsRecordSet{nullMx, with(copyRow, func(row *dnsservice.DnsRecordSet) { row.Owner = "a." + row.Owner })}},
	} {
		zone := &s10Zone{serial: 7, labelSets: item.rows, mxRcode: dns.RcodeSuccess, mxExchange: []string{"0 ."}}
		if err := s10NullMx(zone, 7, name); (err == nil) != item.passes {
			t.Errorf("%s: %v", item.name, err)
		}
	}
}

// The fleet's daily key passes raw at its own name for a day of the run's clock, and nowhere else.
func TestS10FleetKeyPassesAtItsOwnNameAlone(t *testing.T) {
	startTime := time.Date(2026, 1, 2, 23, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(startTime)
	var _ sidecar.Clock = clock
	clock.Advance(2 * time.Hour)
	for _, item := range []struct {
		name    string
		finding sidecartest.PrivacyFinding
		passes  bool
	}{
		{name: "the day it began", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260102", Form: "raw"}, passes: true},
		{name: "the day it is", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260103", Form: "raw"}, passes: true},
		{name: "a day before", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260101", Form: "raw"}},
		{name: "a day to come", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260104", Form: "raw"}},
		{name: "no day", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260230", Form: "raw"}},
		{name: "a longer name", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260102:x", Form: "raw"}},
		{name: "another key", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}tls:20260102", Form: "raw"}},
		{name: "another form", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260102", Form: "hex"}},
		{name: "inside a view", finding: sidecartest.PrivacyFinding{NeedleKind: "secret", Source: "redis {vhk}mx:20260102", Form: "raw", View: "gzip"}},
		{name: "a value of a person's", finding: sidecartest.PrivacyFinding{NeedleKind: "value", Source: "redis {vhk}mx:20260102", Form: "raw"}},
	} {
		key := &s10FleetKey{clock: clock, startTime: startTime, keys: map[string]bool{}}
		if passes := key.allowed(&item.finding); passes != item.passes || (len(key.keys) != 0) != item.passes {
			t.Errorf("%s: passes %v, names %v", item.name, passes, key.keys)
		}
	}
}
