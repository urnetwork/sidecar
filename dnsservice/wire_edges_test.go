package dnsservice_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/dnsservice"
)

// The wire's additions for owner decision 810 (wire.go's DnsLbInterface.Host and Failed) and the API's kept
// entry (api_edges.go): what N reads of N+1's, and N+1 of N's.

// An edge at N reads a feed answer from a block at N+1: each interface's host and failed marks are fields N
// ignores, and N+1 reads them whole (owner decision 810).
func TestAnOldEdgeReadsAFeedAnswerWithHostsAndMarks(t *testing.T) {
	edgeIpv6 := dnsservice.DnsProbeClass{Kind: dnsservice.DnsProbeKindEdge, Family: dnsservice.DnsProbeFamilyIpv6}
	answer := &dnsservice.DnsFeedAnswer{
		Format: dnsservice.DnsFormat,
		Root:   edgeTestRoot,
		Serial: 3,
		Interfaces: []dnsservice.DnsLbInterface{{
			Name: "lb-1", Ipv4: netip.MustParseAddr("192.0.2.1"), Ipv6: netip.MustParseAddr("2001:db8::1"),
			Host: "edge-a", Failed: []dnsservice.DnsProbeClass{edgeIpv6},
		}},
	}
	data, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	// N's interface holds no host and no marks
	var old struct {
		Format     int    `json:"format"`
		Root       string `json:"root"`
		Interfaces []struct {
			Name string     `json:"name"`
			Ipv4 netip.Addr `json:"ipv4"`
			Ipv6 netip.Addr `json:"ipv6"`
		} `json:"interfaces"`
	}
	if err := json.Unmarshal(data, &old); err != nil || len(old.Interfaces) != 1 || old.Interfaces[0].Name != "lb-1" || old.Interfaces[0].Ipv4 != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("N read %+v %v", old, err)
	}
	decoded, err := dnsservice.DecodeDnsFeedAnswer(data)
	if err != nil {
		t.Fatal(err)
	}
	lbInterface := decoded.Interfaces[0]
	if lbInterface.Host != "edge-a" || !lbInterface.FailedFor(edgeIpv6) || lbInterface.FailedFor(dnsservice.DnsProbeClass{Kind: dnsservice.DnsProbeKindEdge, Family: dnsservice.DnsProbeFamilyIpv4}) {
		t.Fatalf("N+1 read %+v", lbInterface)
	}
	// an answer from N, with neither, reads at N+1 as an interface on no host the inventory gives, failed by none
	plain, err := json.Marshal(&dnsservice.DnsFeedAnswer{Format: dnsservice.DnsFormat, Root: edgeTestRoot, Serial: 3, Interfaces: []dnsservice.DnsLbInterface{{Name: "lb-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := dnsservice.DecodeDnsFeedAnswer(plain); err != nil || decoded.Interfaces[0].Host != "" || len(decoded.Interfaces[0].Failed) != 0 {
		t.Fatalf("N's answer at N+1: %+v %v", decoded, err)
	}
}

// A kept entry reads back whole, an entry of a format this release does not read stops at it, and one naming
// no block is refused.
func TestDnsEdgeReportEntryReadsAndRefuses(t *testing.T) {
	entry := &dnsservice.DnsEdgeReport{
		Format: dnsservice.DnsFormat, Host: "edge-a", Block: "g1", Ns: []string{"ns1"}, ServedSerial: 1<<40 + 3, SignerUp: true,
		Verdicts:   []dnsservice.DnsProbeVerdict{{Name: "lb-1", Kind: dnsservice.DnsProbeKindRouter, Family: dnsservice.DnsProbeFamilyIpv4, Failed: true}},
		ReportTime: time.Date(2026, 11, 29, 12, 0, 0, 5, time.UTC),
	}
	data, err := dnsservice.EncodeDnsEdgeReport(entry)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := dnsservice.DecodeDnsEdgeReport(data)
	if err != nil || decoded.Key() != "edge-a/g1" || decoded.ServedSerial != entry.ServedSerial || !decoded.ReportTime.Equal(entry.ReportTime) || !slices.Equal(decoded.Verdicts, entry.Verdicts) {
		t.Fatalf("read %+v %v", decoded, err)
	}
	if _, err := dnsservice.DecodeDnsEdgeReport([]byte(strings.Replace(string(data), `"format":1`, `"format":2`, 1))); !errors.Is(err, dnsservice.ErrDnsFormatTooNew) {
		t.Errorf("format 2: %v", err)
	}
	for name, text := range map[string]string{
		"no block": strings.Replace(string(data), `"block":"g1"`, `"block":""`, 1),
		"a slash":  strings.Replace(string(data), `"host":"edge-a"`, `"host":"edge/a"`, 1),
		"not json": `{"format":1,`,
	} {
		if _, err := dnsservice.DecodeDnsEdgeReport([]byte(text)); !errors.Is(err, dnsservice.ErrDnsRowMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
