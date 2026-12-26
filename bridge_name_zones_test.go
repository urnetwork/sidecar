//go:build !sidecar_http && !ios_extension

package sidecar

import "testing"

// A write that changes a row closes the channel taken before it, and one that changes nothing does not.
func TestNetworkLabelTableTellsOfAChange(t *testing.T) {
	table, err := OpenNetworkLabelTable(newTestDnsMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	row := NetworkLabelRow{Root: "users.example", NetworkId: NewId(), Label: "a7q2m9x4k1"}
	closed := func(changed <-chan struct{}) bool {
		select {
		case <-changed:
			return true
		default:
			return false
		}
	}
	changed := table.Changed()
	if closed(changed) {
		t.Fatal("a table nobody wrote changed")
	}
	if err := table.SetNetwork(row); err != nil {
		t.Fatal(err)
	}
	if !closed(changed) {
		t.Fatal("the first row told nobody")
	}
	changed = table.Changed()
	if err := table.SetNetwork(row); err != nil {
		t.Fatal(err)
	}
	if closed(changed) {
		t.Fatal("the same row changed the table")
	}
}

// Every label right under the network's zones is published once, under either name; the apex, an underscore owner, a
// wildcard, a deeper owner and another zone's owner are no client's name.
func TestBridgePublishedNamesAreTheLabelsUnderTheZones(t *testing.T) {
	zone := &DnsZone{Root: "users.example", Label: "acme", Alias: "team", RecordSets: []DnsZoneRecordSet{
		{Name: "acme.users.example.", Type: "A"}, {Name: "Blog.acme.users.example.", Type: "A"},
		{Name: "blog.acme.users.example", Type: "TXT"}, {Name: "shop.team.users.example", Type: "CNAME"},
		{Name: "_dmarc.acme.users.example", Type: "TXT"}, {Name: "*.acme.users.example", Type: "A"},
		{Name: "a.b.acme.users.example", Type: "A"}, {Name: "www.other.users.example", Type: "A"},
	}}
	got := bridgePublishedNames(zone, []string{"acme.users.example", "team.users.example"})
	if len(got) != 2 || got[0] != "blog" || got[1] != "shop" {
		t.Fatalf("published labels: %v", got)
	}
}
