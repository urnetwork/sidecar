package dnsservice_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
)

type testMailPolicyGate struct {
	*fakeKeyRecordGate
	network sidecar.Id
}

func (self *testMailPolicyGate) MayReceiveMailPolicy(networkId sidecar.Id, sidecarId sidecar.Id, now time.Time) bool {
	return self.network == networkId && self.MayReceive(networkId, sidecarId, "", now) == dnsservice.DnsGateAllowed
}

// MAILDNS-16. Only the admitted unscoped receiver gets policy metadata. The administrator's ordinary
// name grant and the public network TXT cannot confer it.
func TestDnsZoneReceiverMailPolicy(t *testing.T) {
	network := sidecar.NewId()
	receiver, other := connect.NewId(), connect.NewId()
	zone := &sidecar.DnsZone{NetworkId: network, Root: edgeTestRoot, Label: "label0001", Version: 9}
	apex := zone.Apex()
	host := "mta-sts.customer.example"
	zone.RecordSets = []sidecar.DnsZoneRecordSet{
		{Name: "_mta-sts." + apex, Type: "TXT", Kind: "system", Values: []string{`"v=STSv1; id=20261219000001"`}},
		{Name: apex, Type: "TXT", Kind: "system", Values: []string{`"v=spf1 -all"`}},
	}
	zone.CustomHosts = []sidecar.DnsCustomHost{
		{Host: host, Owner: "mta-sts." + apex, State: sidecar.DnsCustomHostStateActive, CaaMode: sidecar.DnsCustomHostModeWeak, Ready: true,
			PendingInterfaces: []string{"hidden"}, MailPolicy: &sidecar.DnsMailPolicy{Id: "20261219000001", Mx: []string{"mx." + strings.TrimSuffix(apex, ".")}}},
		{Host: "blog.customer.example", Owner: "blog." + apex},
	}
	grant := &fakeKeyRecordGate{allowed: []sidecar.Id{sidecar.Id(receiver)}}
	visibility := &fakeRecordGate{}
	api := newTestApi(t, func(deps *dnsservice.DnsApiDeps) {
		deps.Records = &fakeRecordStore{zone: zone}
		deps.RecordGate = visibility
		deps.KeyRecordGate = &testMailPolicyGate{fakeKeyRecordGate: grant, network: network}
	})
	if err := api.host.Gates.Set("sidecar:\n  dns: {enabled: true, writes: true}\n"); err != nil {
		t.Fatal(err)
	}
	read := func(id connect.Id, owner sidecar.Id) *sidecar.DnsZone {
		t.Helper()
		token := api.host.Authenticator.Issue(&sidecar.Principal{NetworkId: connect.Id(owner), ClientId: connect.NewId(), SidecarId: &id, Audience: dnsservice.DnsServiceTokenAudience, ExpiresAt: api.clock.Now().Add(time.Hour)})
		request := api.request(http.MethodGet, sidecar.DnsZonePath, "", "")
		request.Header.Set("Authorization", "Bearer "+token)
		reply := api.serve(request)
		if reply.Code != http.StatusOK {
			t.Fatalf("status %d", reply.Code)
		}
		got := &sidecar.DnsZone{}
		if err := json.Unmarshal(reply.Body.Bytes(), got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	first := read(receiver, network)
	if len(first.CustomHosts) != 1 || first.CustomHosts[0].Host != host || first.CustomHosts[0].MailPolicy == nil || first.CustomHosts[0].PendingInterfaces != nil ||
		len(first.RecordSets) != 1 || first.RecordSets[0].Name != "_mta-sts."+apex || len(first.MailPolicies(api.clock.Now(), nil)) != 1 {
		t.Fatalf("receiver view %+v", first)
	}
	if denied := read(other, network); len(denied.CustomHosts) != 0 || len(denied.RecordSets) != 0 {
		t.Fatal("unrelated device saw a policy")
	}
	if crossed := read(receiver, sidecar.NewId()); len(crossed.CustomHosts) != 0 || len(crossed.RecordSets) != 0 {
		t.Fatal("cross-network disclosure")
	}
	visibility.viewHosts = []string{"@", "blog", "mta-sts"}
	admin := read(other, network)
	if len(admin.CustomHosts) != 1 || admin.CustomHosts[0].Host != "blog.customer.example" || admin.CustomHosts[0].MailPolicy != nil {
		t.Fatal("ordinary grants disclosed the system mapping")
	}
	if both := read(receiver, network); len(both.RecordSets) != 2 || len(both.CustomHosts) != 2 {
		t.Fatal("duplicate or missing rows with both roles")
	}
	grant.allowed = nil
	if lost := read(receiver, network); len(lost.CustomHosts) != 1 || lost.CustomHosts[0].MailPolicy != nil {
		t.Fatal("former receiver retained policy access")
	}
	if zone.CustomHosts[0].PendingInterfaces[0] != "hidden" {
		t.Fatal("projection modified the stored snapshot")
	}
}
