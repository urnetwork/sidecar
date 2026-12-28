//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// Whose computer may serve, by the one rule (owner decision 1597): a member's own computer on every plan, and never a phone,
// a page, an enclave of another kind or a device that only reads. A person's cloud computer serves with their yes (1613).
func TestWhoServesAssistants(t *testing.T) {
	for _, test := range []struct {
		name    string
		facts   *AssistantServeFacts
		refusal AssistantServeRefusal
	}{
		{name: "a person's computer", facts: &AssistantServeFacts{Network: true, MemberDevice: true}, refusal: AssistantServes},
		{name: "nothing known", facts: nil, refusal: AssistantServeRefusedNetwork},
		{name: "no network", facts: &AssistantServeFacts{MemberDevice: true}, refusal: AssistantServeRefusedNetwork},
		{name: "a phone", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Phone: true}, refusal: AssistantServeRefusedPhone},
		{name: "a page", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Page: true}, refusal: AssistantServeRefusedPage},
		{name: "an enclave of another kind", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Enclave: true}, refusal: AssistantServeRefusedEnclave},
		{name: "a cloud computer", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Cloud: true, Granted: true, Internet: true}, refusal: AssistantServes},
		{name: "a cloud computer without a yes", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Cloud: true, Internet: true}, refusal: AssistantServeRefusedGrant},
		{name: "a cloud computer without internet access", facts: &AssistantServeFacts{Network: true, MemberDevice: true, Cloud: true, Granted: true}, refusal: AssistantServeRefusedInternet},
		{name: "a device that only reads", facts: &AssistantServeFacts{Network: true}, refusal: AssistantServeRefusedDevice},
	} {
		if refusal := test.facts.Refusal(); refusal != test.refusal {
			t.Errorf("%s: %q, not %q", test.name, refusal, test.refusal)
		}
	}
}

// Every computer of every network has an address of its own, which says nothing of either.
func TestAssistantHostIsOneComputers(t *testing.T) {
	network, device := NewId(), NewId()
	host := AssistantHost(network, device, "")
	if host != AssistantHost(network, device, "") || host == AssistantHost(NewId(), device, "") || host == AssistantHost(network, NewId(), "") {
		t.Fatalf("%s isn't one computer's", host)
	}
	if strings.Contains(host, device.String()[:8]) || 63 < len(host) {
		t.Errorf("%s names its device, or is no label", host)
	}
	if label, scope, ok := ParseAssistantHost(host); !ok || label != host || scope != "" {
		t.Errorf("%s reads as %q %q %t", host, label, scope, ok)
	}
	if label, scope, ok := ParseAssistantHost(host + ".design"); !ok || label != host || scope != "design" {
		t.Errorf("a scoped host reads as %q %q %t", label, scope, ok)
	}
	for _, other := range []string{"", "assistant-", "assistant-x", host + "a", strings.ToUpper(host), host + ".", host + ".a.b", host + "." + host, "programs-" + host} {
		if _, _, ok := ParseAssistantHost(other); ok {
			t.Errorf("%q is taken for an assistants' address", other)
		}
	}
	for name, is := range map[string]bool{"tls/443/" + host: true, "tls/443/" + host + ".design": true, "tls/8443/" + host: false, "tls/443/www": false, host: false} {
		if socketAssistantName(name) != is {
			t.Errorf("%s is taken wrong", name)
		}
	}
}

// The network's verified rows give the host to a member's own computer, and to it alone. A cloud computer has none
// before its person's yes (TestAclAssistantAddressEndsWithItsPersonsWord).
func TestAssistantEvidenceIsAMembersComputer(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, guest := net.sponsorVaultRunner(true)
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &AclGateSnapshot{Config: state, Acl: acl, Pin: state.Pin()}
	now := time.UnixMilli(state.TimeMs())
	served := 0
	for _, id := range state.SidecarIds() {
		evidence := snapshot.AssistantEvidence(state.NetworkId(), id, now)
		if evidence == nil {
			continue
		}
		served += 1
		if !evidence.Holds(AssistantHost(state.NetworkId(), id, "")) || evidence.Holds(AssistantHost(state.NetworkId(), NewId(), "")) || evidence.Holds("") {
			t.Errorf("%s holds another host than its own", id)
		}
		if snapshot.AssistantEvidence(NewId(), id, now) != nil {
			t.Errorf("%s has a host in another network", id)
		}
	}
	if served == 0 {
		t.Error("no computer of the member's may serve")
	}
	if snapshot.AssistantEvidence(state.NetworkId(), guest.sidecarId, now) != nil {
		t.Error("a cloud computer has an assistants' address")
	}
	if snapshot.AssistantEvidence(state.NetworkId(), NewId(), now) != nil {
		t.Error("a device that the network doesn't know has an assistants' address")
	}
	var none *AclGateSnapshot
	if none.AssistantEvidence(state.NetworkId(), guest.sidecarId, now) != nil {
		t.Error("no state gives an address")
	}
}
