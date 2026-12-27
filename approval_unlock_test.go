//go:build !ios_extension && !sidecar_http && !js

// Owner decision 1151's format and policy: what a decision on channel unlock is, and that the network's document says
// whether one counts, read by the computer that asks, a server and a reader.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Version 5 on channel 6 alone and channel 6 at version 5 alone: an approval of one use, with a selection where the
// action has events, and never a denial, evidence, a basis or an automatic field.
func TestDecisionVersion5ChannelUnlockOnly(t *testing.T) {
	request := testComputeCalendarRequest(t)
	for name, c := range map[string]struct {
		change func(decision *protocol.ApprovalDecision)
		ok     bool
	}{
		"as built":               {change: func(decision *protocol.ApprovalDecision) {}, ok: true},
		"selecting every event":  {change: func(decision *protocol.ApprovalDecision) { decision.Selected = []uint32{0, 1} }, ok: true},
		"channel 6 at version 1": {change: func(decision *protocol.ApprovalDecision) { decision.Version = 1 }},
		"channel 6 at version 2": {change: func(decision *protocol.ApprovalDecision) { decision.Version, decision.Selected = 2, []uint32{0} }},
		"version 5 on device": {change: func(decision *protocol.ApprovalDecision) {
			decision.Channel = uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
		}},
		"version 5 on presence": {change: func(decision *protocol.ApprovalDecision) {
			decision.Channel = uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)
		}},
		"a denial":       {change: func(decision *protocol.ApprovalDecision) { decision.Decision, decision.Uses = 2, 0 }},
		"two uses":       {change: func(decision *protocol.ApprovalDecision) { decision.Uses = 2 }},
		"no use":         {change: func(decision *protocol.ApprovalDecision) { decision.Uses = 0 }},
		"evidence":       {change: func(decision *protocol.ApprovalDecision) { decision.EvidenceSha256 = bytes.Repeat([]byte{1}, 32) }},
		"auto":           {change: func(decision *protocol.ApprovalDecision) { decision.Auto = true }},
		"a basis":        {change: func(decision *protocol.ApprovalDecision) { decision.Basis = &protocol.StandingBasis{} }},
		"events in twos": {change: func(decision *protocol.ApprovalDecision) { decision.Selected = []uint32{1, 1} }},
	} {
		decision := testRecordDecisionBody(request, ApprovalChannelUnlock)
		c.change(decision)
		_, err := ParseSignedApprovalDecision(testRecordSignDecision(t, decision))
		if (err == nil) != c.ok || (!c.ok && !errors.Is(err, ErrRecordStoredInvalid)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The document says whether an unlock counts: one that names no list takes it, one that names a list takes it only by
// its name, and a requests rule's own list goes before the document's. The rows of a document that names no list stay
// what they were, so they can't tell it from one that names the other three; the computer that asks reads the document.
func TestCompileAclTellsWhetherAnUnlockCounts(t *testing.T) {
	device := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
	presence := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)
	harness := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS)
	unlock := uint32(ApprovalChannelUnlock)
	for _, document := range []struct {
		source string
		rows   []uint32
		admits bool
	}{
		{source: "", rows: []uint32{device, presence, harness}, admits: true},
		{source: `{}`, rows: []uint32{device, presence, harness}, admits: true},
		{source: `{"evidenceDefault": ["device", "presence", "harness"]}`, rows: []uint32{device, presence, harness}},
		{source: `{"evidenceDefault": ["device"]}`, rows: []uint32{device}},
		{source: `{"evidenceDefault": ["unlock", "device"]}`, rows: []uint32{device, unlock}, admits: true},
		{source: `{"evidenceDefault": ["unlock"]}`, rows: []uint32{unlock}, admits: true},
		{source: `{"evidenceDefault": ["device", "presence", "harness", "unlock"]}`, rows: []uint32{device, presence, harness, unlock}, admits: true},
	} {
		local, rows := testAutoMustLocal(t, document.source, 0)
		if got := rows.GetEvidenceDefault(); !slices.Equal(got, document.rows) {
			t.Errorf("%s: rows of %v, want %v", document.source, got, document.rows)
		}
		if admits := local.EvidenceAdmitsUnlock(nil); admits != document.admits {
			t.Errorf("%s: takes an unlock %t", document.source, admits)
		}
		if local.EvidenceAdmitsUnlock(testConfigId("no rule").Bytes()) {
			t.Errorf("%s: a rule it does not hold takes an unlock", document.source)
		}
	}
	const rule = `"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "approver": ["autogroup:self"]`
	for source, admits := range map[string]bool{
		`{` + rule + `}]}`: true,
		`{"evidenceDefault": ["device"], ` + rule + `}]}`:                         false,
		`{"evidenceDefault": ["device"], ` + rule + `, "evidence": ["unlock"]}]}`: true,
		`{` + rule + `, "evidence": ["device", "presence", "harness"]}]}`:         false,
	} {
		local, _ := testAutoMustLocal(t, source, 0)
		if got := local.EvidenceAdmitsUnlock(testAutoRequestId(t, source, local, 0).Bytes()); got != admits {
			t.Errorf("%s: the rule takes an unlock %t", source, got)
		}
	}
	if (*AclLocalPolicy)(nil).EvidenceAdmitsUnlock(nil) {
		t.Error("a policy this device has not compiled takes an unlock")
	}
}

// One decision by an unlock at the computer that asks and at a server: refused at both where the document leaves unlock
// out, taken at both where it names it or names no list, and the one case they differ in: a document that names the
// other three, which the server's rows can't tell from none, is refused by the computer that asks.
func TestSpendUnlockFollowsTheDocument(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	compiling := net.compilingReader(testConfigHead(t, net.testConfigNet))
	compiling.log.settings.AclSpendCheck = NewSpendCheck(nil)
	fields := &SpendGateFields{Kind: SidecarActionDnsSet, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.16", DnsTtl: 300}
	action := testSpendDnsAction(t, "192.0.2.16")
	check := func(name string, local *AclLocalPolicy, atComputer SpendRefusalCode, atServer SpendRefusalCode) {
		t.Helper()
		body := testSpendDecisionBody(action, NewId(), net.member, ApprovalChannelUnlock, net.laptop.sidecarId, net.log.State().Pin(), net.timeMs+testConfigHourMs)
		decision := testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, body))
		input := net.input(action, net.laptop.sidecarId)
		states, err := NewConfigApprovalStates(net.log.State(), false, local)
		if err != nil {
			t.Fatal(err)
		}
		testSpendExpect(t, name+": the computer that asks", Spendable(decision, input, states, nil), atComputer)
		if admits := states.EvidenceAdmitsUnlock(action); admits != (atComputer == "") {
			t.Errorf("%s: the computer that asks reads %t", name, admits)
		}
		server, err := NewConfigSpendState(net.gateState(), false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = SpendableAtGate([]*StoredApprovalDecision{decision}, input, fields, server)
		testSpendExpect(t, name+": the server", err, atServer)
	}
	check("no document", nil, "", "")
	for _, document := range []struct {
		source     string
		atComputer SpendRefusalCode
		atServer   SpendRefusalCode
	}{
		{source: `{}`},
		{source: `{"evidenceDefault": ["device"]}`, atComputer: SpendRefusalEvidence, atServer: SpendRefusalEvidence},
		{source: `{"evidenceDefault": ["device", "unlock"]}`},
		{source: `{"evidenceDefault": ["device", "presence", "harness"]}`, atComputer: SpendRefusalEvidence},
		// the admins' switch, which no row carries
		{source: `{"evidenceUnlock": false}`, atComputer: SpendRefusalEvidence},
		{source: `{"evidenceDefault": ["device", "unlock"], "evidenceUnlock": false}`, atComputer: SpendRefusalEvidence},
	} {
		net.foldDocument(compiling, document.source)
		local, _ := testAutoMustLocal(t, document.source, 0)
		check(document.source, local, document.atComputer, document.atServer)
	}
	// the document this computer has not compiled yet decides nothing
	check("a document not read yet", nil, SpendRefusalEvidence, "")
	if states, err := NewConfigApprovalStates(net.log.State(), false, nil); err != nil || states.EvidenceAdmitsUnlock(nil) {
		t.Errorf("no action: %v", err)
	}
}
