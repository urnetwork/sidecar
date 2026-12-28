//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// device as api keeps it, with the live keys that the log has for it.
func (self *testConfigNet) letInDevice(device testConfigDevice, keys ...*bridge.KeyRow) *LetInDevice {
	return &LetInDevice{
		NetworkId: self.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey(),
		Browser: self.log.State().browser(device.sidecarId), Keys: keys,
	}
}

// What device hands in by the log as it is now: that it stands, before all else, and whether it began the network, and the
// statements after that.
func (self *testConfigNet) handsIn(device testConfigDevice) (stands bool, began bool, statements []*sidecarLetInWire) {
	for i, letIn := range self.log.State().letInsBy(device.sidecarId) {
		if (i == 0) != letIn.wire.Stands {
			self.t.Fatal("a device says first that it stands, and once")
		}
		if i == 0 {
			stands, began = true, letIn.wire.Began
			continue
		}
		statements = append(statements, letIn.wire)
	}
	return
}

// Each device hands in that it stands, whom it let in and what the log took, and nothing else: the first alone says that it
// began the network, not one that recovery words let in. A device of a person's that the log took out hands in nothing.
func TestADeviceHandsInWhomTheLogSaysItLetIn(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("somebody")
	browser, lost := net.device("their browser", member), net.device("their lost phone", member)
	net.admitDevice(laptop, browser, configCapabilityBrowser)
	net.admitDevice(laptop, lost, 0)
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	now := time.UnixMilli(net.timeMs)
	stands, began, statements := net.handsIn(net.owner)
	if !stands || !began || len(statements) != 1 {
		t.Fatalf("the first device: stands %t, began %t, %d statements", stands, began, len(statements))
	}
	admission, err := net.letInDevice(net.owner).VerifyAdmission(statements[0].Signed, statements[0].Proposal, now)
	if err != nil || admission.SidecarId != laptop.sidecarId || admission.MemberId != member || admission.Browser || !admission.Invited || !bytes.Equal(admission.IdentityPublicKey, laptop.publicKey()) {
		t.Fatalf("whom the first device let in: %+v %v", admission, err)
	}
	stands, began, statements = net.handsIn(laptop)
	if !stands || began || len(statements) != 1 {
		t.Fatalf("the laptop: stands %t, began %t, %d statements", stands, began, len(statements))
	}
	if admission, err := net.letInDevice(laptop).VerifyAdmission(statements[0].Signed, nil, now); err != nil || admission.SidecarId != browser.sidecarId || admission.At == 0 || !admission.Browser || admission.Invited || admission.Limited || admission.Enclave {
		t.Errorf("the browser: %+v %v", admission, err)
	}
	if stands, began, statements := net.handsIn(browser); !stands || began || len(statements) != 0 {
		t.Errorf("the browser that was let in: stands %t, began %t, %d statements", stands, began, len(statements))
	}
	if stands, _, statements := net.handsIn(lost); stands || len(statements) != 0 {
		t.Errorf("a device that is out: stands %t, %d statements", stands, len(statements))
	}

	key, back := testConfigRecovery(member, "their words"), net.device("their new phone", member)
	net.mustPost(laptop, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	if verdict := net.postByRecovery(key, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(back, nil, false, 0, 0)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if stands, began, statements := net.handsIn(back); !stands || began || len(statements) != 0 {
		t.Errorf("a device that recovery words let in: stands %t, began %t, %d statements", stands, began, len(statements))
	}
}

// Where a team asks for two, each signer hands in what they signed once the second signed, and before it nobody does. The
// second's word counts only with the proposal that it is about.
func TestAProposalIsHandedInOnceTheTeamAgreed(t *testing.T) {
	team := newTestConfigTeam(t)
	tablet := team.device("admin b tablet", team.adminB.memberId)
	verdict, proposalId := team.propose(team.adminB, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(tablet, nil, false, 0, 0))
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	for _, device := range []testConfigDevice{team.adminB, team.adminC} {
		if _, _, statements := team.handsIn(device); len(statements) != 0 {
			t.Fatal("one signature of two was handed in")
		}
	}
	if verdict := team.cosign(team.adminC, proposalId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	now := time.UnixMilli(team.timeMs)
	for _, device := range []testConfigDevice{team.adminB, team.adminC} {
		_, _, statements := team.handsIn(device)
		if len(statements) != 1 {
			t.Fatalf("%d statements of a signer", len(statements))
		}
		admission, err := team.letInDevice(device).VerifyAdmission(statements[0].Signed, statements[0].Proposal, now)
		if err != nil || admission.SidecarId != tablet.sidecarId || admission.MemberId != tablet.memberId {
			t.Errorf("a signer's word: %+v %v", admission, err)
		}
	}
	_, _, cosigned := team.handsIn(team.adminC)
	other := testConfigMarshal(t, &protocol.AuthorityProposal{
		Header: team.header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement: testConfigMarshal(t, team.admission(team.device("a thief's", team.ownerMemberId), nil, false, 0, 0)),
	})
	for name, proposal := range map[string][]byte{
		"none":    nil,
		"another": testConfigMarshal(t, &bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL), Body: other, SignerId: team.adminB.sidecarId.Bytes()}),
	} {
		if admission, err := team.letInDevice(team.adminC).VerifyAdmission(cosigned[0].Signed, proposal, now); !errors.Is(err, ErrLetInInvalid) {
			t.Errorf("a cosign with %s: %+v %v", name, admission, err)
		}
	}
}

// Who removes a device as compromised hands in what the log parked by it: each that it let in since, and what those let in,
// and not what it let in before, which is named as standing on. Who lifts a park hands that in, signed later than the
// removal. A removal as lost says nothing of others.
func TestWhatACompromiseParksIsHandedIn(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("somebody")
	phone, tablet, watch := net.device("their phone", member), net.device("their tablet", member), net.device("their watch", member)
	net.admitDevice(laptop, phone, 0)
	sinceN := net.n + 1
	net.admitDevice(laptop, tablet, configCapabilityBrowser)
	net.admitDevice(tablet, watch, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(laptop, sinceN))
	now := time.UnixMilli(net.timeMs)

	// what the owner's device hands in of parks and lifts, after that it stands
	last := func(count int) *sidecarLetInWire {
		t.Helper()
		letIns := net.log.State().letInsBy(net.owner.sidecarId)
		if len(letIns) != 1+count {
			t.Fatalf("%d statements, want %d", len(letIns)-1, count)
		}
		return letIns[len(letIns)-1].wire
	}
	names := func(cascade *LetInCascade) (parks []Id, stands []Id) {
		for _, parked := range cascade.Parks {
			if parked.Browser != (parked.SidecarId == tablet.sidecarId) {
				t.Errorf("%s a browser: %t", parked.SidecarId, parked.Browser)
			}
			parks = append(parks, parked.SidecarId)
		}
		return parks, cascade.Stands
	}
	sorted := func(sidecarIds ...Id) []Id {
		slices.SortFunc(sidecarIds, Id.Cmp)
		return sidecarIds
	}
	removal := last(1)
	parks, stands := names(removal.Cascade)
	if !slices.Equal(parks, sorted(tablet.sidecarId, watch.sidecarId)) || !slices.Equal(stands, []Id{phone.sidecarId}) {
		t.Fatalf("parked %v, standing on %v", parks, stands)
	}
	compromisedId, at, err := net.letInDevice(net.owner).VerifyCompromise(removal.Signed, nil, now)
	if err != nil || compromisedId != laptop.sidecarId || at == 0 {
		t.Fatalf("the removal: %s at %d, %v", compromisedId, at, err)
	}
	if letIns := net.log.State().letInsBy(tablet.sidecarId); letIns != nil {
		t.Errorf("a parked device hands in %d", len(letIns))
	}
	if admission, err := net.letInDevice(net.owner).VerifyAdmission(removal.Signed, nil, now); !errors.Is(err, ErrLetInInvalid) {
		t.Errorf("the removal as an admission: %+v %v", admission, err)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: tablet.sidecarId.Bytes()})
	lift := last(2)
	admission, err := net.letInDevice(net.owner).VerifyAdmission(lift.Signed, nil, now)
	if err != nil || !admission.Confirms || admission.OwnPerson || admission.SidecarId != tablet.sidecarId || admission.At <= at {
		t.Fatalf("the lift: %+v %v, after a removal at %d", admission, err, at)
	}
	again := net.log.State().letInsBy(net.owner.sidecarId)
	parks, stands = names(again[len(again)-2].wire.Cascade)
	if !slices.Equal(parks, []Id{watch.sidecarId}) || !slices.Equal(stands, sorted(phone.sidecarId, tablet.sidecarId)) {
		t.Errorf("after the lift: parked %v, standing on %v", parks, stands)
	}
	if letIns := net.log.State().letInsBy(tablet.sidecarId); len(letIns) == 0 || letIns[0].id == "stands" {
		t.Error("a device whose park was lifted doesn't say again that it stands")
	}

	net.mustPost(phone, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(watch))
	letIns := net.log.State().letInsBy(phone.sidecarId)
	admission, err = net.letInDevice(phone).VerifyAdmission(letIns[len(letIns)-1].wire.Signed, nil, now)
	if err != nil || !admission.Confirms || !admission.OwnPerson || admission.SidecarId != watch.sidecarId || admission.At <= at {
		t.Errorf("their own lift: %+v %v", admission, err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(watch, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	last(2)

	for name, signed := range map[string][]byte{
		"as lost":        net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)),
		"of itself":      net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(net.owner, sinceN)),
		"by another":     net.sign(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(laptop, sinceN)),
		"an admission":   net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(watch, nil, false, 0, 0)),
		"at no position": net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{Header: &bridge.StatementHeader{NetworkId: net.networkId.Bytes(), Nonce: make([]byte, 16), NotAfterMs: net.timeMs + testConfigHourMs}, SidecarId: laptop.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, SinceN: sinceN}),
	} {
		if sidecarId, at, err := net.letInDevice(net.owner).VerifyCompromise(signed, nil, now); !errors.Is(err, ErrLetInInvalid) {
			t.Errorf("a removal %s: %s at %d, %v", name, sidecarId, at, err)
		}
	}
}

// Only its own signer's word counts, for this network, and about another device of a person's: a thief who has somebody's
// sign-in and a new device has none of it.
func TestNobodyElsesWordLetsADeviceIn(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("somebody")
	thief := net.device("a thief's", member)
	now := time.UnixMilli(net.timeMs)
	signed := func(signer testConfigDevice, body *protocol.SidecarAdmit) []byte {
		return net.sign(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, body)
	}
	good := net.admission(thief, nil, false, 0, 0)
	forged := laptop
	forged.key = thief.key
	elsewhere, headed := net.admission(thief, nil, false, 0, 0), net.admission(thief, nil, false, 0, 0)
	elsewhere.NetworkId = testConfigId("another network").Bytes()
	headed.Header.NetworkId = testConfigId("another network").Bytes()
	for _, test := range []struct {
		name      string
		statement []byte
		want      error
	}{
		{name: "the laptop's", statement: signed(laptop, good), want: nil},
		{name: "the thief's own", statement: signed(thief, good), want: ErrLetInInvalid},
		{name: "the thief's in the laptop's name", statement: signed(forged, good), want: ErrLetInInvalid},
		{name: "for another network", statement: signed(laptop, elsewhere), want: ErrLetInInvalid},
		{name: "headed for another network", statement: signed(laptop, headed), want: ErrLetInInvalid},
		{name: "a server's", statement: signed(laptop, net.admission(thief, []Id{testConfigId("a tag")}, false, 0, 0)), want: ErrLetInInvalid},
		{name: "an agent's", statement: signed(laptop, net.admission(thief, nil, true, net.timeMs+testConfigHourMs, 0)), want: ErrLetInInvalid},
		{name: "its own", statement: signed(laptop, net.admission(laptop, nil, false, 0, 0)), want: ErrLetInInvalid},
		{name: "a removal", statement: net.sign(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(thief, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)), want: ErrLetInInvalid},
		{name: "no statement", statement: []byte("synthetic"), want: ErrLetInInvalid},
	} {
		if admission, err := net.letInDevice(laptop).VerifyAdmission(test.statement, nil, now); !errors.Is(err, test.want) || (err == nil) != (test.want == nil) {
			t.Errorf("%s: %+v %v, want %v", test.name, admission, err, test.want)
		}
	}
}

// A device that has a presence key confirms with it whatever counts at api, a browser always and only where ur.io's key
// origin asked, and a new key only by the one before. A key that ran out confirms nothing.
func TestALetInDeviceConfirmsWithItsOwnKey(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("somebody")
	browser, laptop := net.device("the owner's browser", net.ownerMemberId), net.device("the owner's laptop", net.ownerMemberId)
	net.admitDevice(net.owner, browser, configCapabilityBrowser)
	net.admitDevice(net.owner, laptop, 0)
	now := time.UnixMilli(net.timeMs)
	act := func(at *LetInDevice, device testConfigDevice, key *testPresenceKey, assertion *testPresenceAssertion) error {
		statement := net.memberAct(device, member, nil)
		if key != nil {
			key.countersign(t, assertion, device.sidecarId.Bytes(), []*testPresenceActStatement{statement})
		}
		_, err := at.VerifyMemberAct(testConfigMarshal(t, statement.signed), net.memberActExpected(device, member))
		return err
	}
	for _, device := range []testConfigDevice{browser, laptop} {
		isBrowser := device.sidecarId == browser.sidecarId
		at := net.letInDevice(device)
		if err := act(at, device, nil, nil); (err == nil) == isBrowser || err != nil && !errors.Is(err, ErrMemberActPresence) {
			t.Errorf("with no key, in a browser %t: %v", isBrowser, err)
		}
		first, second := newTestPresenceKey(t, "first "+device.sidecarId.String(), bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256), newTestPresenceKey(t, "second "+device.sidecarId.String(), bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		net.registerPresenceKey(device, first)
		net.registerPresenceKey(device, second)
		_, _, statements := net.handsIn(device)
		if len(statements) != 2 {
			t.Fatalf("%d statements of two keys", len(statements))
		}
		if isBrowser {
			page := net.presenceRegisterBodyAsked(testGoodPresenceAssertion(), device.memberId, first, first, net.timeMs+testConfigHourMs, nil)
			if _, _, err := at.VerifyKey(net.signRaw(device, bridge.SignedType_SIGNED_KEY_REGISTER, page), now); !errors.Is(err, ErrLetInInvalid) {
				t.Errorf("a passkey that the page itself made: %v", err)
			}
		}
		registered, _, err := at.VerifyKey(statements[0].Signed, now)
		if err != nil || !bytes.Equal(registered.GetKeyId(), first.keyId) || !bytes.Equal(registered.GetPublicKey(), first.publicKey) {
			t.Fatalf("the first key: %v %v", registered, err)
		}
		stranger := net.letInDevice(device, newTestPresenceKey(t, "a stranger's", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256).row())
		stranger.Keys[0].NotAfter = registered.GetNotAfter()
		if _, _, err := stranger.VerifyKey(statements[1].Signed, now); !errors.Is(err, ErrLetInPresence) {
			t.Errorf("a second key that no known one confirms: %v", err)
		}
		at.Keys = append(at.Keys, registered)
		if registered, _, err := at.VerifyKey(statements[1].Signed, now); err != nil || !bytes.Equal(registered.GetKeyId(), second.keyId) {
			t.Errorf("the second key: %v %v", registered, err)
		}

		if err := act(at, device, first, testKeyOriginAssertion()); err != nil {
			t.Errorf("its own key, in a browser %t: %v", isBrowser, err)
		}
		if err := act(at, device, first, testGoodPresenceAssertion()); (err == nil) == isBrowser {
			t.Errorf("asked for by the page, in a browser %t: %v", isBrowser, err)
		}
		if err := act(at, device, nil, nil); !errors.Is(err, ErrMemberActPresence) {
			t.Errorf("no confirmation, in a browser %t: %v", isBrowser, err)
		}
		if err := act(at, device, second, testKeyOriginAssertion()); !errors.Is(err, ErrMemberActPresence) {
			t.Errorf("a key that api doesn't have, in a browser %t: %v", isBrowser, err)
		}
		if other := net.letInDevice(net.owner); act(other, device, first, testKeyOriginAssertion()) == nil {
			t.Error("another device's statement counted")
		}

		revoke := testConfigActStatement(t, net.sign(device, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: first.keyId}))
		if _, _, err := at.VerifyKey(testConfigMarshal(t, revoke.signed), now); !errors.Is(err, ErrLetInPresence) {
			t.Errorf("a key's end that nobody confirmed: %v", err)
		}
		first.countersign(t, testKeyOriginAssertion(), device.sidecarId.Bytes(), []*testPresenceActStatement{revoke})
		if _, revokedKeyId, err := at.VerifyKey(testConfigMarshal(t, revoke.signed), now); err != nil || !bytes.Equal(revokedKeyId, first.keyId) {
			t.Errorf("a key's end: %x %v", revokedKeyId, err)
		}
		at.Keys[0].NotAfter = now.UnixMilli()
		if err := act(at, device, first, testKeyOriginAssertion()); isBrowser && !errors.Is(err, ErrMemberActPresence) {
			t.Errorf("a passkey that ran out: %v", err)
		}
	}
}

// A device hands in its own person's agents' enclave too, with its end, and neither another's nor the network's indexer
// enclave (QD-1984).
func TestADeviceHandsInItsPersonsEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	runner, indexer := net.incarnation("a runner"), net.incarnation("an indexer")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(runner, net.member, testConfigId("their enclave")))
	statements := func() [][]byte {
		_, _, handed := net.handsIn(net.sponsorDevice)
		signed := [][]byte{}
		for _, statement := range handed {
			signed = append(signed, statement.Signed)
		}
		return signed
	}()
	if len(statements) != 1 {
		t.Fatalf("%d statements", len(statements))
	}
	row, now := net.log.State().SidecarRow(runner.sidecarId), time.UnixMilli(net.timeMs)
	device := net.letInDevice(net.sponsorDevice)
	admission, err := device.VerifyAdmission(statements[0], nil, now)
	if err != nil || !admission.Enclave || admission.SidecarId != runner.sidecarId || admission.MemberId != net.member ||
		admission.NotAfter.UnixMilli() != row.GetNotAfter() || !bytes.Equal(admission.IdentityPublicKey, runner.publicKey()) {
		t.Fatalf("the enclave: %+v, %v", admission, err)
	}
	if _, err := device.VerifyAdmission(statements[0], nil, time.UnixMilli(row.GetNotAfter())); !errors.Is(err, ErrLetInInvalid) {
		t.Errorf("an enclave at its end: %v", err)
	}
	if _, err := net.letInDevice(net.owner).VerifyAdmission(statements[0], nil, now); !errors.Is(err, ErrLetInInvalid) {
		t.Errorf("the enclave by another device's word: %v", err)
	}
	other := net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("their indexer")))
	if _, err := net.letInDevice(net.owner).VerifyAdmission(other, nil, now); !errors.Is(err, ErrLetInInvalid) {
		t.Errorf("the network's indexer enclave: %v", err)
	}
}
