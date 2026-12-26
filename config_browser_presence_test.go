//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a browser signs for its member counts with a touch that the key origin asked for, beside its own words, and with
// no other: a script on ur.io's page can have a person touch their passkey under words of its own.
func TestABrowsersCountersignatureCountsFromTheKeyOriginAlone(t *testing.T) {
	net, laptop, browser := newTestBrowserNet(t)
	for _, device := range []testConfigDevice{browser, laptop} {
		isBrowser := device.sidecarId == browser.sidecarId
		key := newTestPresenceKey(t, device.sidecarId.String(), bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		net.registerPresenceKey(device, key)
		for _, place := range testAskedPlaces() {
			want := place.countersigns
			if isBrowser {
				want = place.inBrowser
			}
			lost := net.device("lost "+device.sidecarId.String()+place.name, device.memberId)
			admit := net.sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(lost, nil, false, 0, 0))
			act := []*testPresenceActStatement{testConfigActStatement(t, admit)}
			key.countersign(t, place.assertion, device.sidecarId.Bytes(), act)
			verdict := net.pushSigned(act[0].signed)
			if verdict.Accepted() != want || !want && !errors.Is(verdict.Refusal, ErrConfigPresence) {
				t.Errorf("a device let in with a touch at %s, in a browser %t: %v", place.name, isBrowser, verdict.Refusal)
			}
			if !verdict.Accepted() {
				continue
			}
			act = []*testPresenceActStatement{testConfigActStatement(t, net.sign(device, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)))}
			key.countersign(t, place.assertion, device.sidecarId.Bytes(), act)
			if verdict := net.pushSigned(act[0].signed); !verdict.Accepted() {
				t.Errorf("a device removed with a touch at %s, in a browser %t: %v", place.name, isBrowser, verdict.Refusal)
			}
		}
	}
	net.everyReaderAgrees()
	spend, err := NewConfigSpendState(net.log.State(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !spend.Browser(browser.sidecarId) || spend.Browser(laptop.sidecarId) || spend.Browser(testConfigId("nobody")) {
		t.Error("the spend check doesn't know the browser")
	}
}

// An approval that a browser gives with its passkey is spent only where the key origin asked for it.
func TestABrowsersApprovalIsSpentFromTheKeyOriginAlone(t *testing.T) {
	world := newTestSpendWorld(t)
	phone := testConfigDevice{sidecarId: world.phone, key: world.keys[world.phone]}
	for _, isBrowser := range []bool{true, false} {
		state := world.state()
		if isBrowser {
			state.browsers = []Id{world.phone}
		}
		for _, place := range testAskedPlaces() {
			want := place.countersigns
			if isBrowser {
				want = place.inBrowser
			}
			decision := testSpendParse(t, testSpendSignedByPresenceAsked(t, place.assertion, phone, world.presence,
				world.body(world.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)))
			_, refusal := spendDecisionSignerAt(decision, state, nil)
			if (refusal == nil) != want || refusal != nil && refusal.Code != SpendRefusalSignature {
				t.Errorf("an approval touched at %s, in a browser %t: %v", place.name, isBrowser, refusal)
			}
		}
	}
}

// A passkey that the member's phone registered and that their browser has too, as one that syncs: beside what the browser
// signs it counts from the key origin alone, and beside what the phone signs as before. The log takes from a browser no key
// that another device registered, wherever it was touched.
func TestAPhonesPasskeyInABrowserCountsFromTheKeyOriginAlone(t *testing.T) {
	net := newTestSpendNet(t)
	browser := net.device("spend member browser", net.member)
	net.admitDevice(net.laptop, browser, configCapabilityBrowser)
	synced := newTestPresenceKey(t, "synced", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	net.registerPresenceKey(net.phone, synced)
	net.registerPresenceKey(browser, newTestPresenceKey(t, "the browser's own", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256))

	action := testSpendDnsAction(t, "192.0.2.16")
	state, input := net.spendState(false), net.input(action, net.laptop.sidecarId)
	body := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, net.laptop.sidecarId,
		net.log.State().Pin(), net.timeMs+testConfigHourMs)
	for _, place := range testAskedPlaces() {
		for _, c := range []struct {
			name   string
			device testConfigDevice
			counts bool
		}{{name: "in the browser", device: browser, counts: place.inBrowser}, {name: "on the phone", device: net.phone, counts: place.countersigns}} {
			want := SpendRefusalSignature
			if c.counts {
				want = ""
			}
			signed := testSpendSignedByPresenceAsked(t, place.assertion, c.device, synced, body)
			testSpendExpect(t, c.name+" at "+place.name, Spendable(testSpendParse(t, signed), input, state, nil), want)
		}
	}
	for _, place := range testAskedPlaces() {
		admit := net.sign(browser, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("next "+place.name, net.member), nil, false, 0, 0))
		act := []*testPresenceActStatement{testConfigActStatement(t, admit)}
		synced.countersign(t, place.assertion, browser.sidecarId.Bytes(), act)
		if verdict := net.pushSigned(act[0].signed); !errors.Is(verdict.Refusal, ErrConfigPresence) {
			t.Errorf("the log takes the phone's key from the browser at %s: %v", place.name, verdict.Refusal)
		}
	}
}

// A device signs nothing that the log would refuse: its own check holds a browser to the key origin before it posts.
func TestABrowserSignsNothingTouchedOnUrIosPage(t *testing.T) {
	for _, isBrowser := range []bool{true, false} {
		world := newTestApproverWorld(t)
		identity := world.sidecar.currentIdentity()
		key := newTestPresenceKey(t, "own", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		row := key.row()
		row.MemberId, row.Signer, row.NotAfter = world.memberId.Bytes(), identity.SidecarId.Bytes(), world.sidecar.clock.Now().Add(time.Hour).UnixMilli()
		world.authority.stateLock.Lock()
		if isBrowser {
			world.authority.sidecars[identity.SidecarId].Row.Capabilities = configCapabilityBrowser
		}
		world.authority.liveKeys = append(world.authority.liveKeys, row)
		world.authority.stateLock.Unlock()
		for _, place := range testAskedPlaces() {
			want := place.countersigns
			if isBrowser {
				want = place.inBrowser
			}
			_, err := world.sidecar.signPresenceCountersigned(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, []byte("a decision"),
				func(message []byte) (*bridge.WebAuthnEvidence, error) {
					evidence, signature := key.assert(t, place.assertion, message)
					evidence.KeyId, evidence.Signature = key.keyId, signature
					return evidence, nil
				}, func([]byte) *bridge.KeyRow { return row }, nil)
			if (err == nil) != want || err != nil && !errors.Is(err, ErrSidecarActPresence) {
				t.Errorf("a touch at %s, in a browser %t: %v", place.name, isBrowser, err)
			}
		}
	}
}
