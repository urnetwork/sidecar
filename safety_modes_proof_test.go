//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member with a phone and a browser whose passkey the network knows, as another of their devices reads the settings.
type testApprovalProofWorld struct {
	*testMemberConfigWorld
	t       *testing.T
	browser Id
	passkey *testPresenceKey
	now     time.Time
}

func newTestApprovalProofWorld(t *testing.T, person *Sidecar) *testApprovalProofWorld {
	t.Helper()
	world := &testApprovalProofWorld{
		testMemberConfigWorld: newTestMemberConfigWorldOf(t, person), t: t, browser: testConfigId("harness browser"),
		passkey: newTestPresenceKey(t, "approvals passkey", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256),
		now:     time.Date(2026, time.December, 26, 9, 0, 0, 0, time.UTC),
	}
	world.vault.now = world.now
	authority := world.authority
	authority.networkId = testConfigId("harness network")
	authority.members[world.browser], authority.consented[world.browser], authority.approvalCapable[world.browser] = world.member, true, true
	authority.browsers = map[Id]bool{world.browser: true}
	authority.presenceKeys = []*bridge.KeyRow{world.keyRow(world.passkey, world.browser, world.member)}
	return world
}

// The key as device registered it for memberId.
func (self *testApprovalProofWorld) keyRow(key *testPresenceKey, device Id, memberId Id) *bridge.KeyRow {
	row := key.row()
	row.MemberId, row.Signer, row.NotAfter = memberId.Bytes(), device.Bytes(), self.now.Add(24*time.Hour).UnixMilli()
	return row
}

// What one proof is made of, each part one that a test may change.
type testApprovalProof struct {
	proof     *safetyApprovalProof
	networkId Id
	memberId  Id
	vaultId   Id
	sidecarId Id
	key       *testPresenceKey
	assertion *testPresenceAssertion
	purpose   string
}

// The settings with automatic approvals on, over the version base, proven as change leaves the proof.
func (self *testApprovalProofWorld) proven(base uint64, change func(made *testApprovalProof)) []byte {
	self.t.Helper()
	made := &testApprovalProof{
		proof: &safetyApprovalProof{
			Version: safetyApprovalProofVersion, Base: base, Disclosure: 2, TimeMillis: self.now.UnixMilli(), Nonce: slices.Repeat([]byte{7}, 16),
		},
		networkId: self.authority.networkId, memberId: self.member, vaultId: self.vaultId, sidecarId: self.browser,
		key: self.passkey, assertion: testKeyOriginAssertion(), purpose: safetyApprovalProofPurpose,
	}
	if change != nil {
		change(made)
	}
	signed := &bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_HUMAN_INPUT),
		Body: made.proof.body(made.networkId, made.memberId, made.vaultId, made.sidecarId),
	}
	made.key.countersign(self.t, made.assertion, made.sidecarId.Bytes(), []*testPresenceActStatement{{purpose: made.purpose, signed: signed}})
	evidence := signed.Webauthn
	made.proof.KeyId, made.proof.Signature = evidence.GetKeyId(), evidence.GetSignature()
	made.proof.AuthenticatorData, made.proof.ClientDataJson = evidence.GetAuthenticatorData(), evidence.GetClientDataJson()
	value, err := json.Marshal(made.proof)
	if err != nil {
		self.t.Fatal(err)
	}
	return fmt.Appendf(nil, `{"version":1,"approvals":{"mode":"auto"},"models":{"tee_only":true},"compute":{"disclosures":{"approvals:auto":2,"search:web":1}},"approvals_proof":%s}`, value)
}

const (
	testApprovalsAsk      = `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true},"compute":{"disclosures":{"search:web":1}}}`
	testApprovalsOn       = `{"version":1,"approvals":{"mode":"auto"},"models":{"tee_only":true},"compute":{"disclosures":{"approvals:auto":2,"search:web":1}}}`
	testApprovalsAskAgain = `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true},"compute":{"disclosures":{"approvals:auto":2,"search:web":1}}}`
)

// Reads the settings and holds them to automatic approvals on, or to ask as the person's to answer. What stands beside
// them reads either way.
func (self *testApprovalProofWorld) expect(name string, isOn bool) {
	self.t.Helper()
	read, err := self.store.Read(self.t.Context())
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	mode, err := safetyApprovalMode(read)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if on := mode == safetyApprovalModeAuto && safetyApprovalAcknowledged(read, 2); on != isOn {
		self.t.Errorf("%s: %s, acknowledged %d, as %s", name, mode, safetyApprovalWrittenVersion(read), read.Bytes())
	}
	if entry := read.unconfirmed(harnessApprovalsKey); (entry != nil) == isOn || entry != nil && (entry.Reason != MemberSettingUnproven || mode != safetyApprovalModeAsk) {
		self.t.Errorf("%s: the question %+v", name, entry)
	}
	if raw, _ := read.Key("models", "tee_only"); read.Source != MemberHarnessConfigSourceFile || string(raw) != "true" ||
		readComputeDisclosureAcks(read).Versions["search:web"] != 1 {
		self.t.Errorf("%s: the settings beside them read as %s, %s", name, read.Source, read.Bytes())
	}
}

// The passkey's proof turns automatic approvals on for every device of the member, also in settings made for the first
// time and in ones made again after a removal.
func TestThePasskeysProofTurnsApprovalsOn(t *testing.T) {
	person := newTestMemberConfigPerson(t)
	world := newTestApprovalProofWorld(t, person)
	world.vault.put(world.phone, []byte(testApprovalsAsk))
	world.vault.put(world.browser, world.proven(1, nil))
	world.expect("over an app's settings", true)

	world = newTestApprovalProofWorld(t, person)
	world.vault.put(world.browser, world.proven(0, nil))
	world.expect("the first settings", true)

	world = newTestApprovalProofWorld(t, person)
	world.vault.put(world.browser, world.proven(0, func(made *testApprovalProof) { made.assertion.topOrigin = "" }))
	world.expect("in a window of the key origin's own", true)

	world = newTestApprovalProofWorld(t, person)
	world.vault.put(world.phone, []byte(testApprovalsAsk))
	world.vault.put(world.phone, nil)
	world.vault.put(world.browser, world.proven(2, nil))
	world.expect("after a removal", true)
}

// No proof, an old one, another person's and one for anything else each leave the setting at ask, and nothing else in
// the file is held back by it.
func TestNothingButTheProofOfThisChangeTurnsApprovalsOn(t *testing.T) {
	person := newTestMemberConfigPerson(t)
	write := func(change func(world *testApprovalProofWorld, made *testApprovalProof)) func(world *testApprovalProofWorld) {
		return func(world *testApprovalProofWorld) {
			world.vault.put(world.browser, world.proven(world.vault.newest(), func(made *testApprovalProof) { change(world, made) }))
		}
	}
	for name, writes := range map[string]func(world *testApprovalProofWorld){
		"no proof": func(world *testApprovalProofWorld) { world.vault.put(world.browser, []byte(testApprovalsOn)) },
		"a proof that doesn't read": func(world *testApprovalProofWorld) {
			world.vault.put(world.browser, []byte(testApprovalsOn[:len(testApprovalsOn)-1]+`,"approvals_proof":[]}`))
		},
		"a proof used before": func(world *testApprovalProofWorld) {
			proven := world.proven(1, nil)
			world.vault.put(world.browser, proven)
			world.expect("its first use", true)
			world.vault.put(world.phone, []byte(testApprovalsAskAgain))
			world.vault.put(world.browser, proven)
		},
		"a proof made before another device's change": func(world *testApprovalProofWorld) {
			proven := world.proven(1, nil)
			world.vault.put(world.phone, []byte(testApprovalsAskAgain))
			world.vault.put(world.browser, proven)
		},
		"a proof of the first settings after a removal": func(world *testApprovalProofWorld) {
			world.vault.put(world.phone, nil)
			world.vault.put(world.browser, world.proven(0, nil))
		},
		"an old proof": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.proof.TimeMillis -= (safetyApprovalProofAge + time.Second).Milliseconds()
		}),
		"a proof of a later time": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.proof.TimeMillis += (safetyApprovalProofAge + time.Second).Milliseconds()
		}),
		"another person's passkey": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.key = newTestPresenceKey(world.t, "another person", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
			world.authority.presenceKeys = append(world.authority.presenceKeys, world.keyRow(made.key, world.browser, testConfigId("another member")))
		}),
		// also a key that a script on ur.io's page made up, which the log refuses (TestTheNetworksLogSaysWhoseProofCounts)
		"a passkey nobody registered": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.key = newTestPresenceKey(world.t, "nobody", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		}),
		"a passkey of another of their devices": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			world.authority.presenceKeys = []*bridge.KeyRow{world.keyRow(made.key, world.phone, world.member)}
		}),
		"another key under this one's name": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.key = newTestPresenceKey(world.t, "another", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
			made.key.keyId = world.passkey.keyId
		}),
		"a passkey taken back": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			world.authority.presenceKeys[0].RevokedAt = 9
		}),
		"a passkey past its end": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			world.authority.presenceKeys[0].NotAfter = world.now.UnixMilli()
		}),
		"a key that is no passkey": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.key = newTestPresenceKey(world.t, "a key on the device", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
			world.authority.presenceKeys = []*bridge.KeyRow{world.keyRow(made.key, world.browser, world.member)}
		}),
		"another site's passkey window": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.assertion.origin, made.assertion.topOrigin = "https://example.com", ""
		}),
		// a script there can ask for this very proof, under words of its own
		"a passkey asked for by ur.io's page": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.assertion.origin, made.assertion.topOrigin = testPresenceOrigin, ""
		}),
		"a passkey asked for in an Android app": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.assertion.origin, made.assertion.topOrigin = bridge.WebAuthnAndroidOrigins()[0], ""
		}),
		"the key origin's frame on another site": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.assertion.topOrigin = "https://phish.example"
		}),
		"a passkey that asked nobody": write(func(world *testApprovalProofWorld, made *testApprovalProof) { made.assertion.flags = 0x01 }),
		"another act":                 write(func(world *testApprovalProofWorld, made *testApprovalProof) { made.purpose = harnessSavePurpose }),
		"another network": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.networkId = testConfigId("another network")
		}),
		"another member": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.memberId = testConfigId("another member")
		}),
		"another vault": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.vaultId = testConfigId("another vault")
		}),
		"another browser": write(func(world *testApprovalProofWorld, made *testApprovalProof) {
			made.sidecarId = testConfigId("another browser")
		}),
		"an explanation of another version": write(func(world *testApprovalProofWorld, made *testApprovalProof) { made.proof.Disclosure = 1 }),
		"another format":                    write(func(world *testApprovalProofWorld, made *testApprovalProof) { made.proof.Version = 2 }),
	} {
		world := newTestApprovalProofWorld(t, person)
		world.vault.put(world.phone, []byte(testApprovalsAsk))
		writes(world)
		world.expect(name, false)
	}
	// what the file says of the proof is what the passkey signed
	for name, value := range map[string]string{"base": `0`, "time_ms": `1798275601000`, "nonce": `"CAgICAgICAgICAgICAgICA=="`} {
		world := newTestApprovalProofWorld(t, person)
		world.vault.put(world.phone, []byte(testApprovalsAsk))
		changed, err := applyHarnessConfigEdit(world.proven(1, nil), &MemberHarnessConfigEdit{Path: []string{safetyApprovalProofKey, name}, Value: json.RawMessage(value)})
		if err != nil {
			t.Fatal(err)
		}
		world.vault.put(world.browser, changed)
		world.expect("another "+name, false)
	}
}

// A browser's other saves leave automatic approvals as a person set them, on through a proof or in an app, and take none.
// Where a version between them took it back, or the one that turned them on can't be read any more, they read as ask.
func TestABrowsersOtherSavesKeepWhatThePersonSet(t *testing.T) {
	person := newTestMemberConfigPerson(t)
	const proven, removed = "proven", ""
	type version struct {
		inBrowser bool
		data      string
	}
	for _, test := range []struct {
		name     string
		versions []version
		gone     uint64
		isOn     bool
	}{
		{name: "on in an app", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}}, isOn: true},
		{name: "on by the passkey", versions: []version{{inBrowser: false, data: testApprovalsAsk}, {inBrowser: true, data: proven}, {inBrowser: true, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}}, isOn: true},
		{name: "on by the passkey, then an app's save", versions: []version{{inBrowser: true, data: proven}, {inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}}, isOn: true},
		{name: "taken back in between", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: false, data: testApprovalsAskAgain}, {inBrowser: true, data: testApprovalsOn}}},
		{name: "taken back in the browser", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsAskAgain}, {inBrowser: true, data: testApprovalsOn}}},
		{name: "the explanation taken back", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsAsk}, {inBrowser: true, data: testApprovalsOn}}},
		{name: "removed in between", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: removed}, {inBrowser: true, data: testApprovalsOn}}},
		{name: "never on", versions: []version{{inBrowser: true, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}}},
		{name: "the app's version gone", versions: []version{{inBrowser: false, data: testApprovalsOn}, {inBrowser: true, data: testApprovalsOn}}, gone: 1},
	} {
		world := newTestApprovalProofWorld(t, person)
		if test.gone != 0 {
			world.vault.gone = map[uint64]error{test.gone: ErrEvsCollected}
		}
		for _, version := range test.versions {
			writer, data := world.phone, []byte(version.data)
			if version.inBrowser {
				writer = world.browser
			}
			switch version.data {
			case proven:
				data = world.proven(world.vault.newest(), nil)
			case removed:
				data = nil
			}
			world.vault.put(writer, data)
		}
		world.expect(test.name, test.isOn)
		// and once more from what the store kept
		world.expect(test.name+", again", test.isOn)
	}

	// a row of saves is read once
	world := newTestApprovalProofWorld(t, person)
	world.vault.put(world.phone, []byte(testApprovalsOn))
	for range 20 {
		world.vault.put(world.browser, []byte(testApprovalsOn))
	}
	world.expect("a row of saves", true)
	world.vault.roundCount = 0
	world.expect("read again", true)
	if 2 < world.vault.roundCount {
		t.Errorf("%d rounds for settings read before", world.vault.roundCount)
	}
	// and nobody stands behind one past the bound
	for range safetyApprovalProofMaxCount {
		world.vault.put(world.browser, []byte(testApprovalsOn))
	}
	world.expect("past the bound", false)
}

// An app's save of another setting doesn't settle what a browser wrote with nobody behind it, also where the browser hid
// the acknowledgment behind one that doesn't read. The person's own act in an app does.
func TestAnotherSaveDoesNotTurnUnprovenApprovalsOn(t *testing.T) {
	person := newTestMemberConfigPerson(t)
	save := func(world *testApprovalProofWorld, path []string, value string) {
		t.Helper()
		if _, err := world.store.Update(t.Context(), testMemberConfigDeclared, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
			return []*MemberHarnessConfigEdit{{Path: path, Value: json.RawMessage(value)}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	world := newTestApprovalProofWorld(t, person)
	world.store.turnsApprovalsOn = true
	world.vault.put(world.phone, []byte(testApprovalsAsk))
	world.vault.put(world.browser, []byte(testApprovalsOn))
	save(world, []string{"models", "default"}, `"local:test"`)
	world.expect("after an app's other save", false)
	if _, err := world.store.Update(t.Context(), testMemberConfigDeclared, safetyApprovalTurnOnChange(2)); err != nil {
		t.Fatal(err)
	}
	world.expect("after the person turned them on in an app", true)

	world = newTestApprovalProofWorld(t, person)
	world.store.turnsApprovalsOn = true
	world.vault.put(world.phone, []byte(testApprovalsAsk))
	world.vault.put(world.browser, []byte(`{"version":1,"models":{"tee_only":true},"compute":{"disclosures":{"approvals:auto":2,"search:web":"one"}}}`))
	save(world, []string{"compute", "disclosures", "search:web"}, `1`)
	world.expect("after an app's repair", false)
}

// Turning them to ask takes no proof, and what a browser writes while they are off reads as it stands.
func TestABrowserTurnsApprovalsToAskWithoutAProof(t *testing.T) {
	world := newTestApprovalProofWorld(t, newTestMemberConfigPerson(t))
	world.vault.put(world.phone, []byte(testApprovalsOn))
	world.vault.put(world.browser, []byte(testApprovalsAskAgain))
	read, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if mode, err := safetyApprovalMode(read); err != nil || mode != safetyApprovalModeAsk || !safetyApprovalAcknowledged(read, 2) || len(read.Unconfirmed) != 0 {
		t.Fatalf("%s, %v, %+v", mode, err, read.Unconfirmed)
	}
}

// Which sidecar is a browser and which keys it holds is the network's log's to say.
func TestTheNetworksLogSaysWhoseProofCounts(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	browser := net.device("browser", member)
	net.admitDevice(laptop, browser, configCapabilityBrowser)
	passkey := newTestPresenceKey(t, "the browser's", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	// a key that a script on ur.io's page made up and proved there is none of the browser's
	madeUp := newTestPresenceKey(t, "made up on the page", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	if verdict := net.pushSigned(testConfigActStatement(t, net.signRaw(browser, bridge.SignedType_SIGNED_KEY_REGISTER,
		net.presenceRegisterBody(member, madeUp, madeUp, net.timeMs+testConfigHourMs))).signed); !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("a key made on ur.io's page: %v", verdict.Refusal)
	}
	net.registerPresenceKey(browser, passkey)
	authority, err := NewMemberHarnessConfigAuthority(net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(net.timeMs)
	if !authority.Browser(browser.sidecarId) || authority.Browser(laptop.sidecarId) || authority.Browser(testConfigId("nobody")) || authority.NetworkId() != net.networkId {
		t.Error("the browsers")
	}
	row := authority.PresenceKey(passkey.keyId, browser.sidecarId, member, now)
	if row == nil || !proto.Equal(row, net.log.State().RegisteredKey(passkey.keyId)) {
		t.Fatalf("the browser's passkey is %v", row)
	}
	for name, other := range map[string]*bridge.KeyRow{
		"another device":      authority.PresenceKey(passkey.keyId, laptop.sidecarId, member, now),
		"another member":      authority.PresenceKey(passkey.keyId, browser.sidecarId, net.owner.memberId, now),
		"another key":         authority.PresenceKey([]byte("another"), browser.sidecarId, member, now),
		"a made-up key":       authority.PresenceKey(madeUp.keyId, browser.sidecarId, member, now),
		"a time past its end": authority.PresenceKey(passkey.keyId, browser.sidecarId, member, time.UnixMilli(row.GetNotAfter())),
	} {
		if other != nil {
			t.Errorf("%s: %v", name, other)
		}
	}
}
