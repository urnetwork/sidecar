//go:build !sidecar_http && !ios_extension && !js

// Capability bit 6, browser (owner decision 1436): who carries it, that nothing is allowed because of it, that it stays,
// and that each check which held an admission to no bit at all lets a browser's own mark through or refuses it by name.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testCapabilityReadOnly = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	testCapabilityInvited  = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
)

// Every combination of bits: a page is its member's full device with none or with a browser's mark alone.
func TestAPageIsAMembersDeviceWithNoBitButItsMark(t *testing.T) {
	for capabilities := range uint32(256) {
		if got, want := PageMemberCapabilities(capabilities), capabilities == 0 || capabilities == 64; got != want {
			t.Errorf("capabilities %#x: %v", capabilities, got)
		}
	}
}

// Only a member device's admission carries the bit, alone or beside read_only and invited. The log refuses it on every
// other: a tagged device, an ephemeral one, a Go app's, a paired one and both enclaves'.
func TestOnlyAMembersDeviceIsMarkedAsABrowser(t *testing.T) {
	net := newTestEnclaveNet(t)
	for label, capabilities := range map[string]uint32{
		"browser": configCapabilityBrowser, "reading browser": configCapabilityBrowser | testCapabilityReadOnly,
	} {
		device := net.device(label, net.member)
		net.admitDevice(net.sponsorDevice, device, capabilities)
		if row := net.log.State().SidecarRow(device.sidecarId); row.GetCapabilities() != capabilities {
			t.Errorf("%s: the row carries %#x", label, row.GetCapabilities())
		}
	}
	invitedId := testConfigId("invited person")
	net.admitMember(net.owner, invitedId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	invited := net.device("invited browser", invitedId)
	net.admitDevice(net.owner, invited, configCapabilityBrowser|testCapabilityInvited)
	acl, err := net.log.State().Acl()
	if err != nil || !acl.ConsentedFor(invited.sidecarId, invitedId) {
		t.Errorf("a person's first device, a browser, is not theirs: %v", err)
	}

	hour := net.timeMs + time.Hour.Milliseconds()
	ephemeral := net.admission(net.device("burner", net.member), nil, true, hour, configCapabilityBrowser)
	tagged := net.admission(net.device("tagged", Id{}), []Id{testConfigId("tag")}, false, hour, configCapabilityBrowser)
	paired := net.admission(net.device("paired", net.member), nil, false, 0, configCapabilityBrowser|configCapabilityPaired)
	enclave := net.enclaveAdmission(net.incarnation("agents' enclave"), net.member, testConfigId("agents"))
	enclave.Capabilities |= configCapabilityBrowser
	// so the feedback exchange, which holds the indexer enclave to no bit, never meets one with it
	indexer := net.indexerEnclaveAdmission(net.incarnation("indexer enclave"), testConfigId("indexer"))
	indexer.Capabilities |= configCapabilityBrowser
	for name, admit := range map[string]*protocol.SidecarAdmit{
		"ephemeral": ephemeral, "tagged": tagged, "paired": paired, "an agents' enclave": enclave, "the indexer enclave": indexer,
		"an unknown bit beside it": net.admission(net.device("unknown", net.member), nil, false, 0, configCapabilityBrowser|128),
	} {
		signer := net.owner
		if name == "an agents' enclave" {
			signer = net.sponsorDevice
		}
		admit.Header = net.header()
		if verdict := net.post(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() {
			t.Errorf("%s: admitted with the bit", name)
		}
	}
	net.everyReaderAgrees()
}

// A Go app's sidecar carries no bit, this one neither.
func TestAGoAppIsNeverMarkedAsABrowser(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "notes", member, 1)
	admit := net.admission(net.device("process", Id{}), delegation.tagIds, true, net.timeMs+time.Hour.Milliseconds(), configCapabilityBrowser)
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() {
		t.Fatal("a Go app's sidecar was admitted as a browser")
	}
}

// What the rules give a browser with the bit is what they give the same device without it.
func TestTheBrowserBitGivesNothing(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	marked, plain := net.device("marked", member), net.device("plain", member)
	net.admitDevice(laptop, marked, configCapabilityBrowser)
	net.admitDevice(laptop, plain, 0)
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	type rights struct{ consented, signs, approves, writesConfig, memberDevice bool }
	of := func(device testConfigDevice) rights {
		return rights{
			consented: acl.ConsentedFor(device.sidecarId, member), signs: acl.ConfigSigner(device.sidecarId, member),
			approves: acl.ApprovalCapable(device.sidecarId), writesConfig: state.IsConfigWriter(device.sidecarId),
			memberDevice: configRowMemberDevice(state.SidecarRow(device.sidecarId)),
		}
	}
	if of(marked) != of(plain) || !of(marked).memberDevice {
		t.Fatalf("with the bit %+v, without it %+v", of(marked), of(plain))
	}
}

// A network founded in a browser says so in its Genesis, and base 1's row carries it. No other bit fits there.
func TestAGenesisMarksOnlyABrowser(t *testing.T) {
	net := newTestConfigNet(t)
	genesis := func(capabilities uint32) (*bridge.Genesis, []byte, error) {
		changed := proto.Clone(net.log.State().Genesis()).(*bridge.Genesis)
		changed.OwnerCapabilities = capabilities
		signed := net.sign(net.owner, bridge.SignedType_SIGNED_GENESIS, changed)
		parsed, err := configParseGenesis(signed)
		return parsed, signed, err
	}
	for _, capabilities := range []uint32{0, configCapabilityBrowser} {
		parsed, signed, err := genesis(capabilities)
		if err != nil {
			t.Fatalf("capabilities %#x: %v", capabilities, err)
		}
		if rows := configGenesisCompileRows(parsed, sha256.Sum256(signed)); rows.Sidecars[0].GetCapabilities() != capabilities {
			t.Errorf("base 1 carries %#x, not %#x", rows.Sidecars[0].GetCapabilities(), capabilities)
		}
	}
	for capabilities := range uint32(256) {
		if capabilities&^configCapabilityBrowser == 0 {
			continue
		}
		if _, _, err := genesis(capabilities); err == nil {
			t.Errorf("a Genesis with %#x was read", capabilities)
		}
	}
}

// An admission that replaces a row, as a paired device's full one does, never takes the bit away.
func TestAnAdmissionKeepsTheBrowserBit(t *testing.T) {
	row := &bridge.SidecarRow{Capabilities: configCapabilityBrowser | testCapabilityInvited}
	for capabilities, want := range map[uint32]bool{
		0: false, testCapabilityInvited: false, testCapabilityReadOnly: false,
		configCapabilityBrowser: true, configCapabilityBrowser | testCapabilityReadOnly: true,
	} {
		if got := configKeepsBrowser(row, &protocol.SidecarAdmit{Capabilities: capabilities}); got != want {
			t.Errorf("an admission with %#x: %v", capabilities, got)
		}
		if !configKeepsBrowser(&bridge.SidecarRow{}, &protocol.SidecarAdmit{Capabilities: capabilities}) {
			t.Errorf("an unmarked row holds an admission with %#x", capabilities)
		}
	}
	// and an id that the log admitted is not admitted again to lose it
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	page := net.device("page", member)
	net.admitDevice(laptop, page, configCapabilityBrowser)
	if verdict := net.post(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(page, nil, false, 0, 0)); verdict.Accepted() {
		t.Fatal("the same device was admitted again without the bit")
	}
}

// The six checks of a page that acts as its member's device, its config writes among them: the browser's own mark and no
// bit stand; read_only and invited do not, with the mark or without it.
func TestPageChecksTakeTheBrowserBitAlone(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	owner := world.net.ownerMemberId
	for capabilities, want := range map[uint32]bool{
		0: true, configCapabilityBrowser: true,
		testCapabilityReadOnly: false, testCapabilityReadOnly | configCapabilityBrowser: false,
		testCapabilityInvited: false, testCapabilityInvited | configCapabilityBrowser: false,
	} {
		label := "page " + string(rune('a'+capabilities%26))
		device := world.net.device(label, owner)
		world.net.admitDevice(world.net.owner, device, capabilities)
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{Header: world.net.header(), SidecarId: device.sidecarId.Bytes()})
		state := world.net.log.State()
		identity := &SidecarIdentity{NetworkId: state.NetworkId(), SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
		if PageDeviceAdmission(state, identity, false) == nil {
			t.Fatalf("%#x: the device is not admitted for its member", capabilities)
		}
		if got := pageMemberAdmission(state, identity) != nil; got != want {
			t.Errorf("%#x: a member's page: %v", capabilities, got)
		}
		if got := providerKeyPageStands(state, identity, &deviceSealSelf{SidecarId: device.sidecarId, MemberId: &owner}, state.TimeMs()); got != want {
			t.Errorf("%#x: holds keys: %v", capabilities, got)
		}
	}
}

// Another device lets a browser in from the list of waiting devices, as an app and ur approve device do: the browser's own
// binding says what it is, the item says so before the yes, the computer's unlock is asked as for any device, and the
// admission carries the browser's bit and no other.
func TestAWaitingBrowserIsAdmittedAsOne(t *testing.T) {
	for _, browser := range []bool{true, false} {
		world := newTestCleanupWorld(t, 100, nil)
		running, target := world.sidecar, NewId()
		signed := testBrowserBinding(t, world, target, browser)
		answerIdentityForTest(t, world, target, signed, true)
		item, err := running.OpenDeviceAdmission(t.Context(), target, world.net.ownerMemberId)
		if err != nil {
			t.Fatal(err)
		}
		items, err := running.PendingApprovals()
		if err != nil || !slices.ContainsFunc(items, func(each *SidecarApprovalItem) bool { return each.ApprovalId == item && each.Browser == browser }) {
			t.Errorf("a browser %v: the items %+v %v", browser, items, err)
		}
		asked := []Id{}
		ctx := withDeviceUnlock(t.Context(), func(ctx context.Context, running *Sidecar, device sidecarLetIn) error {
			asked = append(asked, device.deviceId)
			return nil
		})
		if err := running.DecideApproval(ctx, item, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(asked, []Id{target}) {
			t.Errorf("a browser %v: the unlock was asked for %v", browser, asked)
		}
		want := uint32(0)
		if browser {
			want = configCapabilityBrowser
		}
		if row := world.catchUp().SidecarRow(target); row == nil || row.GetCapabilities() != want {
			t.Errorf("a browser %v: the row %v", browser, row)
		}
	}
}

// A quick burner is a browser that asks for one mailbox for a while. api names it as no browser that stays, so the way for
// waiting devices, which would give it all that its person's devices have, opens nothing for it.
func TestAWaitingBurnerIsNoDeviceThatStays(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	target := NewId()
	answerIdentityForTest(t, world, target, testBrowserBinding(t, world, target, true), false)
	if _, err := world.sidecar.OpenDeviceAdmission(t.Context(), target, world.net.ownerMemberId); err == nil {
		t.Fatal("a burner's admission opened as a lasting device's")
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil || slices.ContainsFunc(items, func(item *SidecarApprovalItem) bool { return item.SidecarId != nil && *item.SidecarId == target }) {
		t.Fatalf("a burner waits for a yes: %+v %v", items, err)
	}
}

// An invited person whose first device is a browser: the join's admission is the invited one with the bit.
func TestAnInvitedBrowserIsAdmittedAsOne(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	running, target, memberId, inviteId := world.sidecar, NewId(), NewId(), NewId()
	genesisChain := world.net.log.State().genesisChain
	if err := running.TrustFirstUse(genesisChain[:]); err != nil {
		t.Fatal(err)
	}
	signed := testBrowserBinding(t, world, target, true)
	answerIdentityForTest(t, world, target, signed, true)
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{7}, memberInviteSecretByteCount)
	now := running.clock.Now()
	if err := running.putMemberInvite(running.currentCoreSecrets(), &sidecarMemberInvite{
		Version: sidecarMemberInviteVersion, NetworkId: world.net.networkId, InviteId: inviteId, Email: "person@example.com",
		Role: int32(bridge.MemberRole_MEMBER_ROLE_MEMBER), MadeAtMs: now.UnixMilli(), ExpireAtMs: now.Add(time.Hour).UnixMilli(),
		JoinSecret: bytes.Clone(secret),
	}); err != nil {
		t.Fatal(err)
	}
	mac, err := (&MemberInviteFragment{JoinSecret: secret}).JoinMac(&MemberInviteJoin{
		NetworkId: world.net.networkId, InviteId: inviteId, SidecarId: target, IdentityPublicKey: binding.IdentityPublicKey, MemberId: memberId,
	})
	if err != nil {
		t.Fatal(err)
	}
	results, err := running.TakeMemberJoins(t.Context(), []*SidecarMemberJoin{{SidecarId: target, MemberId: memberId, InviteId: inviteId, Mac: mac}})
	if err != nil || len(results) != 1 || results[0].Err != nil {
		t.Fatalf("the join: %+v %v", results, err)
	}
	if err := running.DecideApproval(t.Context(), *results[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if row := world.catchUp().SidecarRow(target); row.GetCapabilities() != testCapabilityInvited|configCapabilityBrowser {
		t.Fatalf("the row: %v", row)
	}
}

// A judge that keeps what it is shown and takes it.
type testStatementKeeper struct {
	signed [][]byte
}

func (self *testStatementKeeper) JudgeStatement(signed []byte) error {
	self.signed = append(self.signed, bytes.Clone(signed))
	return nil
}

// A browser that comes in by its person's recovery code says itself that it is one.
func TestARecoveringBrowserSaysSo(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	for _, browser := range []bool{true, false} {
		identity := world.sidecar.currentIdentity().clone()
		identity.Browser = browser
		judge := &testStatementKeeper{}
		if _, _, proposed, err := world.sidecar.recoveryStatement(identity, world.memberId, keys, world.net.log.State().Pin(), judge); err != nil || proposed {
			t.Fatalf("the statement: proposed %v, %v", proposed, err)
		}
		signed, admit := &bridge.Signed{}, &protocol.SidecarAdmit{}
		if err := proto.Unmarshal(judge.signed[0], signed); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(signed.GetBody(), admit); err != nil {
			t.Fatal(err)
		}
		if got := admit.GetCapabilities() == configCapabilityBrowser; got != browser {
			t.Errorf("a browser %v: the admission carries %#x", browser, admit.GetCapabilities())
		}
	}
}

// The bit is signed by both of the device's keys: a binding altered to leave it out verifies no more.
func TestABindingSaysWhetherItIsABrowser(t *testing.T) {
	identitySeed, clientKeySeed := testBindingSeeds()
	fields := testBindingFields()
	fields.Browser = true
	signedBinding, err := NewSidecarIdentityBinding(fields, identitySeed, clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signedBinding)
	if err != nil || !binding.Browser || !sidecarKeptBindingBrowser(signedBinding) {
		t.Fatalf("the binding: %+v %v", binding, err)
	}
	signed, body := splitTestBinding(t, signedBinding)
	body.Browser = false
	signed.Body = marshalCanonical(t, body)
	if _, err := VerifySidecarIdentityBinding(marshalCanonical(t, signed)); err == nil {
		t.Fatal("a binding without the word it was signed with verified")
	}
	if plain := testSignedBinding(t); sidecarKeptBindingBrowser(plain) {
		t.Fatal("an app's binding reads as a browser's")
	}
}

// The binding of target, a device of the world's network.
func testBrowserBinding(t *testing.T, world *testCleanupWorld, target Id, browser bool) []byte {
	t.Helper()
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{NetworkId: world.net.networkId, SidecarId: target, ClientId: NewId(),
		Generation: 1, IssuedAt: world.sidecar.clock.Now(), Browser: browser}, bytes.Repeat([]byte{61}, 32), bytes.Repeat([]byte{62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// api answers signed for target where a device asks who it is, and, where it stays, that it is a browser which isn't a
// quick burner.
func answerIdentityForTest(t *testing.T, world *testCleanupWorld, target Id, signed []byte, stays bool) {
	t.Helper()
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	reply := sidecarIdentityReply{SidecarId: &target, Status: "active", IdentityAlg: configIdentityAlgDouble,
		IdentityPublicKey: binding.IdentityPublicKey, Binding: signed}
	lookup := &testBrowserLookup{fallback: world.api, reply: &reply}
	if stays {
		page := reply
		page.BrowserAdmission = BrowserAdmissionPage
		lookup = &testBrowserLookup{mode: BrowserAdmissionPage, fallback: &testWaitingLookup{sidecarId: target, fallback: lookup}, reply: &page}
	}
	world.sidecar.sidecarApi.setTransport(lookup)
}

// Lists one device as waiting for the caller's own person, whose word that it is theirs an admission needs.
type testWaitingLookup struct {
	sidecarId Id
	fallback  http.RoundTripper
}

func (self *testWaitingLookup) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method == http.MethodGet && request.URL.Path == "/sidecar/waiting" {
		return testApiAnswer(http.StatusOK, &sidecarWaitingReply{Devices: []*SidecarWaitingDevice{{SidecarId: self.sidecarId}}})
	}
	return self.fallback.RoundTrip(request)
}
