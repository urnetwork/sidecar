//go:build !sidecar_http && !ios_extension && !js

// page-member-presence's first path (CO-48, §16.6's host table and browser profile): the page Worker enrolls the
// browser's key through ceremonies the protected top-level https://ur.io page answers, then shows its own request on
// the presence channel and files the decision signed by its identity and countersigned by that key, the event the
// person selected alone; another sidecar's request stays on device with no ceremony. Refused: an answer from a frame
// or of another challenge, a proof from another origin (the staged credential is removed again), a second answer, an
// unknown or cancelled session, a second session while one runs, and an entry that changed while the prompt waited.
// testPageBrowser answers each ceremony as browser-presence.js copies a browser's, with fixture keys.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The protected page's origin is §16.6's (record_presence_test.go's testPresenceOrigin); its relying party id, and
// the origins of other pages under it, which a browser would report for a frame or a same-site page.
func testPresenceRpId() string {
	return strings.TrimPrefix(testPresenceOrigin, "https://")
}

func testPresenceSubdomainOrigin(name string) string {
	return "https://" + name + "." + testPresenceRpId()
}

// A browser's authenticator as the protected page reaches it: credentials by id, client data from the document of
// origin (another origin for gets where getOrigin is set), and crossOrigin and topOrigin as a frame's would carry.
type testPageBrowser struct {
	t         *testing.T
	origin    string
	getOrigin string
	// the curve a create's key is on, P-256 unless set
	curve       elliptic.Curve
	crossOrigin bool
	topOrigin   string
	// what each answer's challenge is replaced with, nil to keep it
	challenge   []byte
	credentials map[string]*ecdsa.PrivateKey
	operations  []string
}

func newTestPageBrowser(t *testing.T) *testPageBrowser {
	return &testPageBrowser{t: t, origin: testPresenceKeyOrigin, credentials: map[string]*ecdsa.PrivateKey{}}
}

func (self *testPageBrowser) clientData(kind string, origin string, challenge []byte) []byte {
	if self.challenge != nil {
		challenge = self.challenge
	}
	data := fmt.Appendf(nil, `{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":%t`,
		kind, base64.RawURLEncoding.EncodeToString(challenge), origin, self.crossOrigin)
	if self.topOrigin != "" {
		data = fmt.Appendf(data, `,"topOrigin":%q`, self.topOrigin)
	}
	return append(data, '}')
}

// The browser's answer to ceremony, as the page passes it on.
func (self *testPageBrowser) answer(ceremony *PagePresenceCeremony) PagePresenceAnswer {
	self.t.Helper()
	self.operations = append(self.operations, ceremony.Operation)
	if ceremony.Operation == PagePresenceCreate {
		curve := self.curve
		if curve == nil {
			curve = elliptic.P256()
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			self.t.Fatal(err)
		}
		credentialId := make([]byte, 32)
		if _, err := rand.Read(credentialId); err != nil {
			self.t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			self.t.Fatal(err)
		}
		self.credentials[hex.EncodeToString(credentialId)] = key
		return PagePresenceAnswer{CredentialId: credentialId, PublicKeySpki: spki,
			ClientDataJson: self.clientData("webauthn.create", self.origin, ceremony.Challenge)}
	}
	key := self.credentials[hex.EncodeToString(ceremony.CredentialId)]
	if key == nil {
		self.t.Fatalf("the ceremony asks a credential this browser does not hold")
	}
	origin := self.origin
	if self.getOrigin != "" {
		origin = self.getOrigin
	}
	rpIdHash := sha256.Sum256([]byte(testPresenceRpId()))
	// UP and UV, and a synced credential's counter, 0
	authenticatorData := binary.BigEndian.AppendUint32(append(rpIdHash[:], 0x01|0x04), 0)
	clientData := self.clientData("webauthn.get", origin, ceremony.Challenge)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authenticatorData), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	return PagePresenceAnswer{CredentialId: bytes.Clone(ceremony.CredentialId), ClientDataJson: clientData,
		AuthenticatorData: authenticatorData, Signature: signature}
}

// Answers each ceremony of step until the session ends, as the page does on the person's clicks.
func (self *testPageBrowser) complete(channel *PageApprovalChannel, step *PagePresenceStep) (*PagePresenceStep, error) {
	self.t.Helper()
	var err error
	for step != nil && step.Ceremony != nil {
		step, err = channel.AnswerPresence(self.t.Context(), step.SessionId, self.answer(step.Ceremony))
	}
	return step, err
}

// The key origin's sealed store of a network.
func newTestPagePresenceStore(t *testing.T) SidecarStore {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	return instance.Store(&networkId)
}

// The approver world's page channel with the browser's presence on, its device admitted as the browser it is.
func newTestPresencePageChannel(t *testing.T, world *testApproverWorld) *PageApprovalChannel {
	t.Helper()
	world.authority.stateLock.Lock()
	world.authority.sidecars[world.sidecar.currentIdentity().SidecarId].Row.Capabilities = configCapabilityBrowser
	world.authority.stateLock.Unlock()
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
		t.Fatal(err)
	}
	return channel
}

// The card of approvalId on the page.
func testPageCard(t *testing.T, channel *PageApprovalChannel, approvalId Id) PageApprovalItem {
	t.Helper()
	view, err := channel.Pending(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range view.Items {
		if item.Id == approvalId.String() {
			return item
		}
	}
	t.Fatalf("no card of %s in %+v", approvalId, view.Items)
	return PageApprovalItem{}
}

// Enrolls the browser's key through the page and lands its KeyRegister as the log would, answering its row.
func enrollTestPageKey(t *testing.T, world *testApproverWorld, channel *PageApprovalChannel, browser *testPageBrowser) *bridge.KeyRow {
	t.Helper()
	before := len(postedStatements(t, world.sidecar))
	status, err := channel.PresenceStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	step, err := channel.EnrollPresence(t.Context(), status.Confirmation)
	if err != nil {
		t.Fatal(err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done || step.Pending {
		t.Fatalf("enrollment: %+v %v", step, err)
	}
	posted := postedStatements(t, world.sidecar)[before:]
	if len(posted) != 1 || posted[0].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBrowserPresenceRegistration(register, posted[0]); err != nil {
		t.Fatalf("the key's own proof: %v", err)
	}
	row := &bridge.KeyRow{KeyId: register.GetKeyId(), MemberId: register.GetMemberId(), Alg: register.GetAlg(),
		PublicKey: register.GetPublicKey(), Purpose: register.GetPurpose(), NotAfter: register.GetNotAfter(),
		Signer: world.sidecar.currentIdentity().SidecarId.Bytes(), At: 3}
	world.authority.stateLock.Lock()
	world.authority.liveKeys = append(world.authority.liveKeys, row)
	world.authority.stateLock.Unlock()
	return row
}

// The usable path: the page enrolls the browser's key on the person's confirmation, its own request turns from enroll
// to ready, and its decision is signed by the identity and countersigned by that key over the decision's act of one.
func TestPageWorkerApprovesItsOwnRequestWithTheBrowsersKey(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	identity := world.sidecar.currentIdentity()
	request := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.9"), "the page's own request")
	channel := newTestPresencePageChannel(t, world)
	browser := newTestPageBrowser(t)

	card := testPageCard(t, channel, request.ApprovalId())
	if card.Channel != "presence" || card.Presence != PagePresenceEnroll || len(card.Decisions) != 0 {
		t.Fatalf("own card before enrollment: %+v", card)
	}
	status, err := channel.PresenceStatus(t.Context())
	if err != nil || status.State != PagePresenceEnroll || status.Confirmation == "" ||
		status.SidecarId != identity.SidecarId.String() || status.MemberId != world.memberId.String() {
		t.Fatalf("status: %+v %v", status, err)
	}
	// another digest: the shown one with its first hex digit changed, never the shown one itself (a digest that
	// already starts with 0 kept its value under a plain "0" prefix, one run in 16)
	unconfirmed := "0" + status.Confirmation[1:]
	if unconfirmed == status.Confirmation {
		unconfirmed = "1" + status.Confirmation[1:]
	}
	if _, err := channel.EnrollPresence(t.Context(), unconfirmed); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Fatalf("an unconfirmed enrollment: %v", err)
	}
	row := enrollTestPageKey(t, world, channel, browser)
	if !slices.Equal(browser.operations, []string{PagePresenceCreate, PagePresenceProveRegistration}) {
		t.Fatalf("enrollment ceremonies %v", browser.operations)
	}
	if row.GetAlg() != bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 || len(row.GetKeyId()) != DefaultPagePresenceSettings().KeyIdByteCount {
		t.Fatalf("the key: %+v", row)
	}

	card = testPageCard(t, channel, request.ApprovalId())
	if card.Presence != PagePresenceReady || !slices.Contains(card.Decisions, SidecarDecisionApprove) {
		t.Fatalf("own card once enrolled: %+v", card)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
	// a device decision is never the own request's
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrApprovalOwnRequest) || world.decisionCount() != 0 {
		t.Fatalf("the own request without presence: %v", err)
	}
	browser.operations = nil
	step, err := channel.DecideWithPresence(t.Context(), decision)
	if err != nil || step == nil || step.Ceremony == nil || step.Ceremony.Operation != PagePresenceDecide {
		t.Fatalf("decision's first step: %+v %v", step, err)
	}
	sessionId := step.SessionId
	if step, err = browser.complete(channel, step); err != nil || !step.Done {
		t.Fatalf("decision: %+v %v", step, err)
	}
	if world.decisionCount() != 1 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	signed := world.lastDecision()
	if signed.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) || !signed.Binds(request) {
		t.Fatalf("decision: %+v", signed.Decision)
	}
	if err := VerifyPresenceSigned(signed.Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, identity.IdentityPublicKey, row); err != nil {
		t.Fatalf("the presence decision does not verify: %v", err)
	}
	if !bytes.Contains(signed.Signed.GetWebauthn().GetClientDataJson(), fmt.Appendf(nil, `"origin":%q`, testPresenceKeyOrigin)) {
		t.Fatalf("the countersignature's client data: %s", signed.Signed.GetWebauthn().GetClientDataJson())
	}
	if _, err := channel.AnswerPresence(t.Context(), sessionId, PagePresenceAnswer{}); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("an answer after the session ended: %v", err)
	}
	if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) || world.decisionCount() != 1 {
		t.Fatalf("a repeat decision: %v", err)
	}
}

// Owner decision 1441: the key origin's own document answers a decision's ceremony, in its frame on ur.io's page, where
// Safari names no page above it, or in a window of its own. Under another page, and from ur.io's own document wherever that
// stands, nothing is signed.
func TestPageWorkerDecidesFromTheKeyOriginsFrame(t *testing.T) {
	keyOrigin := testPresenceSubdomainOrigin("sidecar")
	for _, c := range []struct {
		origin    string
		topOrigin string
		isTop     bool
		decides   bool
	}{
		{origin: keyOrigin, isTop: true, decides: true},
		{origin: testPresenceOrigin, isTop: true},
		{origin: keyOrigin, topOrigin: testPresenceOrigin, decides: true},
		{origin: keyOrigin, decides: true},
		{origin: keyOrigin, topOrigin: "https://phish.example"},
		{origin: testPresenceOrigin, topOrigin: "https://phish.example"},
		{origin: testPresenceOrigin},
	} {
		world := newTestApproverWorld(t)
		t.Cleanup(world.sidecar.InstallApproverLog(world.log))
		request := world.put(world.sidecar.currentIdentity().SidecarId, testApproverDnsSet(t, "198.51.100.9"), "the page's own request")
		channel := newTestPresencePageChannel(t, world)
		browser := newTestPageBrowser(t)
		row := enrollTestPageKey(t, world, channel, browser)
		card := testPageCard(t, channel, request.ApprovalId())
		browser.getOrigin, browser.crossOrigin, browser.topOrigin = c.origin, !c.isTop, c.topOrigin
		step, err := channel.DecideWithPresence(t.Context(),
			PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation})
		if err != nil {
			t.Fatal(err)
		}
		_, err = browser.complete(channel, step)
		if !c.decides {
			if err == nil || world.decisionCount() != 0 {
				t.Errorf("%s under %q: %v, %d decisions filed", c.origin, c.topOrigin, err, world.decisionCount())
			}
			continue
		}
		if err != nil || world.decisionCount() != 1 {
			t.Errorf("%s under %q: %v, %d decisions filed", c.origin, c.topOrigin, err, world.decisionCount())
			continue
		}
		if err := VerifyPresenceSigned(world.lastDecision().Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION,
			world.sidecar.currentIdentity().IdentityPublicKey, row); err != nil {
			t.Errorf("another device's check: %v", err)
		}
	}
}

// Another sidecar's request stays on device and is decided at once, with no ceremony, while the browser's own waits on
// presence; a second enrollment is countersigned by the live key after the new key's proof.
func TestPageWorkerKeepsDeviceForAnotherSidecarsRequest(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "another sidecar's request")
	channel := newTestPresencePageChannel(t, world)
	browser := newTestPageBrowser(t)
	live := enrollTestPageKey(t, world, channel, browser)
	browser.operations = nil

	card := testPageCard(t, channel, other.ApprovalId())
	if card.Channel != "device" || card.Presence != "" {
		t.Fatalf("another sidecar's card: %+v", card)
	}
	step, err := channel.DecideWithPresence(t.Context(), PageApprovalDecision{ApprovalId: other.ApprovalId(),
		Decision: SidecarDecisionApprove, Confirmation: card.Confirmation})
	if err != nil || step != nil || len(browser.operations) != 0 {
		t.Fatalf("a device decision: %+v %v, ceremonies %v", step, err, browser.operations)
	}
	if signed := world.lastDecision(); signed.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) ||
		signed.Signed.GetWebauthn() != nil {
		t.Fatalf("device decision: %+v", signed.Decision)
	}

	world.authority.stateLock.Lock()
	world.authority.covered[bridge.SignedType_SIGNED_KEY_REGISTER] = true
	world.authority.stateLock.Unlock()
	before := len(postedStatements(t, world.sidecar))
	enrollTestPageKey(t, world, channel, browser)
	if !slices.Equal(browser.operations, []string{PagePresenceCreate, PagePresenceProveRegistration, PagePresenceDecide}) {
		t.Fatalf("second enrollment's ceremonies %v", browser.operations)
	}
	posted := postedStatements(t, world.sidecar)[before]
	if !bytes.Equal(posted.GetWebauthn().GetKeyId(), live.GetKeyId()) {
		t.Fatalf("the second KeyRegister's countersignature names %x", posted.GetWebauthn().GetKeyId())
	}
	if err := VerifyPresenceCountersignature(posted, bridge.SignedPurposeAuthority, live); err != nil {
		t.Fatalf("the countersignature: %v", err)
	}
}

// A calendar write of the browser's own: the person's selection is checked before any prompt, and only the event they
// selected is signed.
func TestPageWorkerApprovesOnlyTheSelectedEventOfItsOwnCalendarWrite(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	entry := world.save("fixture", "calendar")
	identity := world.sidecar.currentIdentity()
	request := world.put(identity.SidecarId, testCalendarApproveAction(t, entry,
		testCalendarApproveAddition("First", 10, ""), testCalendarApproveAddition("Second", 11, "")), "")
	channel := newTestPresencePageChannel(t, world.testApproverWorld)
	channel.approver = func() (*ApprovalApprover, error) { return world.approver, nil }
	browser := newTestPageBrowser(t)
	row := enrollTestPageKey(t, world.testApproverWorld, channel, browser)
	browser.operations = nil

	card := testPageCard(t, channel, request.ApprovalId())
	if card.Presence != PagePresenceReady || card.Calendar == nil || len(card.Calendar.Events) != 2 {
		t.Fatalf("own calendar card: %+v", card)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
	for _, selection := range [][]uint32{nil, {}, {2}} {
		decision.Selected = selection
		if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrApprovalSelected) || len(browser.operations) != 0 {
			t.Fatalf("selection %v: %v, ceremonies %v", selection, err, browser.operations)
		}
	}
	decision.Selected = []uint32{card.Calendar.Events[0].Index}
	step, err := channel.DecideWithPresence(t.Context(), decision)
	if err != nil {
		t.Fatal(err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done {
		t.Fatalf("decision: %+v %v", step, err)
	}
	signed := world.lastDecision()
	if got := signed.Decision.GetSelected(); !slices.Equal(got, []uint32{0}) {
		t.Fatalf("signed events %v", got)
	}
	if err := VerifyPresenceSigned(signed.Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, identity.IdentityPublicKey, row); err != nil {
		t.Fatalf("the presence decision does not verify: %v", err)
	}
}

// A page with no browser presence shows its own request unavailable and enrolls nothing.
func TestPageWithoutPresenceShowsItsOwnRequestUnavailable(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	request := world.put(world.sidecar.currentIdentity().SidecarId, testApproverDnsSet(t, "198.51.100.9"), "")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	card := testPageCard(t, channel, request.ApprovalId())
	if card.Presence != PagePresenceUnavailable || len(card.Decisions) != 0 {
		t.Fatalf("own card: %+v", card)
	}
	status, err := channel.PresenceStatus(t.Context())
	if err != nil || status.State != PagePresenceUnavailable || status.Confirmation != "" {
		t.Fatalf("status: %+v %v", status, err)
	}
	if _, err := channel.EnrollPresence(t.Context(), "anything"); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("enrollment without presence: %v", err)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
	if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) || world.decisionCount() != 0 {
		t.Fatalf("an undecidable own card: %v", err)
	}
}

// A create from ur.io's page or under another site, of another challenge, or a proof another origin asserted, signs
// nothing; a staged credential is removed again.
func TestPageEnrollmentRefusesAnotherOriginOrChallenge(t *testing.T) {
	for _, change := range []struct {
		name   string
		browse func(browser *testPageBrowser)
	}{
		// ur.io's page makes no key, since a script there can answer with one of its own
		{name: "ur.io's page", browse: func(browser *testPageBrowser) { browser.origin = testPresenceOrigin }},
		{name: "another site's frame", browse: func(browser *testPageBrowser) {
			browser.crossOrigin, browser.topOrigin = true, "https://phish.example"
		}},
		{name: "same-site page", browse: func(browser *testPageBrowser) { browser.origin = testPresenceSubdomainOrigin("preview") }},
		{name: "challenge", browse: func(browser *testPageBrowser) { browser.challenge = make([]byte, 32) }},
		{name: "P-384 key", browse: func(browser *testPageBrowser) { browser.curve = elliptic.P384() }},
		{name: "proof's origin", browse: func(browser *testPageBrowser) { browser.getOrigin = testPresenceSubdomainOrigin("preview") }},
		{name: "proof from ur.io's page", browse: func(browser *testPageBrowser) { browser.getOrigin = testPresenceOrigin }},
	} {
		world := newTestApproverWorld(t)
		t.Cleanup(world.sidecar.InstallApproverLog(world.log))
		channel := newTestPresencePageChannel(t, world)
		browser := newTestPageBrowser(t)
		change.browse(browser)
		status, err := channel.PresenceStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		step, err := channel.EnrollPresence(t.Context(), status.Confirmation)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := browser.complete(channel, step); !errors.Is(err, ErrPagePresenceAnswer) && !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: %v", change.name, err)
		}
		if posted := postedStatements(t, world.sidecar); len(posted) != 0 {
			t.Errorf("%s: %d statements posted", change.name, len(posted))
		}
		host := channel.presence.(*pagePresenceBrowser)
		for credentialId := range browser.credentials {
			id, _ := hex.DecodeString(credentialId)
			if _, err := host.credentialId(host.keyId(id)); !errors.Is(err, ErrPresenceNoKey) {
				t.Errorf("%s: the credential stays stored: %v", change.name, err)
			}
		}
		if status, err := channel.PresenceStatus(t.Context()); err != nil || status.State != PagePresenceEnroll {
			t.Errorf("%s: status after %+v %v", change.name, status, err)
		}
	}
}

// One answer per ceremony, one session at a time; a cancelled session signs nothing and frees the card, and an entry
// that changed while the prompt waited is not decided.
func TestPagePresenceSessionsAreSingleUse(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	request := world.put(world.sidecar.currentIdentity().SidecarId, testApproverDnsSet(t, "198.51.100.9"), "")
	channel := newTestPresencePageChannel(t, world)
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world, channel, browser)
	card := testPageCard(t, channel, request.ApprovalId())
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}

	step, err := channel.DecideWithPresence(t.Context(), decision)
	if err != nil || step.Ceremony == nil {
		t.Fatalf("first step: %+v %v", step, err)
	}
	status, err := channel.PresenceStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := channel.EnrollPresence(t.Context(), status.Confirmation); !errors.Is(err, ErrPagePresenceBusy) {
		t.Fatalf("a second session: %v", err)
	}
	if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Fatalf("the card twice at once: %v", err)
	}
	if _, err := channel.AnswerPresence(t.Context(), NewId().String(), browser.answer(step.Ceremony)); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("another session's answer: %v", err)
	}
	if err := channel.CancelPresence(t.Context(), step.SessionId); err != nil {
		t.Fatal(err)
	}
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, browser.answer(step.Ceremony)); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("an answer after cancel: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatal("a cancelled session filed a decision")
	}

	// the entry changes while the prompt waits: the decision is refused after the prompt
	step, err = channel.DecideWithPresence(t.Context(), decision)
	if err != nil || step.Ceremony == nil {
		t.Fatalf("after cancel: %+v %v", step, err)
	}
	world.log.stateLock.Lock()
	world.log.pending[0].EntryId = NewId()
	world.log.stateLock.Unlock()
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, browser.answer(step.Ceremony)); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Fatalf("a changed entry: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatal("a changed entry was decided")
	}

	// an answer of another challenge decides nothing
	card = testPageCard(t, channel, request.ApprovalId())
	decision.Confirmation = card.Confirmation
	step, err = channel.DecideWithPresence(t.Context(), decision)
	if err != nil || step.Ceremony == nil {
		t.Fatalf("after a changed entry: %+v %v", step, err)
	}
	browser.challenge = make([]byte, 32)
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, browser.answer(step.Ceremony)); !errors.Is(err, ErrPagePresenceAnswer) {
		t.Fatalf("another challenge: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatal("another challenge's answer was decided")
	}
	if _, err := channel.AnswerPresence(context.Background(), step.SessionId, PagePresenceAnswer{}); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("a second answer: %v", err)
	}
}

// A card refused while another session runs is free again once that session ends, and decides then.
func TestPagePresenceBusyLeavesTheOtherCardFree(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	identity := world.sidecar.currentIdentity()
	first := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.9"), "")
	second := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.10"), "")
	channel := newTestPresencePageChannel(t, world)
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world, channel, browser)
	decisionOf := func(request *StoredApprovalRequest) PageApprovalDecision {
		card := testPageCard(t, channel, request.ApprovalId())
		return PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionDeny, Confirmation: card.Confirmation}
	}
	step, err := channel.DecideWithPresence(t.Context(), decisionOf(first))
	if err != nil || step.Ceremony == nil {
		t.Fatalf("first: %+v %v", step, err)
	}
	if _, err := channel.DecideWithPresence(t.Context(), decisionOf(second)); !errors.Is(err, ErrPagePresenceBusy) {
		t.Fatalf("second while the first runs: %v", err)
	}
	if err := channel.CancelPresence(t.Context(), step.SessionId); err != nil {
		t.Fatal(err)
	}
	step, err = channel.DecideWithPresence(t.Context(), decisionOf(second))
	if err != nil {
		t.Fatalf("second once the first ended: %v", err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done || world.decisionCount() != 1 {
		t.Fatalf("second: %+v %v, %d filed", step, err, world.decisionCount())
	}
	if denial := world.lastDecision(); denial.Decision.GetDecision() != uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY) ||
		!denial.Binds(second) {
		t.Fatalf("the denial: %+v", denial.Decision)
	}
}

// An act of one of the Worker's own screens takes the browser's key through one ceremony, and only while the page may
// decide: no key, a cancel, the caller's end and another session give no evidence.
func TestPagePresenceCheckAsksThePageOnce(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel := newTestPresencePageChannel(t, world)
	if channel.PresenceHeld() || channel.PresenceCheck(t.Context(), func(step *PagePresenceStep) {}) != nil {
		t.Fatal("a check without a key")
	}
	browser := newTestPageBrowser(t)
	row := enrollTestPageKey(t, world, channel, browser)
	if !channel.PresenceHeld() {
		t.Fatal("the enrolled key is not held")
	}

	message := []byte("the act's countersigned bytes")
	asked := make(chan *PagePresenceStep, 1)
	type answer struct {
		evidence *bridge.WebAuthnEvidence
		err      error
	}
	check := func(ctx context.Context, message []byte) <-chan answer {
		answers := make(chan answer, 1)
		check := channel.PresenceCheck(ctx, func(step *PagePresenceStep) { asked <- step })
		go func() {
			evidence, err := check(message)
			answers <- answer{evidence: evidence, err: err}
		}()
		return answers
	}

	// the person confirms: the evidence is the held key's over the message
	answers := check(t.Context(), message)
	step := <-asked
	challenge := sha256.Sum256(message)
	if step.Done || step.Ceremony == nil || step.Ceremony.Operation != PagePresenceDecide || !bytes.Equal(step.Ceremony.Challenge, challenge[:]) {
		t.Fatalf("the first step: %+v", step)
	}
	// a second act waits for no turn: it is refused while the first one asks
	busy := channel.PresenceCheck(t.Context(), func(step *PagePresenceStep) { t.Error("a second ceremony") })
	if evidence, err := busy(message); evidence != nil || !errors.Is(err, ErrPagePresenceBusy) {
		t.Fatalf("a second act: %v %v", evidence, err)
	}
	if end, err := browser.complete(channel, step); err != nil || !end.Done {
		t.Fatalf("the page's answer: %+v %v", end, err)
	}
	if got := <-answers; got.err != nil || !bytes.Equal(got.evidence.GetKeyId(), row.GetKeyId()) || len(got.evidence.GetSignature()) == 0 {
		t.Fatalf("the evidence: %+v", got)
	}

	// the person cancels
	answers = check(t.Context(), message)
	if err := channel.CancelPresence(t.Context(), (<-asked).SessionId); err != nil {
		t.Fatal(err)
	}
	if got := <-answers; got.err == nil || got.evidence != nil {
		t.Fatalf("a cancelled check: %+v", got)
	}

	// the screen that asked is gone
	ctx, cancel := context.WithCancel(t.Context())
	answers = check(ctx, message)
	step = <-asked
	cancel()
	if got := <-answers; got.err == nil || got.evidence != nil {
		t.Fatalf("a check whose caller ended: %+v", got)
	}
	late := browser.answer(step.Ceremony)
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, late); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("an answer after the end: %v", err)
	}

	// the late confirmation meets the next screen's question: under its own session it finds nobody, and under the next
	// one's it is no answer to what is asked there
	answers = check(t.Context(), []byte("the next screen's act"))
	next := <-asked
	if _, err := channel.AnswerPresence(t.Context(), step.SessionId, late); !errors.Is(err, ErrPagePresenceSession) {
		t.Fatalf("the late answer beside the next question: %v", err)
	}
	select {
	case got := <-answers:
		t.Fatalf("the next question took the late answer: %+v", got)
	default:
	}
	if _, err := channel.AnswerPresence(t.Context(), next.SessionId, late); err == nil {
		t.Fatal("the next question took another act's confirmation")
	}
	if got := <-answers; got.err == nil || got.evidence != nil {
		t.Fatalf("the next act: %+v", got)
	}
}

// The browser lost its standing while the prompt was open: the key's answer is not used.
func TestPagePresenceCheckRefusesAPageThatLostItsStanding(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	var lost atomic.Bool
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error {
		if lost.Load() {
			return ErrSidecarActNoAuthority
		}
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
		t.Fatal(err)
	}
	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world, channel, browser)
	evidence, err := channel.PresenceCheck(t.Context(), func(step *PagePresenceStep) {
		answer := browser.answer(step.Ceremony)
		session := channel.presenceSession(step.SessionId)
		lost.Store(true)
		if _, err := channel.AnswerPresence(t.Context(), step.SessionId, answer); !errors.Is(err, ErrSidecarActNoAuthority) {
			t.Errorf("the page's answer: %v", err)
		}
		// an answer that was on its way already
		session.answer(&answer)
	})([]byte("the act's countersigned bytes"))
	if evidence != nil || !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("evidence for a page that lost its standing: %v %v", evidence, err)
	}
}

// The page's own channel over a device whose log covers a revocation, which the member's key on another device meets.
func newTestPageRevoke(t *testing.T, authorize func() error) (*revokeTestWorld, *PageApprovalChannel, *DeviceRevokePlan) {
	t.Helper()
	world, _ := newRevokePresenceWorld(t)
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, authorize, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
		t.Fatal(err)
	}
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil || !plan.Presence {
		t.Fatalf("the plan: %+v, %v", plan, err)
	}
	return world, channel, plan
}

// Nothing of a revocation was signed: no post since posts, and none kept to go later.
func assertNothingRevoked(t *testing.T, world *revokeTestWorld, posts int, err error) {
	t.Helper()
	if revokeCode(err) != DeviceRevokeCodeCancelled {
		t.Errorf("the revocation: %v", err)
	}
	if now := len(world.deltaApi.postsSoFar()); now != posts {
		t.Errorf("%d statements posted", now-posts)
	}
	if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d statements kept: %v", len(pendings), err)
	}
}

// In a browser that holds no key, a revocation that needs one is another device's to make: nothing is asked here.
func TestPageWithoutItsKeyRevokesNothing(t *testing.T) {
	world, channel, plan := newTestPageRevoke(t, func() error { return nil })
	check := channel.PresenceCheck(t.Context(), func(step *PagePresenceStep) { t.Errorf("the page was asked: %+v", step) })
	if channel.PresenceHeld() || check != nil {
		t.Fatal("a key of another device counts as this browser's")
	}
	_, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, check)
	assertNothingRevoked(t, world, 0, err)
}

// The person leaves the page, or its enrollment ends, while the passkey prompt is open: no revocation, and an answer
// that comes later finds nothing to sign.
func TestPageThatLeavesWithItsPromptOpenRevokesNothing(t *testing.T) {
	for name, leave := range map[string]func(cancel context.CancelFunc, channel *PageApprovalChannel, enrolled *atomic.Bool){
		"the page is left":   func(cancel context.CancelFunc, channel *PageApprovalChannel, enrolled *atomic.Bool) { cancel() },
		"the channel closes": func(cancel context.CancelFunc, channel *PageApprovalChannel, enrolled *atomic.Bool) { channel.Close() },
		"the enrollment ends": func(cancel context.CancelFunc, channel *PageApprovalChannel, enrolled *atomic.Bool) {
			enrolled.Store(false)
		},
	} {
		t.Log(name)
		func() {
			var enrolled atomic.Bool
			enrolled.Store(true)
			world, channel, plan := newTestPageRevoke(t, func() error {
				if !enrolled.Load() {
					return ErrSidecarActNoAuthority
				}
				return nil
			})
			browser := newTestPageBrowser(t)
			enrollTestPageKey(t, &testApproverWorld{t: t, sidecar: world.sidecar, authority: world.authority.testActAuthority, memberId: world.memberId}, channel, browser)
			posts := len(world.deltaApi.postsSoFar())

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var asked *PagePresenceStep
			var answered error
			_, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, channel.PresenceCheck(ctx, func(step *PagePresenceStep) {
				asked = step
				answer := browser.answer(step.Ceremony)
				leave(cancel, channel, &enrolled)
				if session := channel.presenceSession(step.SessionId); session != nil && ctx.Err() == nil && !enrolled.Load() {
					// it was on its way as the enrollment ended
					session.answer(&answer)
				}
				_, answered = channel.AnswerPresence(t.Context(), step.SessionId, answer)
			}))
			if asked == nil || answered == nil {
				t.Fatalf("asked %+v, and the late answer: %v", asked, answered)
			}
			assertNothingRevoked(t, world, posts, err)
		}()
	}
}
