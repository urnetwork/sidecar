//go:build !ios_extension && !sidecar_http && !js

// BRIDGE-M8-06's setup on the test network, through a real Sidecar's act posting to the net's log, gkm and api's mint
// standing in: a setup hands off after its six steps, its Delegation live and verifying under the sidecar's identity
// key and its hand-off holding no key of the sidecar's and its token in no log line; a kill after each step resumes to
// one Delegation and one F; a setup is due at a new client generation and after 90 days and no sooner; another
// signer's revocation holds it until the person confirms, the sidecar's own does not; keys a setup cannot take are
// refused with nothing signed; and the witness hint carries the pin, §6.4's where one stands, and a fork.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic client token naming clientId, expiring at expires, as api's mint answers one.
func testForwardingJwt(clientId Id, expires time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"client_id": clientId.String(), "exp": expires.Unix(), "strict_exp": true})
	return header + "." + base64.RawURLEncoding.EncodeToString(claims) + "." + base64.RawURLEncoding.EncodeToString([]byte("a synthetic signature"))
}

// A VPN component's key set's public halves, from a label.
func testForwardingKeys(label string) *bridge.ForwardingKeys {
	digest := sha256.Sum256([]byte("forwarding reader key " + label))
	return &bridge.ForwardingKeys{
		KeySetId:             testConfigId("forwarding key set " + label).Bytes(),
		ForwardPublicKey:     testForwardingKey("forwarding key " + label).PublicKey(),
		ReaderXwingPublicKey: bytes.Repeat(digest[:], configXwingPublicKeyByteCount/sha256.Size),
		ClientPublicKey:      testConfigDeviceKey("forwarding client " + label).Public().(ed25519.PublicKey),
	}
}

// The net's state as the setup reads it: the filer's, and the entries its log keeps.
type testForwardingConfig struct {
	testBridgeFileConfig
}

func (self testForwardingConfig) BridgeEntries(from uint64, through uint64) []*BridgeConfigEntry {
	reads := []*BridgeConfigEntry{}
	for n := max(from, 1); n <= min(through, self.net.n); n += 1 {
		read := bridgeConfigEntryOf(self.net.log, n)
		if read == nil {
			break
		}
		reads = append(reads, read)
	}
	return reads
}

// The filer's world with forwarding's setup installed on its sidecar: gkm's two calls and api's mint stand in, each
// failing as many times as a test asks, and a logger keeps every line the sidecar writes.
type testForwardingWorld struct {
	*testBridgeFileWorld
	logger *testApprovalLogger
	store  *testMemoryStore

	stateLock sync.Mutex
	// the reader key each delegation id's object holds
	uploads     map[string][]byte
	uploadFails int
	wraps       [][]byte
	wrapFails   int
	mints       []*sidecarAuthClientWire
	mintFails   int
	// api answers a mint without confirming forward_only, as one that kept no such mark would
	mintUnmarked bool
	mintExpired  bool
	// F by its client key, one a key as api keeps it
	forwardClients map[string]Id
}

func newTestForwardingWorld(t *testing.T) *testForwardingWorld {
	t.Helper()
	files := newTestBridgeFileWorld(t, false)
	world := &testForwardingWorld{
		testBridgeFileWorld: files, logger: &testApprovalLogger{}, store: newTestMemoryStore(),
		uploads: map[string][]byte{}, forwardClients: map[string]Id{},
	}
	files.sidecar.log = world.logger
	files.api.authClient = world.mint
	t.Cleanup(files.sidecar.InstallForwardingSetup(&ForwardingSetupSources{
		Config:                 testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: files.net}},
		UploadDelegationKey:    world.upload,
		DeliverDelegationWraps: world.wrap,
		Store:                  world.store,
	}))
	return world
}

func (self *testForwardingWorld) upload(ctx context.Context, delegationId []byte, readerKey []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.uploadFails {
		self.uploadFails -= 1
		return errors.New("gkm's state does not hold the row yet")
	}
	// gkm creates the object once, and the same bytes again answer success
	if held, ok := self.uploads[string(delegationId)]; ok && !bytes.Equal(held, readerKey) {
		return errors.New("another key for the delegation")
	}
	self.uploads[string(delegationId)] = bytes.Clone(readerKey)
	return nil
}

func (self *testForwardingWorld) wrap(ctx context.Context, delegationId []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.wrapFails {
		self.wrapFails -= 1
		return errors.New("the rotation's flow is busy")
	}
	self.wraps = append(self.wraps, bytes.Clone(delegationId))
	return nil
}

// POST /network/auth-client as server answers a forwarding mint: a child of the bearer's client, forward_only with its
// client key, and the same F for a repeat of that key.
func (self *testForwardingWorld) mint(wire *sidecarAuthClientWire) (int, any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mints = append(self.mints, wire)
	if 0 < self.mintFails {
		self.mintFails -= 1
		return http.StatusServiceUnavailable, map[string]any{"error": "unavailable"}
	}
	identity := self.sidecar.currentIdentity()
	if !wire.ForwardOnly || len(wire.ClientPublicKey) != ed25519.PublicKeySize || wire.SourceClientId == nil ||
		*wire.SourceClientId != identity.ClientId || !wire.AdminRefused || !wire.StrictExp {
		return http.StatusOK, map[string]any{"error": map[string]any{"message": "A forwarding client's mint is refused."}}
	}
	clientId, ok := self.forwardClients[string(wire.ClientPublicKey)]
	if !ok {
		clientId = testConfigId("forwarding client " + hex.EncodeToString(wire.ClientPublicKey))
		self.forwardClients[string(wire.ClientPublicKey)] = clientId
	}
	expires := self.clock.Now().Add(7 * 24 * time.Hour)
	if self.mintExpired {
		expires = self.clock.Now()
	}
	return http.StatusOK, map[string]any{
		"by_client_jwt": testForwardingJwt(clientId, expires), "client_id": clientId,
		"admin_refused": true, "strict_exp": true, "forward_only": !self.mintUnmarked,
	}
}

// The record as the setup keeps it.
func (self *testForwardingWorld) record() *forwardingSetupRecord {
	self.t.Helper()
	setup, _, err := self.sidecar.forwardingSetupFor(self.sidecar.currentIdentity().NetworkId)
	if err != nil {
		self.t.Fatal(err)
	}
	record, err := self.sidecar.loadForwardingSetupRecord(setup)
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

// The forwarding Delegation rows of the host the net's state holds, ended and superseded ones included.
func (self *testForwardingWorld) forwardingRows() []*bridge.DelegationRow {
	rows := []*bridge.DelegationRow{}
	for _, row := range self.net.log.State().delegations {
		if bytes.Equal(row.GetForwardSidecarId(), self.hostId.Bytes()) {
			rows = append(rows, row)
		}
	}
	return rows
}

// The distinct forwarding clients api answered.
func (self *testForwardingWorld) forwardClientCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.forwardClients)
}

// The network's id.
func (self *testForwardingWorld) networkId() Id {
	return self.sidecar.currentIdentity().NetworkId
}

// A setup hands off after its six steps: the Delegation is live in the log under the component's keys and verifies
// under the sidecar's identity key; gkm holds its reader key and was asked for its DelegationWrap; F is a forward_only
// child of the sidecar's client under the component's client key; the hand-off names all of it and the anchor, holds no
// key of the sidecar's, and its token reaches no log line; and the setup is due no more.
func TestForwardingSetupHandsOffAfterSixSteps(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	identity := world.sidecar.currentIdentity()
	if due, err := world.sidecar.ForwardingSetupDue(identity.NetworkId); err != nil || due != ForwardingSetupNoneLive {
		t.Fatalf("before any setup: %q %v", due, err)
	}
	if delegationId, _, err := world.sidecar.forwardingReaderKey(identity.NetworkId); err != nil || delegationId != nil {
		t.Fatalf("a key to keep before any setup: %x, %v", delegationId, err)
	}
	keys := testForwardingKeys("first")
	handOff, err := world.sidecar.SetUpForwarding(ctx, identity.NetworkId, keys)
	if err != nil {
		t.Fatal(err)
	}
	state := world.net.log.State()
	live := state.ForwardingDelegation(world.hostId)
	readerKeySha256 := sha256.Sum256(keys.GetReaderXwingPublicKey())
	if live == nil || !bytes.Equal(live.GetDelegationId(), handOff.GetPending().GetForwardDelegationId()) || live.GetAt() != handOff.GetDelegationAt().GetVersion() ||
		!bytes.Equal(state.DelegationKey(live.GetDelegationId()), keys.GetForwardPublicKey()) || !bytes.Equal(live.GetReaderKeySha256(), readerKeySha256[:]) {
		t.Fatalf("the live Delegation: %v, the hand-off %v", live, handOff)
	}
	if chain, _ := state.chainAt(live.GetAt()); !bytes.Equal(handOff.GetDelegationAt().GetChain(), chain[:]) {
		t.Error("the hand-off's position is not the entry's")
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(handOff.GetSignedDelegation(), signed); err != nil {
		t.Fatal(err)
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_DELEGATION, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey); err != nil {
		t.Errorf("the hand-off's Delegation does not verify under the identity key: %v", err)
	}
	delegation := &protocol.Delegation{}
	if err := proto.Unmarshal(signed.GetBody(), delegation); err != nil || !bytes.Equal(delegation.GetForward().GetForwardSidecarId(), world.hostId.Bytes()) {
		t.Errorf("the Delegation forwards for %x: %v", delegation.GetForward().GetForwardSidecarId(), err)
	}
	genesisChain := bridge.GenesisChain(world.net.signedGenesis)
	pending := handOff.GetPending()
	if !bytes.Equal(pending.GetNetworkId(), world.net.networkId.Bytes()) || !bytes.Equal(pending.GetGenesisSha256(), genesisChain[:]) ||
		!bytes.Equal(pending.GetSidecarId(), world.hostId.Bytes()) || !bytes.Equal(pending.GetIdentityKeySha256(), testSigningKeyHash(identity.IdentityPublicKey)) {
		t.Errorf("the hand-off's Pending: %v", pending)
	}
	forwardClientId := world.forwardClients[string(keys.GetClientPublicKey())]
	if !bytes.Equal(handOff.GetForwardClientId(), forwardClientId.Bytes()) || handOff.GetForwardClientJwt() == "" ||
		handOff.GetStrictExpMs() != sidecarJwtExpiration(handOff.GetForwardClientJwt()).UnixMilli() || !bytes.Equal(handOff.GetKeySetId(), keys.GetKeySetId()) ||
		!bytes.Equal(handOff.GetConfigRepoId(), testConfigId("config repo").Bytes()) || len(handOff.GetConfigGroupId()) != len(Id{}) {
		t.Errorf("the hand-off: %v", handOff)
	}
	if len(world.uploads) != 1 || !bytes.Equal(world.uploads[string(live.GetDelegationId())], keys.GetReaderXwingPublicKey()) ||
		len(world.wraps) != 1 || !bytes.Equal(world.wraps[0], live.GetDelegationId()) {
		t.Errorf("gkm: %d uploads, wraps %x", len(world.uploads), world.wraps)
	}
	if len(world.mints) != 1 || !world.mints[0].ForwardOnly || !bytes.Equal(world.mints[0].ClientPublicKey, keys.GetClientPublicKey()) ||
		*world.mints[0].SourceClientId != identity.ClientId {
		t.Errorf("the mints: %+v", world.mints)
	}
	if due, err := world.sidecar.ForwardingSetupDue(identity.NetworkId); err != nil || due != ForwardingSetupNotDue {
		t.Errorf("after the setup: %q %v", due, err)
	}
	// the key upkeep keeps the same key at gkm, whatever store that is by then
	world.sidecar.networkId = &identity.NetworkId
	upkeep, err := world.sidecar.GkmUpkeepArgs(&gkmTestUpkeepApi{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if delegationId, readerKey, err := upkeep.forwardingKey(); err != nil || !bytes.Equal(delegationId, live.GetDelegationId()) ||
		!bytes.Equal(readerKey, keys.GetReaderXwingPublicKey()) {
		t.Errorf("the upkeep keeps the key %x of Delegation %x, %v", readerKey, delegationId, err)
	}

	// no key of the sidecar's rides the hand-off, and its token reaches no log line
	record, err := loadSidecarIdentity(world.sidecar.coreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	encoded, err := proto.Marshal(handOff)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{record.keys.identitySeed, record.keys.clientKeySeed} {
		if bytes.Contains(encoded, secret) {
			t.Error("the hand-off carries a seed of the sidecar's")
		}
	}
	if strings.Contains(world.logger.all(), handOff.GetForwardClientJwt()) {
		t.Error("F's token reached a log line")
	}
	if stored := world.record(); stored.Step != 6 || bytes.Contains(world.storeBytes(t), []byte(handOff.GetForwardClientJwt())) {
		t.Errorf("the record at step %d, or holding F's token", stored.Step)
	}
}

// Every byte the setup's store holds.
func (self *testForwardingWorld) storeBytes(t *testing.T) []byte {
	t.Helper()
	self.store.shared.stateLock.Lock()
	defer self.store.shared.stateLock.Unlock()
	all := []byte{}
	for _, value := range self.store.shared.files {
		all = append(all, value...)
	}
	return all
}

// A kill after each step resumes after the steps done: a lost post's same bytes post again, gkm's and api's refusals
// are tried again, and the setup ends with one Delegation and one F.
func TestForwardingSetupResumesAfterEachStep(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	keys := testForwardingKeys("resumed")
	resume := func(wantStep int) {
		t.Helper()
		if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); !errors.Is(err, ErrForwardingSetupIncomplete) {
			t.Fatalf("a kill after step %d: %v", wantStep, err)
		}
		if step := world.record().Step; step != wantStep {
			t.Fatalf("the record at step %d, want %d", step, wantStep)
		}
	}
	world.api.answers = []string{"dropped"}
	resume(1)
	world.uploadFails = 1
	resume(2)
	world.wrapFails = 1
	resume(3)
	world.mintFails = 1
	resume(4)
	handOff, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
	if err != nil {
		t.Fatal(err)
	}
	// a repeat after the hand-off, its answer lost, hands off the same F again
	again, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
	if err != nil || !bytes.Equal(again.GetForwardClientId(), handOff.GetForwardClientId()) || !bytes.Equal(again.GetSignedDelegation(), handOff.GetSignedDelegation()) {
		t.Fatalf("a repeat: %v %v", again, err)
	}
	if rows := world.forwardingRows(); len(rows) != 1 || rows[0].GetSupersededAt() != 0 || rows[0].GetEndedAt() != 0 {
		t.Fatalf("%d forwarding Delegations", len(rows))
	}
	if world.forwardClientCount() != 1 {
		t.Errorf("%d forwarding clients", world.forwardClientCount())
	}
	delegationPosts := 0
	for _, signedType := range world.api.postedTypes(t) {
		if signedType == bridge.SignedType_SIGNED_DELEGATION {
			delegationPosts += 1
		}
	}
	if delegationPosts != 2 {
		t.Errorf("%d posts of the Delegation, want the lost one and its same bytes again", delegationPosts)
	}
}

// A setup is due at a new client generation, an enrollment's, a re-enrollment's or a pairing's, and 90 days after the
// last, and no sooner; a new key set's setup supersedes the one before at its position and is due no more.
func TestForwardingSetupIsDueAtANewGenerationAndAfterNinetyDays(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	first, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("first"))
	if err != nil {
		t.Fatal(err)
	}
	rotation := DefaultForwardingSetupSettings().RotationInterval
	world.clock.advance(rotation - time.Millisecond)
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNotDue {
		t.Errorf("just before 90 days: %q", due)
	}
	world.clock.advance(time.Millisecond)
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNinetyDays {
		t.Errorf("at 90 days: %q", due)
	}
	// the log's time moves with the device's, so the next statement's not_after lies within its 7 days
	world.net.timeMs = world.clock.Now().UnixMilli()

	// a re-enrollment or a pairing: the next client generation
	nextClientId := testConfigId("the host's next client")
	func() {
		world.sidecar.stateLock.Lock()
		defer world.sidecar.stateLock.Unlock()
		world.sidecar.identity.Generation += 1
		world.sidecar.identity.ClientId = nextClientId
	}()
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNewClientGeneration {
		t.Fatalf("at a new client generation: %q", due)
	}
	second, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("second"))
	if err != nil {
		t.Fatal(err)
	}
	state := world.net.log.State()
	old := state.Delegation(first.GetPending().GetForwardDelegationId())
	live := state.ForwardingDelegation(world.hostId)
	if old.GetSupersededAt() != second.GetDelegationAt().GetVersion() || !bytes.Equal(live.GetDelegationId(), second.GetPending().GetForwardDelegationId()) {
		t.Fatalf("the earlier Delegation superseded at %d, the live one %x", old.GetSupersededAt(), live.GetDelegationId())
	}
	if last := world.mints[len(world.mints)-1]; *last.SourceClientId != nextClientId {
		t.Error("F was minted under the earlier client")
	}
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNotDue {
		t.Errorf("after the new generation's setup: %q", due)
	}
}

// A Delegation whose post was lost and whose pending bytes then left the store never lands where api refuses them at
// the resume's post: the resume signs anew, and the setup ends with one Delegation, the one it handed off.
func TestForwardingSetupSignsAnewWhenItsBytesCanNeverLand(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	keys := testForwardingKeys("lost")
	world.api.answers = []string{"dropped", "refused"}
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); !errors.Is(err, ErrForwardingSetupIncomplete) {
		t.Fatalf("a lost post: %v", err)
	}
	lost := world.record().SignedDelegation
	pending, err := world.sidecar.pendingStatement(lost)
	if err != nil || pending == nil {
		t.Fatalf("the lost bytes are not pending: %v", err)
	}
	if err := world.sidecar.dropPendingStatement(pending); err != nil {
		t.Fatal(err)
	}
	handOff, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(handOff.GetSignedDelegation(), lost) {
		t.Error("the hand-off names the bytes that never landed")
	}
	if rows := world.forwardingRows(); len(rows) != 1 || !bytes.Equal(rows[0].GetDelegationId(), handOff.GetPending().GetForwardDelegationId()) {
		t.Fatalf("%d forwarding Delegations", len(rows))
	}
}

// A config whose follow trails the log at lagAt until a WaitFor asks for a later position, as a reader's follow trails
// api's answer.
type testForwardingLaggingConfig struct {
	testForwardingConfig
	lagAt  uint64
	caught *bool
}

func (self testForwardingLaggingConfig) State() *ConfigState {
	if !*self.caught {
		return self.net.statesAt[self.lagAt]
	}
	return self.net.log.State()
}

func (self testForwardingLaggingConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	*self.caught = true
	return self.testForwardingConfig.WaitFor(ctx, n)
}

// DESIGN-DETAILS 4.2.6's kill row: a Delegation that landed while its answer was lost, its bytes then gone from the
// pending store as a daemon's start posting them would leave them, and the follow not yet past it, is found again by
// posting the recorded bytes once more, which api answers with their entry: the resume signs nothing new, and the setup
// ends with that one Delegation.
func TestForwardingSetupFindsItsLandedDelegationAgain(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	keys := testForwardingKeys("landed")
	before := world.net.n
	world.api.answers = []string{"lost"}
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); !errors.Is(err, ErrForwardingSetupIncomplete) {
		t.Fatalf("a lost answer: %v", err)
	}
	landed := world.record().SignedDelegation
	pending, err := world.sidecar.pendingStatement(landed)
	if err != nil || pending == nil || len(world.forwardingRows()) != 1 {
		t.Fatalf("the landed bytes: pending %v, %v", pending, err)
	}
	if err := world.sidecar.dropPendingStatement(pending); err != nil {
		t.Fatal(err)
	}
	caught := false
	t.Cleanup(world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{
		Config:                 testForwardingLaggingConfig{testForwardingConfig: testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}}, lagAt: before, caught: &caught},
		UploadDelegationKey:    world.upload,
		DeliverDelegationWraps: world.wrap,
		Store:                  world.store,
	}))
	handOff, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(handOff.GetSignedDelegation(), landed) {
		t.Error("the resume signed a second Delegation")
	}
	if rows := world.forwardingRows(); len(rows) != 1 || rows[0].GetSupersededAt() != 0 || rows[0].GetAt() != handOff.GetDelegationAt().GetVersion() {
		t.Fatalf("%d forwarding Delegations", len(rows))
	}
}

// Expired client credentials never reach the VPN component. The durable setup resumes with a fresh mint.
func TestForwardingSetupRefusesAnExpiredMint(t *testing.T) {
	world := newTestForwardingWorld(t)
	world.mintExpired = true
	keys := testForwardingKeys("expired mint")
	if handOff, err := world.sidecar.SetUpForwarding(t.Context(), world.networkId(), keys); !errors.Is(err, ErrForwardingSetupIncomplete) || handOff != nil {
		t.Fatalf("expired mint: %v %v", handOff, err)
	}
	world.mintExpired = false
	if handOff, err := world.sidecar.SetUpForwarding(t.Context(), world.networkId(), keys); err != nil || handOff == nil {
		t.Fatalf("retry with fresh credentials: %v %v", handOff, err)
	}
}

func TestForwardingSetupRechecksWithdrawalBeforeHandOff(t *testing.T) {
	world := newTestForwardingWorld(t)
	world.api.authClient = func(wire *sidecarAuthClientWire) (int, any) {
		status, answer := world.mint(wire)
		live := world.net.log.State().ForwardingDelegation(world.hostId)
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{
			Header: world.net.header(), DelegationId: live.GetDelegationId(),
		})
		return status, answer
	}
	handOff, err := world.sidecar.SetUpForwarding(t.Context(), world.networkId(), testForwardingKeys("withdrawn during mint"))
	if !errors.Is(err, ErrForwardingSetupNeedsConfirm) || handOff != nil {
		t.Fatalf("withdrawal during mint: %v, %v", handOff, err)
	}
}

// A mint whose answer does not confirm forward_only is handed to no component: the setup stops before its hand-off,
// keeping no forwarding client, and resumes to one once api confirms the mark.
func TestForwardingSetupHandsOnNoUnmarkedClient(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	keys := testForwardingKeys("unmarked")
	world.mintUnmarked = true
	if handOff, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); !errors.Is(err, ErrForwardingSetupIncomplete) || handOff != nil {
		t.Fatalf("an unmarked client: %v %v", handOff, err)
	}
	if record := world.record(); record.Step != 4 || record.ForwardClientId != nil {
		t.Fatalf("the record at step %d, keeping %v", record.Step, record.ForwardClientId)
	}
	world.mintUnmarked = false
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); err != nil {
		t.Fatal(err)
	}
	if world.record().Step != 6 || len(world.forwardingRows()) != 1 {
		t.Fatal("the resume did not hand off")
	}
}

// Makes the world's sidecar a paired child (§5.8): its network's record says its client is a device client's child.
func (self *testForwardingWorld) pair() {
	self.t.Helper()
	instance := newInstanceOn(self.t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		self.t.Fatal(err)
	}
	identity := self.sidecar.currentIdentity()
	// Pairing opens the network's keychain before recording the enrollment.
	if _, err := instance.createKeychain(identity.NetworkId); err != nil {
		self.t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, ConnectInstanceId: NewId(), Child: true,
	}); err != nil {
		self.t.Fatal(err)
	}
	self.sidecar.instance = instance
	networkId := identity.NetworkId
	self.sidecar.stateLock.Lock()
	defer self.sidecar.stateLock.Unlock()
	self.sidecar.networkId = &networkId
}

// A paired child's setup, at pairing, names the device client whose child its client is, and that client's key, in its
// forwarding Delegation: the log's row holds them, and the hand-off's Delegation names them for the component's check.
func TestForwardingSetupOfAPairedChildNamesItsHostClient(t *testing.T) {
	world := newTestForwardingWorld(t)
	world.pair()
	if !world.sidecar.Paired() {
		t.Fatal("the sidecar is no paired child")
	}
	keys := testForwardingKeys("paired")
	hostClientId := testConfigId("the app's device client")
	hostClientKey := testConfigDeviceKey("the app's device client").Public().(ed25519.PublicKey)
	keys.HostClientId, keys.HostClientPublicKey = hostClientId.Bytes(), hostClientKey
	handOff, err := world.sidecar.SetUpForwarding(context.Background(), world.networkId(), keys)
	if err != nil {
		t.Fatal(err)
	}
	live := world.net.log.State().ForwardingDelegation(world.hostId)
	if live == nil || !bytes.Equal(live.GetHostClientId(), hostClientId.Bytes()) || !bytes.Equal(live.GetHostClientPublicKey(), hostClientKey) {
		t.Fatalf("the live Delegation: %v", live)
	}
	signed := &bridge.Signed{}
	delegation := &protocol.Delegation{}
	if err := proto.Unmarshal(handOff.GetSignedDelegation(), signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), delegation); err != nil || !bytes.Equal(delegation.GetForward().GetHostClientId(), hostClientId.Bytes()) ||
		!bytes.Equal(delegation.GetForward().GetHostClientPublicKey(), hostClientKey) {
		t.Fatalf("the hand-off's Delegation: %v %v", delegation, err)
	}
}

// Another signer's DelegationRevoke of the sidecar's forwarding Delegation holds the setup until the person confirms,
// with nothing signed meanwhile; the sidecar's own revocation does not hold it.
func TestForwardingSetupWaitsForConfirmAfterAForeignRevocation(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	first, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("first"))
	if err != nil {
		t.Fatal(err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{
		Header: world.net.header(), DelegationId: first.GetPending().GetForwardDelegationId(),
	})
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupForeignRevocation {
		t.Fatalf("after an admin's revocation: %q", due)
	}
	posts := world.api.postCount()
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("second")); !errors.Is(err, ErrForwardingSetupNeedsConfirm) {
		t.Fatalf("an unconfirmed setup: %v", err)
	}
	if witness, err := world.sidecar.ForwardingWitness(world.networkId()); err != nil || witness.SetupDue != ForwardingSetupForeignRevocation {
		t.Errorf("the witness hint: %+v %v", witness, err)
	}
	if world.api.postCount() != posts {
		t.Fatal("an unconfirmed setup signed")
	}
	if err := world.sidecar.ConfirmForwardingSetup(world.networkId()); err != nil {
		t.Fatal(err)
	}
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNoneLive {
		t.Fatalf("after the person's confirmation: %q", due)
	}
	second, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("second"))
	if err != nil {
		t.Fatal(err)
	}

	// the sidecar's own revocation of its forwarding Delegation holds nothing
	act, err := world.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := act.Add(bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{DelegationId: second.GetPending().GetForwardDelegationId()}); err != nil {
		t.Fatal(err)
	}
	if _, err := act.Run(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if due, _ := world.sidecar.ForwardingSetupDue(world.networkId()); due != ForwardingSetupNoneLive {
		t.Fatalf("after its own revocation: %q", due)
	}
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), testForwardingKeys("third")); err != nil {
		t.Fatalf("a setup after its own revocation: %v", err)
	}
}

// A device that joined another store of its network (owner decision 816) follows a log that holds nothing of the setup its
// record tells of: that is no other signer's revocation to ask the person about, the setup starts over there, also for the
// key set the record names, which a component keeps while the first log's state never reached it, and the component is
// handed no wrap of the Delegation left behind. A record an earlier version kept names no Genesis: one of another log is
// told by the Delegation the log lacks, and one of this log goes on as it was.
func TestForwardingSetupStartsOverInAnotherStoresLog(t *testing.T) {
	ctx := context.Background()
	keys := testForwardingKeys("left")
	island := newTestForwardingWorld(t)
	if _, err := island.sidecar.SetUpForwarding(ctx, island.networkId(), keys); err != nil {
		t.Fatal(err)
	}
	left := island.record()
	if !bytes.Equal(left.GenesisSha256, island.net.log.State().GenesisSha256()) || left.DelegationAtN == 0 {
		t.Fatalf("the record names no log: %+v", left)
	}
	for _, c := range []struct {
		name    string
		genesis []byte
		atN     uint64
	}{
		{name: "named", genesis: bytes.Repeat([]byte{0x5a}, sha256.Size), atN: left.DelegationAtN},
		{name: "named, past the log's tip", genesis: bytes.Repeat([]byte{0x5a}, sha256.Size), atN: left.DelegationAtN + 1000},
		{name: "unnamed", atN: 1},
	} {
		world := newTestForwardingWorld(t)
		setup, identity, err := world.sidecar.forwardingSetupFor(world.networkId())
		if err != nil {
			t.Fatal(err)
		}
		kept := *left
		kept.GenesisSha256, kept.DelegationAtN = c.genesis, c.atN
		if err := world.sidecar.saveForwardingSetupRecord(setup, &kept); err != nil {
			t.Fatal(err)
		}
		if due, err := world.sidecar.ForwardingSetupDue(world.networkId()); err != nil || due != ForwardingSetupNoneLive {
			t.Errorf("%s: due as %q, %v", c.name, due, err)
		}
		run := &forwardingCommunityRun{sidecar: world.sidecar, identity: identity, setup: setup, state: world.net.log.State()}
		if ids, err := run.delegationIds(); err != nil || len(ids) != 0 {
			t.Errorf("%s: wraps of %x are handed on, %v", c.name, ids, err)
		}
		handOff, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
		if err != nil {
			t.Errorf("%s: the setup in the log joined: %v", c.name, err)
			continue
		}
		live, _, ok := world.net.log.State().ForwardingKey(identity.SidecarId)
		if !ok || !bytes.Equal(live, handOff.GetPending().GetForwardDelegationId()) || !bytes.Equal(handOff.GetPending().GetGenesisSha256(), world.net.log.State().GenesisSha256()) {
			t.Errorf("%s: the hand-off names %x, %x is live", c.name, handOff.GetPending().GetForwardDelegationId(), live)
		}

		// the same log's record as an earlier version kept it
		kept = *world.record()
		kept.GenesisSha256 = nil
		if err := world.sidecar.saveForwardingSetupRecord(setup, &kept); err != nil {
			t.Fatal(err)
		}
		if due, err := world.sidecar.ForwardingSetupDue(world.networkId()); err != nil || due != ForwardingSetupNotDue {
			t.Errorf("%s: this log's own unnamed record: due as %q, %v", c.name, due, err)
		}
		again, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys)
		if err != nil || !bytes.Equal(again.GetPending().GetForwardDelegationId(), live) || len(world.record().GenesisSha256) == 0 {
			t.Errorf("%s: a repeat over this log's own unnamed record: %v", c.name, err)
		}
	}
}

// Every page a role hands a Community network's component names the log of the store it reads: the store's own Genesis
// chain, which a device that has just joined it knows before its config follows it, and the verified state's where the
// store's is not known yet (owner decision 816).
func TestForwardingCommunityPagesNameTheirStoresLog(t *testing.T) {
	world := newTestForwardingWorld(t)
	setup, identity, err := world.sidecar.forwardingSetupFor(world.networkId())
	if err != nil {
		t.Fatal(err)
	}
	tracker := world.sidecar.storeTracker()
	tracker.stateLock.Lock()
	tracker.initialized, tracker.selection, tracker.inUse = true, 1, StorageStoreRef{Mode: StorageModeNetwork}
	tracker.stateLock.Unlock()
	state := world.net.log.State()
	joined := bytes.Repeat([]byte{0x5a}, sha256.Size)
	for _, c := range []struct {
		name  string
		known []byte
		want  []byte
	}{
		{name: "the store's is known", known: joined, want: joined},
		{name: "the store's is not known", want: state.GenesisSha256()},
	} {
		var handed []*ForwarderCommunityPage
		run := &forwardingCommunityRun{
			sidecar: world.sidecar, networkId: world.networkId(), identity: identity, setup: setup, state: state,
			handle:   &StorageStoreHandle{ref: StorageStoreRef{Mode: StorageModeNetwork, GenesisSha256: c.known}, selection: 1},
			settings: DefaultForwardingCommunityHandSettings(), result: &ForwardingCommunityHandResult{},
			hand: func(ctx context.Context, page *ForwarderCommunityPage) (*ForwarderCommunityStanding, error) {
				handed = append(handed, page)
				return &ForwarderCommunityStanding{Community: true, PageByteCount: 1024 * 1024}, nil
			},
		}
		for _, page := range []*ForwarderCommunityPage{{}, {Entries: [][]byte{[]byte("entry")}}} {
			if err := run.send(t.Context(), page); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			last := handed[len(handed)-1]
			if !bytes.Equal(last.GenesisSha256, c.want) || !slices.EqualFunc(last.Entries, page.Entries, bytes.Equal) || last.Empty() != page.Empty() {
				t.Errorf("%s: a page names %x, want %x", c.name, last.GenesisSha256, c.want)
			}
		}
	}
}

// Keys a setup cannot take, a second set under a recorded key_set_id, a sidecar with no setup installed and another
// network are refused, with nothing signed.
func TestForwardingSetupRefusesKeysItCannotTake(t *testing.T) {
	world := newTestForwardingWorld(t)
	ctx := context.Background()
	for name, edit := range map[string]func(keys *bridge.ForwardingKeys){
		"a short key set id": func(keys *bridge.ForwardingKeys) { keys.KeySetId = keys.KeySetId[:8] },
		"a short forwarding key": func(keys *bridge.ForwardingKeys) {
			keys.ForwardPublicKey = keys.ForwardPublicKey[:bridge.SigningPublicKeySize-1]
		},
		"an Ed25519 forwarding key alone": func(keys *bridge.ForwardingKeys) {
			keys.ForwardPublicKey = keys.ForwardPublicKey[:ed25519.PublicKeySize]
		},
		"a short reader key": func(keys *bridge.ForwardingKeys) { keys.ReaderXwingPublicKey = keys.ReaderXwingPublicKey[:1215] },
		"no client key":      func(keys *bridge.ForwardingKeys) { keys.ClientPublicKey = nil },
		"a host client, unpaired": func(keys *bridge.ForwardingKeys) {
			keys.HostClientId, keys.HostClientPublicKey = NewId().Bytes(), keys.ClientPublicKey
		},
		"a host client key with no one": func(keys *bridge.ForwardingKeys) { keys.HostClientPublicKey = keys.ClientPublicKey },
	} {
		keys := testForwardingKeys(name)
		edit(keys)
		if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); !errors.Is(err, ErrForwardingSetupRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if world.api.postCount() != 0 {
		t.Fatal("a refused key set signed")
	}
	keys := testForwardingKeys("first")
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), keys); err != nil {
		t.Fatal(err)
	}
	other := testForwardingKeys("other")
	other.KeySetId = keys.GetKeySetId()
	if _, err := world.sidecar.SetUpForwarding(ctx, world.networkId(), other); !errors.Is(err, ErrForwardingSetupRefused) {
		t.Errorf("another set under a recorded key_set_id: %v", err)
	}
	if _, err := world.sidecar.SetUpForwarding(ctx, testConfigId("another network"), keys); !errors.Is(err, ErrForwardingSetupUnavailable) {
		t.Errorf("another network: %v", err)
	}
	bare := newTestBridgeFileSidecar(t, world.net.networkId, testConfigId("a sidecar with no setup"))
	if _, err := bare.SetUpForwarding(ctx, world.net.networkId, keys); !errors.Is(err, ErrForwardingSetupUnavailable) {
		t.Errorf("no setup installed: %v", err)
	}
}

// §6.4's state as a test holds it, with the pin its newest witness compared.
type testForwardingHeadCheck struct {
	pin *bridge.AuthPin
}

func (self *testForwardingHeadCheck) WitnessedAt() time.Time {
	return time.UnixMilli(testConfigStartMs)
}
func (self *testForwardingHeadCheck) Unverified() [][]byte          { return nil }
func (self *testForwardingHeadCheck) WitnessedPin() *bridge.AuthPin { return self.pin }

// A config whose full reading found a fork.
type testForwardingForkedConfig struct {
	testForwardingConfig
}

func (self testForwardingForkedConfig) Fork() *ConfigForkError {
	return &ConfigForkError{N: 1}
}

// The witness hint: the verified pin before any witness, §6.4's witnessed pin once one stands, and a fork the config
// reports.
func TestForwardingWitnessCarriesThePinAndAFork(t *testing.T) {
	world := newTestForwardingWorld(t)
	witness, err := world.sidecar.ForwardingWitness(world.networkId())
	if err != nil || !proto.Equal(witness.Pin, world.net.log.State().Pin()) || witness.Witnessed || witness.Fork || witness.SetupDue != ForwardingSetupNoneLive {
		t.Fatalf("before a witness: %+v %v", witness, err)
	}
	witnessed := &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{0x77}, sha256.Size)}
	t.Cleanup(world.sidecar.InstallHeadCheckStatus(&testForwardingHeadCheck{pin: witnessed}))
	if witness, err := world.sidecar.ForwardingWitness(world.networkId()); err != nil || !witness.Witnessed || !proto.Equal(witness.Pin, witnessed) {
		t.Fatalf("with a witness: %+v %v", witness, err)
	}
	t.Cleanup(world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{Config: testForwardingForkedConfig{testForwardingConfig: testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}}}, Store: world.store}))
	if witness, err := world.sidecar.ForwardingWitness(world.networkId()); err != nil || !witness.Fork {
		t.Fatalf("a fork: %+v %v", witness, err)
	}
}

// A config whose start refused its base, with no state of its own or with one from before.
type testForwardingRefusedConfig struct {
	testForwardingConfig
	hasState bool
	fork     *ConfigForkError
}

func (self testForwardingRefusedConfig) State() *ConfigState {
	if !self.hasState {
		return nil
	}
	return self.testForwardingConfig.State()
}

func (self testForwardingRefusedConfig) Fork() *ConfigForkError { return self.fork }

// A refusal at the start reaches the component although the app verified nothing: the fork, and which base it was. A fork
// of another kind names none, and with neither a state nor a fork there is no witness.
func TestForwardingWitnessNamesTheRefusedBase(t *testing.T) {
	world := newTestForwardingWorld(t)
	witness := func(hasState bool, fork *ConfigForkError) (*ForwardingWitness, error) {
		config := testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}}
		remove := world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{
			Config: testForwardingRefusedConfig{testForwardingConfig: config, hasState: hasState, fork: fork}, Store: world.store,
		})
		defer remove()
		return world.sidecar.ForwardingWitness(world.networkId())
	}
	refused := &ConfigForkError{N: 7, RemoteChain: sha256.Sum256([]byte("the refused base")), RefusedBase: true}
	pin := &bridge.AuthPin{Version: 7, Chain: refused.RemoteChain[:]}
	if got, err := witness(false, refused); err != nil || !got.Fork || got.Pin.GetVersion() != 0 || !proto.Equal(got.Refused, pin) {
		t.Errorf("with no state: %+v %v", got, err)
	}
	if got, err := witness(true, refused); err != nil || !got.Fork || got.Pin.GetVersion() == 0 || !proto.Equal(got.Refused, pin) {
		t.Errorf("with a state: %+v %v", got, err)
	}
	if got, err := witness(true, &ConfigForkError{N: 7}); err != nil || !got.Fork || got.Refused != nil {
		t.Errorf("a second log: %+v %v", got, err)
	}
	if got, err := witness(false, nil); !errors.Is(err, ErrForwardingSetupUnavailable) {
		t.Errorf("neither: %+v %v", got, err)
	}
}

// A verified config whose log the test applies an entry to.
type testForwardingEntriesConfig struct {
	testForwardingConfig
	callbacks *CallbackList[SidecarAuthorityEntryFunction]
}

// Hands the test's entries to callback until it is removed.
func (self testForwardingEntriesConfig) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	callbackId := self.callbacks.Add(callback)
	return func() { self.callbacks.Remove(callbackId) }
}

// The callbacks hear of a setup's installing and of each entry a Community network's log applies, which nobody else
// tells the VPN component of; not of a hosted network's entries, which api tells it of, nor of a removed setup's.
func TestForwardingCallbackHearsOfTheSetupAndACommunityLog(t *testing.T) {
	world := newTestForwardingWorld(t)
	calls := 0
	remove := world.sidecar.AddForwardingCallback(func() { calls += 1 })
	defer remove()
	config := testForwardingEntriesConfig{
		testForwardingConfig: testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}},
		callbacks:            &CallbackList[SidecarAuthorityEntryFunction]{},
	}
	removeSetup := world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{Config: config, Store: world.store})
	apply := func() {
		for _, callback := range config.callbacks.Get() {
			callback(&SidecarAuthorityEntry{})
		}
	}
	setTier := func(tier string) {
		world.sidecar.storage.stateLock.Lock()
		defer world.sidecar.storage.stateLock.Unlock()
		world.sidecar.storage.limits.limits = &QuotaLimits{Tier: tier}
	}
	if calls != 1 {
		t.Fatalf("installing a setup told the callbacks %d times", calls)
	}
	setTier(storageTierTeam)
	apply()
	if calls != 1 {
		t.Error("a hosted network's entry told the callbacks")
	}
	setTier(storageTierCommunity)
	apply()
	if calls != 2 {
		t.Errorf("a Community network's entry told the callbacks %d times", calls-1)
	}
	removeSetup()
	if apply(); calls != 2 || len(config.callbacks.Get()) != 0 {
		t.Error("a removed setup still follows its log")
	}
}
