//go:build !js && !ios && !android && !sdk_mobile_bind

// MCP-M3-09's root half on a fake authenticator with fixture keys, the act tests' sidecar and its delta route: a first
// presence key registers on a confirmation alone, carrying its own proof; a harness, an MCP call or an unconfirmed call
// registers nothing; a failed or refused prompt signs nothing and takes the new key off the authenticator; a second key
// from a device holding a live one is countersigned; a key is removed only from a device with a live key of its own;
// the daemon's prompt yields a presence decision; each act asks the authenticator afresh; and a registration carries
// the attestation its authenticator's client answered (QD-730's map) only where it verifies, answering the label its
// release reads of it (QD-885): asserted for a packed statement off the vendor list and for any statement while its
// format's pool is empty, attested where its root is pinned, and nothing signed for a forged apple statement against
// apple's pinned root or for a statement that does not verify.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authenticator in memory: fixture keys of one profile, each made by Register, and every call counted.
type testPresenceProvider struct {
	t         testing.TB
	alg       bridge.KeyAlg
	stateLock sync.Mutex
	keyIdKeys map[string]*testPresenceKey
	// Register's and Assert's calls
	registerCount int
	assertCount   int
	// what Assert answers instead of an assertion, nil to assert
	refuse error
	// a new key's KeyRegister.attestation, nil for none
	attest  func(key *testPresenceKey) []byte
	removed [][]byte
}

func newTestPresenceProvider(t testing.TB, alg bridge.KeyAlg) *testPresenceProvider {
	return &testPresenceProvider{t: t, alg: alg, keyIdKeys: map[string]*testPresenceKey{}}
}

func (self *testPresenceProvider) Register(ctx context.Context) (*PresenceKeyHandle, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.registerCount += 1
	key := newTestPresenceKey(self.t, fmt.Sprintf("provider key %d", self.registerCount), self.alg)
	self.keyIdKeys[hex.EncodeToString(key.keyId)] = key
	handle := &PresenceKeyHandle{KeyId: bytes.Clone(key.keyId), Alg: key.alg, PublicKey: bytes.Clone(key.publicKey)}
	if self.attest != nil {
		handle.Attestation = self.attest(key)
	}
	return handle, nil
}

func (self *testPresenceProvider) Holds(keyId []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.keyIdKeys[hex.EncodeToString(keyId)]
	return ok
}

func (self *testPresenceProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.assertCount += 1
	if self.refuse != nil {
		return nil, self.refuse
	}
	key, ok := self.keyIdKeys[hex.EncodeToString(keyId)]
	if !ok {
		return nil, errors.New("no such key")
	}
	if key.webAuthn() {
		evidence, signature := key.assert(self.t, testGoodPresenceAssertion(), message)
		evidence.KeyId = bytes.Clone(keyId)
		evidence.Signature = signature
		return evidence, nil
	}
	digest := sha256.Sum256(message)
	return &bridge.WebAuthnEvidence{KeyId: bytes.Clone(keyId), Signature: key.signDigest(self.t, digest[:])}, nil
}

func (self *testPresenceProvider) Remove(keyId []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.keyIdKeys, hex.EncodeToString(keyId))
	self.removed = append(self.removed, bytes.Clone(keyId))
	return nil
}

// The key of keyId as the provider holds it, its row as a state registered to memberId by signerId would hold it.
func (self *testPresenceProvider) row(keyId []byte, memberId Id, signerId Id) *bridge.KeyRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := self.keyIdKeys[hex.EncodeToString(keyId)]
	return &bridge.KeyRow{
		KeyId: bytes.Clone(key.keyId), MemberId: memberId.Bytes(), Alg: key.alg, PublicKey: bytes.Clone(key.publicKey),
		Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE, Signer: signerId.Bytes(), At: 3,
	}
}

func (self *testPresenceProvider) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.registerCount, self.assertCount
}

// The act authority with live keys per registering device, as §7.9's state keeps them.
type testPresenceAuthority struct {
	*testActAuthority
	keysLock       sync.Mutex
	sidecarIdKeys  map[Id][]*bridge.KeyRow
	coveredByLives bool
}

func (self *testPresenceAuthority) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	self.keysLock.Lock()
	defer self.keysLock.Unlock()
	return slices.Clone(self.sidecarIdKeys[sidecarId])
}

func (self *testPresenceAuthority) PresenceRequired(statement *SidecarStatement) bool {
	self.keysLock.Lock()
	defer self.keysLock.Unlock()
	return 0 < len(self.sidecarIdKeys[statement.SignerId]) && self.covered[statement.Type]
}

func (self *testPresenceAuthority) give(sidecarId Id, row *bridge.KeyRow) {
	self.keysLock.Lock()
	defer self.keysLock.Unlock()
	self.sidecarIdKeys[sidecarId] = append(self.sidecarIdKeys[sidecarId], row)
}

// A consented device of its member, a second device of the member, the per-device authority and a fake authenticator.
type testPresenceWorld struct {
	t         *testing.T
	sidecar   *Sidecar
	authority *testPresenceAuthority
	provider  *testPresenceProvider
	memberId  Id
	sidecarId Id
	otherId   Id
}

func newTestPresenceWorld(t *testing.T, alg bridge.KeyAlg) *testPresenceWorld {
	t.Helper()
	sidecar, actAuthority, _ := newActTestSidecar(t)
	authority := &testPresenceAuthority{testActAuthority: actAuthority, sidecarIdKeys: map[Id][]*bridge.KeyRow{}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	world := &testPresenceWorld{
		t:         t,
		sidecar:   sidecar,
		authority: authority,
		provider:  newTestPresenceProvider(t, alg),
		memberId:  NewId(),
		sidecarId: sidecar.currentIdentity().SidecarId,
		otherId:   NewId(),
	}
	actAuthority.stateLock.Lock()
	for _, sidecarId := range []Id{world.sidecarId, world.otherId} {
		actAuthority.sidecars[sidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: world.memberId.Bytes()}, MemberId: world.memberId}
		actAuthority.consents[[2]Id{sidecarId, world.memberId}] = true
	}
	actAuthority.covered[bridge.SignedType_SIGNED_KEY_REGISTER] = true
	actAuthority.covered[bridge.SignedType_SIGNED_KEY_REVOKE] = true
	actAuthority.stateLock.Unlock()
	return world
}

// Registers a key of the provider's as a live one of sidecarId's, outside any act.
func (self *testPresenceWorld) liveKey(sidecarId Id) []byte {
	self.t.Helper()
	handle, err := self.provider.Register(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	self.authority.give(sidecarId, self.provider.row(handle.KeyId, self.memberId, sidecarId))
	return handle.KeyId
}

// A first key registers on a confirmation alone: its KeyRegister names the member, carries the key's own proof over
// the bytes the identity key signed, and no countersignature, since no live key covered the act.
func TestFirstKeyOnTtyOnly(t *testing.T) {
	for _, alg := range []bridge.KeyAlg{
		bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256,
		bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256,
		bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256,
	} {
		world := newTestPresenceWorld(t, alg)
		key, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		posted := postedStatements(t, world.sidecar)
		if len(posted) != 1 || posted[0].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
			t.Fatalf("%s: %d statements posted", alg, len(posted))
		}
		register := &protocol.KeyRegister{}
		if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPresenceRegistration(register, posted[0]); err != nil {
			t.Errorf("%s: the key's own proof: %v", alg, err)
		}
		identity := world.sidecar.currentIdentity()
		if err := bridge.VerifySigned(posted[0], bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_KEY_REGISTER, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey); err != nil {
			t.Errorf("%s: the identity signature: %v", alg, err)
		}
		if posted[0].GetWebauthn() != nil || !bytes.Equal(register.GetMemberId(), world.memberId.Bytes()) ||
			!bytes.Equal(register.GetKeyId(), key.KeyId) || register.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE ||
			register.GetNotAfter() <= world.sidecar.clock.Now().UnixMilli() {
			t.Errorf("%s: the KeyRegister: %+v", alg, register)
		}
	}
}

// Never harness, nor MCP, nor an unconfirmed call: nothing is asked of the authenticator and nothing is signed.
func TestHarnessCannotRegisterKey(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	for _, origin := range []SidecarActOrigin{SidecarActHook, SidecarActMcp, SidecarActUnconfirmed} {
		if _, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if registerCount, _ := world.provider.counts(); registerCount != 0 || len(postedStatements(t, world.sidecar)) != 0 {
		t.Error("a key was made or a statement signed")
	}
}

// A refused key proof, and a refused countersignature, each sign nothing, and the new key is taken off the
// authenticator.
func TestFailedPromptSignsNothing(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	world.provider.refuse = errors.New("the person cancelled")
	if _, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a refused proof: %v", err)
	}
	if len(postedStatements(t, world.sidecar)) != 0 || len(world.provider.removed) != 1 {
		t.Fatalf("posted %d, removed %d", len(postedStatements(t, world.sidecar)), len(world.provider.removed))
	}
	world.provider.refuse = nil
	world.liveKey(world.sidecarId)
	refused := func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		return nil, errors.New("no biometry")
	}
	if _, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, refused); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a refused countersignature: %v", err)
	}
	if len(postedStatements(t, world.sidecar)) != 0 || len(world.provider.removed) != 2 {
		t.Errorf("posted %d, removed %d", len(postedStatements(t, world.sidecar)), len(world.provider.removed))
	}
}

// A device holding a live presence key registers a second one under that key's countersignature, from the daemon's
// prompt.
func TestSecondKeyIsCountersigned(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	liveKeyId := world.liveKey(world.sidecarId)
	prompt := NewPresencePrompt(world.sidecar, world.provider)
	if _, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, prompt); err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || posted[0].GetWebauthn() == nil || !bytes.Equal(posted[0].GetWebauthn().GetKeyId(), liveKeyId) {
		t.Fatalf("the registration carries no countersignature of the live key: %+v", posted)
	}
	if err := VerifyPresenceCountersignature(posted[0], bridge.SignedPurposeAuthority, world.provider.row(liveKeyId, world.memberId, world.sidecarId)); err != nil {
		t.Errorf("the countersignature: %v", err)
	}
}

// §16.6's remove row: a presence key is removed only from a device that registered a live one of its own, under its
// countersignature; and only a key of the member's.
func TestRemoveNeedsOwnLiveKey(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	otherKeyId := world.liveKey(world.otherId)
	if err := world.sidecar.RevokePresenceKey(t.Context(), otherKeyId, world.provider, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("a device with no live key of its own: %v", err)
	}
	if err := world.sidecar.RevokePresenceKey(t.Context(), []byte("no such key"), world.provider, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Errorf("a key that is not the member's: %v", err)
	}
	world.liveKey(world.sidecarId)
	if err := world.sidecar.RevokePresenceKey(t.Context(), otherKeyId, world.provider, SidecarActHook, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a hook's removal: %v", err)
	}
	if err := world.sidecar.RevokePresenceKey(t.Context(), otherKeyId, world.provider, SidecarActConfirmed, NewPresencePrompt(world.sidecar, world.provider)); err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || posted[0].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REVOKE) || posted[0].GetWebauthn() == nil {
		t.Fatalf("the removal: %+v", posted)
	}
	revoke := &protocol.KeyRevoke{}
	if err := proto.Unmarshal(posted[0].GetBody(), revoke); err != nil || !bytes.Equal(revoke.GetKeyId(), otherKeyId) {
		t.Errorf("the KeyRevoke names %x, %v", revoke.GetKeyId(), err)
	}
	if world.provider.Holds(otherKeyId) {
		t.Error("the removed key stays on this host's authenticator")
	}
	keys, err := world.sidecar.PresenceKeys(world.provider)
	if err != nil || len(keys) != 2 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
}

// A registration signed, its answer lost, waits by its key_id until it lands or its bytes run out, the new key staying
// on the authenticator; and the key a check asks for is one the state holds live, never one that waits.
func TestRegisteredKeyWaitsUntilItLands(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	waiting := func(want [][]byte) {
		t.Helper()
		keyIds, revoked, err := world.sidecar.PendingPresenceKeyIds()
		if err != nil || len(revoked) != 0 || !slices.EqualFunc(keyIds, want, bytes.Equal) {
			t.Fatalf("waiting: %x and %x revoked, %v; want %x", keyIds, revoked, err, want)
		}
	}
	noKey := func() {
		t.Helper()
		if keyId, err := world.sidecar.HeldPresenceKeyId(world.provider); keyId != nil || !errors.Is(err, ErrPresenceNoKey) {
			t.Fatalf("a key to ask for: %x, %v", keyId, err)
		}
	}
	waiting([][]byte{})
	noKey()
	deltaApi := world.sidecar.sidecarApi.Transport().(*absoluteUrlTransport).transport.(*testDeltaApi)
	deltaApi.answers = []string{"lost"}
	key, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil)
	if key == nil || !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a lost answer: %+v, %v", key, err)
	}
	if !world.provider.Holds(key.KeyId) {
		t.Error("the authenticator lost a key whose registration may land")
	}
	waiting([][]byte{key.KeyId})
	noKey()
	world.sidecar.clock.(*identityTestClock).advance(8 * 24 * time.Hour)
	waiting([][]byte{})
	world.sidecar.clock.(*identityTestClock).advance(-8 * 24 * time.Hour)
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	waiting([][]byte{})
	world.authority.give(world.sidecarId, world.provider.row(key.KeyId, world.memberId, world.sidecarId))
	if held, err := world.sidecar.HeldPresenceKeyId(world.provider); err != nil || !bytes.Equal(held, key.KeyId) {
		t.Errorf("the landed key: %x, %v", held, err)
	}
	if _, err := world.sidecar.HeldPresenceKeyId(nil); !errors.Is(err, ErrPresenceUnavailable) {
		t.Errorf("no authenticator: %v", err)
	}
}

// A phone removes its own key under that key's countersignature, and the key leaves the authenticator only once the
// revocation is signed.
func TestRemovePresenceKeyOfThisDevice(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	keyId := world.liveKey(world.sidecarId)
	refused := func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		return nil, errors.New("the person cancelled")
	}
	for _, c := range []struct {
		name   string
		origin SidecarActOrigin
		check  SidecarPresenceCheck
		want   error
	}{
		{name: "a hook", origin: SidecarActHook, check: refused, want: ErrSidecarActMode},
		{name: "a refused check", origin: SidecarActConfirmed, check: refused, want: ErrSidecarActPresence},
		{name: "no check", origin: SidecarActConfirmed, want: ErrSidecarActPresence},
	} {
		if err := world.sidecar.RemovePresenceKey(t.Context(), keyId, world.provider, c.origin, c.check); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(postedStatements(t, world.sidecar)) != 0 || !world.provider.Holds(keyId) {
			t.Fatalf("%s signed a revocation or took the key", c.name)
		}
	}
	deltaApi := world.sidecar.sidecarApi.Transport().(*absoluteUrlTransport).transport.(*testDeltaApi)
	deltaApi.answers = []string{"lost"}
	err := world.sidecar.RemovePresenceKey(t.Context(), keyId, world.provider, SidecarActConfirmed, NewPresencePrompt(world.sidecar, world.provider))
	if !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a lost answer: %v", err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || !bytes.Equal(posted[0].GetWebauthn().GetKeyId(), keyId) || world.provider.Holds(keyId) {
		t.Fatalf("the removal: %+v", posted)
	}
	registered, revoked, err := world.sidecar.PendingPresenceKeyIds()
	if err != nil || len(registered) != 0 || len(revoked) != 1 || !bytes.Equal(revoked[0], keyId) {
		t.Errorf("a revocation on its way: %x and %x, %v", registered, revoked, err)
	}
}

// FS-28's presence case: on a host holding the member's key, the daemon's prompt has this sidecar's own request signed
// as a presence decision, the identity key's double signature with the key's countersignature over the act beside it
// (D-MCP-43), never needing harness_ok.
func TestPromptYieldsChannelPresence(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	keyId := world.liveKey(world.sidecarId)
	approverWorld := &testApproverWorld{t: t, sidecar: world.sidecar, memberId: world.memberId, vaultId: NewId()}
	approverWorld.log = &testApproverLog{logIds: []Id{approverWorld.vaultId}}
	approverWorld.approver = NewApprovalApprover(world.sidecar, approverWorld.log)
	request := approverWorld.put(world.sidecarId, testApproverDnsSet(t, "198.51.100.7"), "")
	daemon := &Daemon{}
	if daemon.PresencePrompt(world.sidecar) != nil {
		t.Error("a prompt with no authenticator set")
	}
	daemon.SetPresenceProvider(world.provider)
	err := approverWorld.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, daemon.PresencePrompt(world.sidecar))
	if err != nil {
		t.Fatal(err)
	}
	decision := approverWorld.lastDecision()
	evidence := decision.Signed.GetWebauthn()
	if decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) || !bytes.Equal(evidence.GetKeyId(), keyId) {
		t.Errorf("the decision: channel %d, key %x", decision.Decision.GetChannel(), evidence.GetKeyId())
	}
	if len(decision.Signed.GetKeyId()) != 0 || !bytes.Equal(decision.Signed.GetSignerId(), world.sidecarId.Bytes()) {
		t.Errorf("the decision is signed by key %x, signer %x", decision.Signed.GetKeyId(), decision.Signed.GetSignerId())
	}
	err = VerifyPresenceSigned(
		decision.Signed,
		ApprovalPurpose,
		bridge.SignedType_SIGNED_APPROVAL_DECISION,
		world.sidecar.currentIdentity().IdentityPublicKey,
		world.provider.row(keyId, world.memberId, world.sidecarId),
	)
	if err != nil {
		t.Errorf("the decision does not verify: %v", err)
	}
}

// An authenticator that runs asked before it answers, as a person who takes their time.
type testAskedPresenceProvider struct {
	*testPresenceProvider
	asked func(ctx context.Context) error
}

func (self *testAskedPresenceProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	if err := self.asked(ctx); err != nil {
		return nil, err
	}
	return self.testPresenceProvider.Assert(ctx, keyId, message)
}

// A control request's prompt: a person who takes longer than the request may is answered, and a request that ended takes
// its prompt down.
func TestPromptWithinARequestIsOutsideItsBound(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	world.liveKey(world.sidecarId)
	daemon := newDispatchTestDaemon(t)
	clock := newPresenceActTestClock()
	daemon.clock = clock
	if daemon.PresencePromptWithin(t.Context(), world.sidecar) != nil {
		t.Error("a prompt with no authenticator set")
	}
	daemon.SetPresenceProvider(&testAskedPresenceProvider{testPresenceProvider: world.provider, asked: func(ctx context.Context) error {
		clock.advance(2 * daemon.settings.Local.RequestTimeout)
		return ctx.Err()
	}})
	_, err, timedOut := daemon.runBounded(func(ctx context.Context) (any, error) {
		if _, err := daemon.PresencePromptWithin(ctx, world.sidecar)([]byte("an act")); err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	})
	if err != nil || timedOut {
		t.Errorf("a person who took twice the request's bound: timed out %t, %v", timedOut, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	daemon.SetPresenceProvider(&testAskedPresenceProvider{testPresenceProvider: world.provider, asked: func(ctx context.Context) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}})
	if _, err := daemon.PresencePromptWithin(ctx, world.sidecar)([]byte("an act")); !errors.Is(err, context.Canceled) {
		t.Errorf("a prompt whose request ended: %v", err)
	}
}

// §16.6's countersign row: each act asks the authenticator afresh, one assertion per prompt, none reused across acts.
func TestFreshContextEachAct(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	world.liveKey(world.sidecarId)
	world.authority.stateLock.Lock()
	world.authority.covered[bridge.SignedType_SIGNED_OWNER_CONFIRM] = true
	world.authority.stateLock.Unlock()
	prompt := NewPresencePrompt(world.sidecar, world.provider)
	_, before := world.provider.counts()
	for range 2 {
		act, err := world.sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: world.otherId.Bytes()}); err != nil {
			t.Fatal(err)
		}
		if _, err := act.Run(t.Context(), prompt); err != nil {
			t.Fatal(err)
		}
	}
	if _, after := world.provider.counts(); after-before != 2 {
		t.Errorf("%d assertions for two acts", after-before)
	}
	for _, signed := range postedStatements(t, world.sidecar) {
		if signed.GetWebauthn() == nil {
			t.Error("an act signed without its countersignature")
		}
	}
}

// A registration carries what its authenticator's client answered as the key's attestation, QD-730's map of a fmt none
// object and the create ceremony's client data, once it verifies. One that fails, another key's, client data from an
// origin off the table, the object with no map around it, or a statement that does not verify, registers nothing,
// never as asserted, and the new key is taken off the authenticator.
func TestRegistrationCarriesOnlyAnAttestationThatVerifies(t *testing.T) {
	cas := newTestAttestCas(t)
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	world.provider.attest = func(key *testPresenceKey) []byte {
		return newTestAttestation(cas, key).attestation(t, "none")
	}
	key, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if key.Label != PresenceLabelAsserted {
		t.Errorf("a fmt none registration's label: %s", key.Label)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	label, err := VerifyPresenceAttestation(register, world.sidecar.clock.Now().UnixMilli())
	if err != nil || label != PresenceLabelAsserted || len(register.GetAttestation()) == 0 || !bytes.Equal(register.GetKeyId(), key.KeyId) {
		t.Errorf("the registered key's attestation, %d bytes: %s, %v", len(register.GetAttestation()), label, err)
	}
	if err := VerifyPresenceRegistration(register, posted[0]); err != nil {
		t.Errorf("the key's own proof beside its attestation: %v", err)
	}

	_, other := testAttestCredentials(t)
	for i, attest := range []func(key *testPresenceKey) []byte{
		func(key *testPresenceKey) []byte { return newTestAttestation(cas, other).attestation(t, "none") },
		func(key *testPresenceKey) []byte {
			clientData := testAttestClientData("webauthn.create", "https://presence.example")
			return newTestAttestation(cas, key).withClientData(clientData).attestation(t, "none")
		},
		func(key *testPresenceKey) []byte { return newTestAttestation(cas, key).none() },
		// a packed statement over another ceremony's client data: no empty pool excuses a signature that fails
		func(key *testPresenceKey) []byte {
			attestation := newTestAttestation(cas, key)
			attestation.signedClientDataHash = bytes.Repeat([]byte{0x5a}, sha256.Size)
			return attestation.attestation(t, "packed")
		},
		// and an apple statement whose certificate is another key's
		func(key *testPresenceKey) []byte {
			attestation := newTestAttestation(cas, key)
			attestation.certificateKey = other
			return attestation.attestation(t, "apple")
		},
	} {
		world.provider.attest = attest
		removedCount := len(world.provider.removed)
		_, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrPresenceKeyInvalid) || !errors.Is(err, ErrPresenceAttestation) {
			t.Errorf("failing attestation %d: %v", i, err)
		}
		if len(postedStatements(t, world.sidecar)) != 1 || len(world.provider.removed) != removedCount+1 {
			t.Errorf("failing attestation %d: posted %d, removed %d", i, len(postedStatements(t, world.sidecar)), len(world.provider.removed)-removedCount)
		}
	}

	// a Secure Enclave key carries none
	enclave := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	enclave.provider.attest = func(key *testPresenceKey) []byte {
		return newTestAttestation(cas, key).attestation(t, "none")
	}
	if _, err := enclave.sidecar.RegisterPresenceKey(t.Context(), enclave.provider, SidecarActConfirmed, nil); !errors.Is(err, ErrPresenceAttestation) {
		t.Errorf("an ecdsa-p256-sha256 key with an attestation: %v", err)
	}
	if len(postedStatements(t, enclave.sidecar)) != 0 {
		t.Error("a statement was signed")
	}
}

// The KeyRegister a registration under roots posted, the one statement its world's sidecar has signed, and the key the
// registration answered.
func registerTestAttestedKey(
	t *testing.T,
	world *testPresenceWorld,
	roots *presenceAttestationRoots,
) (*SidecarPresenceKey, *protocol.KeyRegister) {
	t.Helper()
	key, err := world.sidecar.registerPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil, roots)
	if err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPresenceRegistration(register, posted[0]); err != nil {
		t.Fatalf("the key's own proof beside its attestation: %v", err)
	}
	return key, register
}

// A valid packed statement of a vendor off the release's list registers, labelled asserted (QD-137, QD-885): the
// statement verifies and chains to no listed root, and the KeyRegister carries it whole.
func TestValidPackedStatementOffTheListRegistersAsserted(t *testing.T) {
	cas := newTestAttestCas(t)
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	var carried []byte
	world.provider.attest = func(key *testPresenceKey) []byte {
		attestation := newTestAttestation(cas, key)
		attestation.issuer = cas.software
		carried = attestation.attestation(t, "packed")
		return carried
	}
	key, register := registerTestAttestedKey(t, world, cas.roots())
	if key.Label != PresenceLabelAsserted {
		t.Errorf("the label: %s; want %s", key.Label, PresenceLabelAsserted)
	}
	if !bytes.Equal(register.GetAttestation(), carried) || len(carried) == 0 {
		t.Error("the KeyRegister does not carry the authenticator's statement")
	}
}

// A forged apple statement, a software key's that verifies in every way but its chain, registers nothing while apple's
// root is pinned: no statement is signed, never one labelled asserted, and the key is taken off the authenticator.
func TestForgedAppleStatementWithApplesRootPinnedRefuses(t *testing.T) {
	cas := newTestAttestCas(t)
	for _, format := range testAttestSingleVendorFormats {
		world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		world.provider.attest = func(key *testPresenceKey) []byte {
			attestation := newTestAttestation(cas, key)
			attestation.issuer = cas.software
			return attestation.attestation(t, format)
		}
		key, err := world.sidecar.registerPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil, cas.roots())
		if !errors.Is(err, ErrPresenceKeyInvalid) || !errors.Is(err, ErrPresenceAttestation) || key != nil {
			t.Errorf("%s by a software CA with its root pinned: %+v, %v", format, key, err)
		}
		if len(postedStatements(t, world.sidecar)) != 0 || len(world.provider.removed) != 1 {
			t.Errorf("%s: posted %d, removed %d", format, len(postedStatements(t, world.sidecar)), len(world.provider.removed))
		}
	}
}

// With an empty pool, the release's until QD-137's step pins roots, a statement that verifies registers labelled
// asserted in every format, whichever CA made its chain, through the exported registration.
func TestEmptyPoolRegistersAsserted(t *testing.T) {
	cas := newTestAttestCas(t)
	for _, format := range testAttestChainedFormats {
		for _, issuer := range []*testAttestCa{nil, cas.software} {
			world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
			world.provider.attest = func(key *testPresenceKey) []byte {
				attestation := newTestAttestation(cas, key)
				attestation.issuer = issuer
				return attestation.attestation(t, format)
			}
			key, err := world.sidecar.RegisterPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil)
			if err != nil {
				t.Fatalf("%s, software CA %t: %v", format, issuer != nil, err)
			}
			if key.Label != PresenceLabelAsserted || len(postedStatements(t, world.sidecar)) != 1 {
				t.Errorf("%s, software CA %t: label %s, posted %d", format, issuer != nil, key.Label, len(postedStatements(t, world.sidecar)))
			}
		}
	}
}

// A statement that fails to verify registers nothing, with its format's root pinned and with none pinned alike: each
// format over another ceremony's client data.
func TestStatementThatFailsToVerifyRefuses(t *testing.T) {
	cas := newTestAttestCas(t)
	for _, format := range append(slices.Clone(testAttestChainedFormats), "packed self") {
		for i, roots := range []*presenceAttestationRoots{presenceReleaseAttestationRoots(), cas.roots()} {
			world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
			world.provider.attest = func(key *testPresenceKey) []byte {
				attestation := newTestAttestation(cas, key)
				attestation.signedClientDataHash = bytes.Repeat([]byte{0x5a}, sha256.Size)
				return attestation.attestation(t, format)
			}
			key, err := world.sidecar.registerPresenceKey(t.Context(), world.provider, SidecarActConfirmed, nil, roots)
			if !errors.Is(err, ErrPresenceKeyInvalid) || !errors.Is(err, ErrPresenceAttestation) || key != nil {
				t.Errorf("%s against pools %d: %+v, %v", format, i, key, err)
			}
			if len(postedStatements(t, world.sidecar)) != 0 || len(world.provider.removed) != 1 {
				t.Errorf("%s against pools %d: posted %d, removed %d", format, i, len(postedStatements(t, world.sidecar)), len(world.provider.removed))
			}
		}
	}
}

// A statement chaining to a root the release pins registers labelled attested, in every chained format.
func TestPinnedRootRegistersAttested(t *testing.T) {
	cas := newTestAttestCas(t)
	for _, format := range testAttestChainedFormats {
		world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		world.provider.attest = func(key *testPresenceKey) []byte {
			return newTestAttestation(cas, key).attestation(t, format)
		}
		key, _ := registerTestAttestedKey(t, world, cas.roots())
		if key.Label != PresenceLabelAttested {
			t.Errorf("%s: %s; want %s", format, key.Label, PresenceLabelAttested)
		}
	}
}

// A key registered while its format's pool was empty, labelled asserted, labels attested under a later release that
// pins its root, from the KeyRegister it posted and the time it was registered at alone: no second ceremony, and
// nothing stored but the statement (QD-885).
func TestRegisteredLabelRisesWhenALaterReleasePinsItsRoot(t *testing.T) {
	cas := newTestAttestCas(t)
	for _, format := range testAttestChainedFormats {
		world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		world.provider.attest = func(key *testPresenceKey) []byte {
			return newTestAttestation(cas, key).attestation(t, format)
		}
		key, register := registerTestAttestedKey(t, world, presenceReleaseAttestationRoots())
		if key.Label != PresenceLabelAsserted {
			t.Errorf("%s before its root is pinned: %s", format, key.Label)
		}
		registeredAt := world.sidecar.clock.Now()
		label, err := verifyPresenceRegisterAttestation(register, cas.roots(), DefaultPresenceAttestationSettings(), registeredAt)
		if err != nil || label != PresenceLabelAttested {
			t.Errorf("%s under a release that pins its root: %s, %v", format, label, err)
		}
		if world.provider.registerCount != 1 {
			t.Errorf("%s: %d registrations", format, world.provider.registerCount)
		}
	}
}
