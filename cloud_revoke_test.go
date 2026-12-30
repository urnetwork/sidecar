//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

type cloudRevokeTestEffects struct {
	*revokeTestEffects
	localCommit  func(Id, *bridge.AuthPin)
	confirmation func(CloudRevokeAttempt) (CloudRevokeAttempt, error)
	remove       func(CloudRevokeAttempt) error
}

func (self *cloudRevokeTestEffects) CommitRevocation(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) error {
	err := self.revokeTestEffects.CommitRevocation(ctx, sidecarId, entry)
	if self.localCommit != nil {
		self.localCommit(sidecarId, entry)
	}
	return err
}

func (self *cloudRevokeTestEffects) ConfirmedCloudRevocation(ctx context.Context, attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
	if self.confirmation == nil {
		return CloudRevokeAttempt{}, nil
	}
	return self.confirmation(attempt)
}

func (self *cloudRevokeTestEffects) RevokeCloudAccess(ctx context.Context, attempt CloudRevokeAttempt) error {
	return self.remove(attempt)
}

func cloudRevokeTestEnroll(t *testing.T, sidecar *Sidecar, identity *SidecarIdentity) {
	t.Helper()
	if err := sidecar.instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, ClientId: identity.ClientId,
		Generation: identity.Generation, ConnectInstanceId: NewId(),
	}); err != nil {
		t.Fatal(err)
	}
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	if sidecar.ctx == nil {
		sidecar.ctx = t.Context()
	}
	networkId := identity.NetworkId
	sidecar.networkId = &networkId
	sidecar.identity = identity
	sidecar.lifecycle.generation = identity.Generation
}

func cloudRevokeTestWriteBinding(t *testing.T, sidecar *Sidecar, identity *SidecarIdentity, keys *sidecarIdentityKeys) *SidecarIdentity {
	t.Helper()
	if _, err := sidecar.instance.createKeychain(identity.NetworkId); err != nil {
		t.Fatal(err)
	}
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, ClientId: identity.ClientId,
		Generation: identity.Generation, IssuedAt: sidecar.clock.Now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := persistSidecarIdentity(sidecar.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace), keys, signed)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

type cloudRevokeTestBoundAuthority struct {
	*revokeTestAuthority
	networkId Id
}

func (self *cloudRevokeTestBoundAuthority) NetworkId() Id {
	return self.networkId
}

type cloudRevokeTestAuthority struct {
	*cloudRevokeTestBoundAuthority
}

func (self *cloudRevokeTestAuthority) CloudRevokeSnapshot(signerId, targetId Id, retryPresence *SidecarStatement) CloudRevokeAuthoritySnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.approvalCapableWithLock(signerId) {
		return CloudRevokeAuthoritySnapshot{}
	}
	if self.cloudSnapshotInvalidated == nil {
		self.cloudSnapshotInvalidated = make(chan struct{})
	}
	return CloudRevokeAuthoritySnapshot{
		NetworkId:         self.networkId,
		Pin:               proto.Clone(self.pin).(*bridge.AuthPin),
		Target:            configCloneAclSidecar(self.sidecars[targetId]),
		SignerIdentityKey: bytes.Clone(self.sidecars[signerId].IdentityKey),
		ApprovalCapable:   true,
		PresenceRequired:  retryPresence != nil && 0 < len(self.liveKeys) && self.covered[retryPresence.Type],
		Invalidated:       self.cloudSnapshotInvalidated,
	}
}

func cloudRevokeTestInstallAuthority(t *testing.T, world *revokeTestWorld) {
	t.Helper()
	identity := world.sidecar.currentIdentity()
	// the row names the key by its hash (D-TEAM-44), and the admission carries the key its view resolves
	world.authority.edit(func() {
		admission := world.authority.sidecars[identity.SidecarId]
		admission.Row.IdentityKeySha256 = testSigningKeyHash(identity.IdentityPublicKey)
		admission.IdentityKey = bytes.Clone(identity.IdentityPublicKey)
	})
	authority := &cloudRevokeTestBoundAuthority{revokeTestAuthority: world.authority, networkId: identity.NetworkId}
	t.Cleanup(world.sidecar.InstallAuthority(&cloudRevokeTestAuthority{cloudRevokeTestBoundAuthority: authority}))
}

func newCloudRevokeTestWorld(t *testing.T) *revokeTestWorld {
	t.Helper()
	testStandInsOnly(t)
	world := newRevokeTestWorld(t)
	cloudRevokeTestEnroll(t, world.sidecar, world.sidecar.currentIdentity())
	cloudRevokeTestInstallAuthority(t, world)
	return world
}

// The fake post provides an acknowledgement. The fake follower separately applies its exact pin and target row.
func cloudRevokeTestApply(t *testing.T, world *revokeTestWorld, sidecarId Id, pin *bridge.AuthPin) {
	t.Helper()
	posts := world.posted(t)
	if len(posts) == 0 {
		t.Fatal("fake follower has no posted statement to apply")
	}
	world.editRow(sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = pin.GetVersion() })
	entry := &SidecarAuthorityEntry{Pin: pin, Applied: true, TimeMs: world.clock.Now().UnixMilli()}
	cloudRevokeTestEffect(entry, posts[0], world.selfId)
	world.authority.apply(entry)
}

func cloudRevokeTestEffect(entry *SidecarAuthorityEntry, signed *bridge.Signed, signerId Id) {
	entry.Signed = signed
	entry.Effects = []*SidecarAuthorityEffect{{
		Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: signed.GetBody(),
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}},
	}}
}

// Runs before between a statement's post and its reply. A request without a body posts nothing, as a read of the api's
// limits, and has no such moment.
type cloudRevokeTestTransport struct {
	delta  *testDeltaApi
	before func()
}

func (self *cloudRevokeTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	posted := request.Body != nil
	reply, err := self.delta.RoundTrip(request)
	if posted {
		self.before()
	}
	return reply, err
}

// Bounds a wait that only a hang reaches, so a loaded machine never decides a test.
func cloudRevokeTestWait(t *testing.T) context.Context {
	t.Helper()
	deadline := time.Now().Add(testScaled(30 * time.Second))
	if testDeadline, ok := t.Deadline(); ok && testDeadline.Before(deadline) {
		deadline = testDeadline
	}
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	t.Cleanup(cancel)
	return ctx
}

func cloudRevokeTestPreview(t *testing.T, world *revokeTestWorld, open bool) *DeviceRevokePlan {
	t.Helper()
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, item := range plan.Items {
		if item.Kind != DeviceRevokeKindCloudAccess {
			continue
		}
		if found || item.Effect != DeviceRevokeEffectStands || item.Name != "Cloud access open" || !bytes.Equal(item.Id, world.otherId.Bytes()) {
			t.Fatalf("cloud access item: %+v", item)
		}
		found = true
	}
	if found != open {
		t.Fatalf("cloud access item present = %t, want %t", found, open)
	}
	return plan
}

// The existing confirmed device act hands a landed revocation to the cloud effect after local commit and tracking.
func TestCloudRevokeRemovesIdentityInSameAct(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	initial := cloudRevokeTestPreview(t, world, false)
	stacks := []map[Id]bool{
		{world.otherId: true, world.selfId: true},
		{world.otherId: true, world.selfId: true},
	}
	localEffects := newRevokeTestEffects()
	var receipt CloudRevokeAttempt
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: localEffects,
		localCommit:       func(sidecarId Id, pin *bridge.AuthPin) { cloudRevokeTestApply(t, world, sidecarId, pin) },
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return receipt, nil
		},
		remove: func(attempt CloudRevokeAttempt) error {
			posts := world.posted(t)
			if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
				t.Fatalf("cloud effect before a device revocation: %d posts", len(posts))
			}
			calls, positions := localEffects.snapshot()
			if !slices.Equal(calls, []string{"commit", "track"}) || !slices.Equal(positions, []uint64{attempt.RevokedAt}) {
				t.Fatalf("cloud effect before local effects: %v at %v", calls, positions)
			}
			for _, devices := range stacks {
				delete(devices, attempt.SidecarId)
			}
			receipt = attempt
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	if plan.PlanId != initial.PlanId {
		t.Fatal("cloud status changed the plan id")
	}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActMcp, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed call reached revocation: %v", err)
	}
	if receipt != (CloudRevokeAttempt{}) || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("an unconfirmed call ran effects or posted a statement")
	}
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil {
		t.Fatalf("revocation = %+v, %v", revocation, err)
	}
	want := CloudRevokeAttempt{
		NetworkId: world.sidecar.currentIdentity().NetworkId, SidecarId: world.otherId, RevokedAt: revocation.Entry.GetVersion(),
	}
	if receipt != want {
		t.Fatalf("effect attempt = %+v, want %+v", receipt, want)
	}
	for _, devices := range stacks {
		if devices[world.otherId] || !devices[world.selfId] {
			t.Fatalf("wrong identities remain in a stack: %v", devices)
		}
	}
	cloudRevokeTestPreview(t, world, false)
}

// A network-bound authority with the ordinary revoke reads can still land a local revoke.
func TestCloudRevokeAuthorityWithoutSnapshotKeepsCloudOpen(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	core := world.sidecar
	networkId := core.currentIdentity().NetworkId
	t.Cleanup(core.InstallAuthority(&cloudRevokeTestBoundAuthority{revokeTestAuthority: world.authority, networkId: networkId}))
	local := newRevokeTestEffects()
	var reads, removals int
	t.Cleanup(core.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: local,
		localCommit:       func(sidecarId Id, pin *bridge.AuthPin) { cloudRevokeTestApply(t, world, sidecarId, pin) },
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			reads++
			return attempt, nil
		},
		remove: func(CloudRevokeAttempt) error {
			removals++
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	revocation, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil {
		t.Fatalf("local revocation = %+v, %v", revocation, err)
	}
	if calls, positions := local.snapshot(); !slices.Equal(calls, []string{"commit", "track"}) ||
		!slices.Equal(positions, []uint64{revocation.Entry.GetVersion()}) {
		t.Fatalf("local effects = %v at %v", calls, positions)
	}
	cloudRevokeTestPreview(t, world, true)
	if reads != 0 || removals != 0 {
		t.Fatalf("authority without a snapshot reached %d confirmation reads and %d removals", reads, removals)
	}
}

// A failure or an acknowledgement without current evidence keeps cloud access open. The standing entry allows a
// confirmed retry of the same attempt and skips calls after the exact durable confirmation is available.
func TestCloudRevokeCloudAccessOpenUntilConfirmed(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var attempts []CloudRevokeAttempt
	var receipt CloudRevokeAttempt
	var receiptErr error
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		localCommit:       func(sidecarId Id, pin *bridge.AuthPin) { cloudRevokeTestApply(t, world, sidecarId, pin) },
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return receipt, receiptErr
		},
		remove: func(attempt CloudRevokeAttempt) error {
			attempts = append(attempts, attempt)
			if len(attempts) == 1 {
				return errors.New("synthetic incomplete removal")
			}
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil || len(attempts) != 1 {
		t.Fatalf("the local revocation did not stand beside the cloud failure: %+v, %v, %v", revocation, err, attempts)
	}
	attempt := attempts[0]
	retry := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), retry.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(attempts, []CloudRevokeAttempt{attempt, attempt}) || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatalf("retry did not reuse the standing revocation: %v, %d posts", attempts, len(world.deltaApi.postsSoFar()))
	}
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.RevokedAt++
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.NetworkId = NewId()
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receipt.SidecarId = NewId()
	cloudRevokeTestPreview(t, world, true)
	receipt = attempt
	receiptErr = errors.New("synthetic inventory unavailable")
	cloudRevokeTestPreview(t, world, true)
	receiptErr = nil
	retry = cloudRevokeTestPreview(t, world, false)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), retry.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatal("the confirmed attempt ran again")
	}
}

// A confirmation read from an effect that was replaced during the read cannot clear the row.
func TestCloudRevokeReplacedEffectLeavesAccessOpen(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	replacement := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			return attempt, nil
		},
	}
	var uninstallReplacement func()
	old := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		confirmation: func(attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
			uninstallReplacement = world.sidecar.InstallRevokeEffects(replacement)
			t.Cleanup(uninstallReplacement)
			return attempt, nil
		},
	}
	uninstall := world.sidecar.InstallRevokeEffects(old)
	t.Cleanup(uninstall)
	cloudRevokeTestPreview(t, world, true)
	uninstall()
	cloudRevokeTestPreview(t, world, false)
	uninstallReplacement()
	cloudRevokeTestPreview(t, world, true)
}

// A second confirmed retry arriving while the first effect runs has no new cloud request or local post to make.
func TestCloudRevokeCoalescesOverlappingRetry(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls int
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			if calls != 1 {
				t.Fatalf("overlapping cloud call: %+v", attempt)
			}
			second := cloudRevokeTestPreview(t, world, true)
			if _, err := world.sidecar.RevokeDevicePlan(t.Context(), second.PlanId, nil, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("overlapping retry made %d cloud calls and %d posts", calls, len(world.deltaApi.postsSoFar()))
	}
}

// A pending post runs the effect only when the existing revoke watch receives the applied entry.
func TestCloudRevokeWaitsForAppliedRevocation(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	attempts := make(chan CloudRevokeAttempt, 1)
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	world.deltaApi.answers = []string{"lost"}
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrSidecarActPending) || revocation == nil || !revocation.Pending || revocation.Entry != nil {
		t.Fatalf("revocation with a lost reply: %+v, %v", revocation, err)
	}
	select {
	case attempt := <-attempts:
		t.Fatalf("pending revocation ran the cloud effect: %+v", attempt)
	default:
	}
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := world.posted(t)
	if len(posts) != 2 || !proto.Equal(posts[0], posts[1]) {
		t.Fatalf("lost post had %d copies or changed on retry", len(posts))
	}
	applied := world.apply(func(entry *SidecarAuthorityEntry) {
		world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
		cloudRevokeTestEffect(entry, posts[0], world.selfId)
	})
	select {
	case attempt := <-attempts:
		if attempt.SidecarId != world.otherId || attempt.RevokedAt != applied.Pin.GetVersion() {
			t.Fatalf("the effect did not use the applied entry: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the applied revocation did not run the cloud effect")
	}
	cloudRevokeTestPreview(t, world, true)
}

func TestCloudRevokeContinuesAfterAcknowledgementBeforeApply(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	attempts := make(chan CloudRevokeAttempt, 1)
	local := newRevokeTestEffects()
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: local,
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil {
		t.Fatalf("revocation = %+v, %v", revocation, err)
	}
	if calls, _ := local.snapshot(); !slices.Equal(calls, []string{"commit", "track"}) {
		t.Fatalf("local effects at acknowledgement: %v", calls)
	}
	select {
	case attempt := <-attempts:
		t.Fatalf("cloud effect ran on an unverified acknowledgement: %+v", attempt)
	default:
	}
	cloudRevokeTestApply(t, world, world.otherId, revocation.Entry)
	select {
	case attempt := <-attempts:
		if attempt.SidecarId != world.otherId || attempt.RevokedAt != revocation.Entry.GetVersion() {
			t.Fatalf("cloud effect used the wrong entry: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the later verified apply did not continue the original act")
	}
	if calls, _ := local.snapshot(); !slices.Equal(calls, []string{"commit", "track"}) {
		t.Fatalf("the later apply repeated local effects: %v", calls)
	}
}

func TestCloudRevokeKeepsApplyBeforeLostReply(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	attempts := make(chan CloudRevokeAttempt, 1)
	local := newRevokeTestEffects()
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: local,
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}))
	var applied *SidecarAuthorityEntry
	api, err := newSidecarApi(world.sidecar.settings, &cloudRevokeTestTransport{
		delta: world.deltaApi,
		before: func() {
			posts := world.posted(t)
			applied = world.apply(func(entry *SidecarAuthorityEntry) {
				world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
				cloudRevokeTestEffect(entry, posts[0], world.selfId)
			})
			if calls, _ := local.snapshot(); len(calls) != 0 {
				t.Fatalf("local effects ran before the post's outcome: %v", calls)
			}
		},
	}, world.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-token-for-the-lost-reply-fixture")
	world.sidecar.sidecarApi = api
	world.deltaApi.answers = []string{"lost"}
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the HTTP reply was scripted to be lost: %v", err)
	}
	select {
	case attempt := <-attempts:
		if applied == nil || attempt.RevokedAt != applied.Pin.GetVersion() || len(world.deltaApi.postsSoFar()) != 1 {
			t.Fatalf("early applied attempt required another post or used a different entry: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the early apply was lost with the POST reply")
	}
	if calls, _ := local.snapshot(); !slices.Equal(calls, []string{"commit", "track"}) {
		t.Fatalf("local effects did not finish before the cloud effect: %v", calls)
	}
}

// A verified landing at one pin outranks a different acknowledgement for watcher custody. The valid standing
// revocation can still be acted on by a separately confirmed retry.
func TestCloudRevokeRetiresConflictingAcknowledgement(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var calls []CloudRevokeAttempt
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls = append(calls, attempt)
			return nil
		},
	}))
	var applied *SidecarAuthorityEntry
	api, err := newSidecarApi(world.sidecar.settings, &cloudRevokeTestTransport{
		delta: world.deltaApi,
		before: func() {
			posts := world.posted(t)
			applied = world.apply(func(entry *SidecarAuthorityEntry) {
				world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
				cloudRevokeTestEffect(entry, posts[0], world.selfId)
			})
		},
	}, world.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-token-for-the-conflicting-acknowledgement-fixture")
	world.sidecar.sidecarApi = api
	plan := cloudRevokeTestPreview(t, world, true)
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation == nil || revocation.Entry == nil || applied == nil || proto.Equal(revocation.Entry, applied.Pin) {
		t.Fatalf("expected different applied and acknowledged pins: %+v, %+v, %v", applied, revocation, err)
	}
	if len(calls) != 0 || len(world.sidecar.revokeWatches.watches) != 0 {
		t.Fatalf("conflict made %d cloud calls and retained %d watches", len(calls), len(world.sidecar.revokeWatches.watches))
	}
	if !proto.Equal(world.authority.Pin(), applied.Pin) {
		t.Fatal("conflicting acknowledgement changed the verified pin")
	}
	plan = cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].RevokedAt != applied.Pin.GetVersion() || len(world.deltaApi.postsSoFar()) != 1 {
		t.Fatalf("verified standing retry: %+v after %d posts", calls, len(world.deltaApi.postsSoFar()))
	}
}

func TestCloudRevokeKeepsExactWatchAfterDifferentStatement(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	standing := world.n
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = standing })
	attempts := make(chan CloudRevokeAttempt, 1)
	local := newRevokeTestEffects()
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: local,
		remove: func(attempt CloudRevokeAttempt) error {
			attempts <- attempt
			return nil
		},
	}))
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeCompromise, time.Time{}, standing)
	if err != nil {
		t.Fatal(err)
	}
	world.deltaApi.answers = []string{"lost"}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("expected the exact act to be pending: %v", err)
	}
	exact := world.posted(t)[0]
	statement := &bridge.SidecarRevoke{}
	postedBody(t, exact, statement)
	statement.Header.Nonce[0] ^= 0x80
	otherBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	other, err := world.sidecar.Sign(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_REVOKE, otherBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	earlier := world.apply(func(entry *SidecarAuthorityEntry) { cloudRevokeTestEffect(entry, other, world.selfId) })
	select {
	case <-local.done:
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the same-target entry did not run the existing local effects")
	}
	select {
	case attempt := <-attempts:
		t.Fatalf("a different body ran the cloud effect: %+v", attempt)
	default:
	}
	world.apply(func(entry *SidecarAuthorityEntry) { cloudRevokeTestEffect(entry, exact, world.selfId) })
	select {
	case attempt := <-attempts:
		if attempt.RevokedAt != standing {
			t.Fatalf("the exact effect moved the standing revocation: %+v", attempt)
		}
	case <-cloudRevokeTestWait(t).Done():
		t.Fatal("the same-target entry consumed the exact cloud watch")
	}
	if calls, positions := local.snapshot(); !slices.Equal(calls, []string{"commit", "track"}) ||
		!slices.Equal(positions, []uint64{earlier.Pin.GetVersion()}) {
		t.Fatalf("the cloud continuation changed local effects: %v at %v", calls, positions)
	}
}

// A plan survives both a fresh copy of the committed identity and a run-loop reconciliation that keeps it.
func TestCloudRevokeSurvivesReconcileIdentityRefresh(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls int
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	identity := func() *SidecarIdentity {
		world.sidecar.stateLock.Lock()
		defer world.sidecar.stateLock.Unlock()
		identity := world.sidecar.identity
		world.sidecar.generation = &sidecarGeneration{generation: identity.Generation}
		return identity
	}()
	secrets := world.sidecar.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace)
	if err := world.sidecar.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	reloaded := world.sidecar.cloudRevokeEnrollmentSnapshot().identity
	if reloaded == nil || reloaded == identity || !reloaded.equal(identity) {
		t.Fatal("adoption did not reload an equivalent copy of the committed identity")
	}
	world.sidecar.reconcileOpen()
	if world.sidecar.cloudRevokeEnrollmentSnapshot().identity != reloaded {
		t.Fatal("reconciliation replaced the unchanged identity")
	}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || calls != 1 {
		t.Fatalf("same-binding refresh invalidated the plan or effect: %v with %d calls", err, calls)
	}
	cloudRevokeTestPreview(t, world, true)
	func() {
		world.sidecar.stateLock.Lock()
		defer world.sidecar.stateLock.Unlock()
		network := *world.sidecar.networkId
		world.sidecar.networkId = &network
	}()
	cloudRevokeTestPreview(t, world, false)
}

// An interrupted binding update can leave the old in-memory identity and committed row together after the
// enrollment writer has unlocked. The signed identity in the keychain already belongs to the next generation.
func TestCloudRevokeRejectsKeychainBindingAheadOfCachedEnrollment(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls int
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	core := world.sidecar
	old := core.cloudRevokeEnrollment()
	func() {
		core.enrollLock.Lock()
		defer core.enrollLock.Unlock()
		secrets := core.instance.secrets(old.identity.NetworkId, sidecarCoreSecretsNamespace)
		resident, err := loadSidecarIdentity(secrets)
		if err != nil {
			t.Fatal(err)
		}
		defer resident.keys.erase()
		keys, err := resident.keys.withNewClientKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer keys.erase()
		next := old.identity.clone()
		next.ClientId, next.Generation = NewId(), next.Generation+1
		cloudRevokeTestWriteBinding(t, core, next, keys)
	}()
	if !old.matches(core.cloudRevokeEnrollment()) {
		t.Fatal("fixture changed the cached enrollment or the committed row")
	}
	if _, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || calls != 0 {
		t.Fatalf("interrupted binding update: %v with %d cloud calls", err, calls)
	}
	cloudRevokeTestPreview(t, world, true)
}

// The case: different network.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentNetwork(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different network")
}

// The case: different sidecar.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentSidecar(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different sidecar")
}

// The case: different client.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentClient(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different client")
}

// The case: different generation.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentGeneration(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different generation")
}

// The case: different identity key.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentIdentityKey(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different identity key")
}

// The case: different client key.
func TestCloudRevokeRequiresExactSignedKeychainBindingDifferentClientKey(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "different client key")
}

// The case: invalid identity signature.
func TestCloudRevokeRequiresExactSignedKeychainBindingInvalidIdentitySignature(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "invalid identity signature")
}

// The case: invalid client signature.
func TestCloudRevokeRequiresExactSignedKeychainBindingInvalidClientSignature(t *testing.T) {
	cloudRevokeTestExactSignedKeychainBinding(t, "invalid client signature")
}

// A matching outer record still needs both signatures over the exact authorized binding.
// Each case changes one part of the binding, or one of its two signatures, and expects no cloud call.
func cloudRevokeTestExactSignedKeychainBinding(t *testing.T, scenario string) {
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	var calls int
	t.Cleanup(world.sidecar.InstallRevokeEffects(&cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}))
	plan := cloudRevokeTestPreview(t, world, true)
	core := world.sidecar
	enrollment := core.cloudRevokeEnrollment()
	secrets := core.instance.secrets(enrollment.identity.NetworkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	binding, err := VerifySidecarIdentityBinding(record.binding)
	if err != nil {
		t.Fatal(err)
	}
	invalidSignature := scenario == "invalid identity signature" || scenario == "invalid client signature"
	if invalidSignature {
		wrapper, _ := splitTestBinding(t, record.binding)
		if scenario == "invalid identity signature" {
			wrapper.IdentitySignature[0] ^= 1
		} else {
			wrapper.ClientSignature[0] ^= 1
		}
		record.binding, err = proto.MarshalOptions{Deterministic: true}.Marshal(wrapper)
	} else {
		identitySeed, clientSeed := record.keys.identitySeed, record.keys.clientKeySeed
		switch scenario {
		case "different network":
			binding.NetworkId = NewId()
		case "different sidecar":
			binding.SidecarId = NewId()
		case "different client":
			binding.ClientId = NewId()
		case "different generation":
			binding.Generation++
		case "different identity key":
			identitySeed = bytes.Clone(identitySeed)
			identitySeed[0] ^= 1
			binding.IdentityPublicKey = nil
			defer clear(identitySeed)
		case "different client key":
			clientSeed = bytes.Clone(clientSeed)
			clientSeed[0] ^= 1
			binding.ClientPublicKey = nil
			defer clear(clientSeed)
		}
		record.binding, err = NewSidecarIdentityBinding(binding, identitySeed, clientSeed)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySidecarIdentityBinding(record.binding); invalidSignature != (err != nil) {
		t.Fatalf("unexpected verification result for fixture: %v", err)
	}
	encoded := record.encode()
	if err := secrets.Put(sidecarIdentityRecordName, encoded); err != nil {
		clear(encoded)
		t.Fatal(err)
	}
	clear(encoded)
	outer, err := loadSidecarIdentity(secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer outer.keys.erase()
	if !enrollment.matchesBinding(outer.identity) || !enrollment.matches(core.cloudRevokeEnrollment()) {
		t.Fatalf("%s: fixture changed the outer record or enrolled scope", scenario)
	}
	if _, err := core.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || calls != 0 {
		t.Fatalf("%s: standing retry returned %v and made %d cloud calls", scenario, err, calls)
	}
	cloudRevokeTestPreview(t, world, true)
}

// A post's acknowledgement cannot authorize cloud cleanup without the original authority's matching standing row.
func TestCloudRevokeRequiresVerifiedStandingTarget(t *testing.T) {
	for _, scenario := range []string{"no authority", "no target", "different standing position", "unapplied acknowledgement", "different verified pin", "refused generation"} {
		world := newCloudRevokeTestWorld(t)
		var calls int
		effects := &cloudRevokeTestEffects{
			revokeTestEffects: newRevokeTestEffects(),
			localCommit: func(sidecarId Id, pin *bridge.AuthPin) {
				if scenario != "unapplied acknowledgement" {
					cloudRevokeTestApply(t, world, sidecarId, pin)
				}
				switch scenario {
				case "no authority":
					t.Cleanup(world.sidecar.InstallAuthority(nil))
				case "no target":
					world.authority.edit(func() { delete(world.authority.sidecars, sidecarId) })
				case "different standing position":
					world.editRow(sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt-- })
				case "different verified pin":
					otherPin := &bridge.AuthPin{Version: pin.GetVersion(), Chain: countingBytes(0x50, 32)}
					world.authority.apply(&SidecarAuthorityEntry{Pin: otherPin, Applied: true})
				case "refused generation":
					world.sidecar.generationRefused(world.sidecar.currentIdentity().Generation)
				}
			},
			remove: func(attempt CloudRevokeAttempt) error {
				calls++
				return nil
			},
		}
		t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
		plan := cloudRevokeTestPreview(t, world, true)
		revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
		if err != nil || revocation == nil || revocation.Entry == nil || calls != 0 {
			t.Fatalf("%s: revocation = %+v, %v with %d cloud calls", scenario, revocation, err, calls)
		}
	}
}

// Re-enrolling the same handle while the local callbacks run neither moves the old action nor carries the old
// network's cloud status into the new enrollment.
func TestCloudRevokeRePairKeepsOriginalScope(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var oldCalls, newCalls int
	var newNetworkId Id
	replacement := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			newCalls++
			if attempt.NetworkId != newNetworkId || attempt.SidecarId != world.otherId {
				t.Fatalf("replacement effect received %+v", attempt)
			}
			return nil
		},
	}
	original := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		localCommit: func(sidecarId Id, pin *bridge.AuthPin) {
			cloudRevokeTestApply(t, world, sidecarId, pin)
			identity := world.sidecar.currentIdentity()
			identity.NetworkId, identity.ClientId = NewId(), NewId()
			identity.Generation++
			keys, err := newSidecarIdentityKeys(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			defer keys.erase()
			identity = cloudRevokeTestWriteBinding(t, world.sidecar, identity, keys)
			newNetworkId = identity.NetworkId
			cloudRevokeTestEnroll(t, world.sidecar, identity)
			world.authority = newRevokeTestAuthority(newTestActAuthority())
			world.admit(world.selfId, world.memberId, 3)
			world.admit(world.otherId, world.memberId, 7)
			world.authority.edit(func() { world.authority.consents[[2]Id{world.selfId, world.memberId}] = true })
			replacementPin := &bridge.AuthPin{Version: pin.GetVersion() + 1, Chain: countingBytes(0x70, 32)}
			world.editRow(sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = replacementPin.GetVersion() })
			world.authority.apply(&SidecarAuthorityEntry{Pin: replacementPin, Applied: true})
			cloudRevokeTestInstallAuthority(t, world)
			cloudRevokeTestPreview(t, world, false)
			t.Cleanup(world.sidecar.InstallRevokeEffects(replacement))
		},
		remove: func(attempt CloudRevokeAttempt) error {
			oldCalls++
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(original))
	plan := cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if oldCalls != 0 || newCalls != 0 {
		t.Fatalf("the old action ran after re-pairing: old calls %d, new calls %d", oldCalls, newCalls)
	}
	plan = cloudRevokeTestPreview(t, world, true)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil || newCalls != 1 {
		t.Fatalf("a newly confirmed standing retry made %d calls: %v", newCalls, err)
	}
}

// A watcher captures the original confirmed statement. A later enrollment cannot use even that exact applied
// statement as its own authority to remove cloud access.
func TestCloudRevokeDelayedEffectKeepsOriginalScope(t *testing.T) {
	world := newCloudRevokeTestWorld(t)
	var calls int
	effects := &cloudRevokeTestEffects{
		revokeTestEffects: newRevokeTestEffects(),
		remove: func(attempt CloudRevokeAttempt) error {
			calls++
			return nil
		},
	}
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	plan := cloudRevokeTestPreview(t, world, true)
	world.deltaApi.answers = []string{"lost"}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("expected the original act to be pending: %v", err)
	}
	watches := func() []*sidecarRevokeWatch {
		world.sidecar.revokePlans.stateLock.Lock()
		defer world.sidecar.revokePlans.stateLock.Unlock()
		return slices.Clone(world.sidecar.revokeWatches.watches)
	}()
	posts := world.posted(t)
	if len(watches) != 1 || len(posts) != 1 {
		t.Fatalf("pending act left %d watches and %d posts", len(watches), len(posts))
	}
	entry := &SidecarAuthorityEntry{
		Pin: &bridge.AuthPin{Version: world.n + 1, Chain: countingBytes(0x24, 32)}, Applied: true, Signed: posts[0],
	}
	effect := &SidecarAuthorityEffect{
		Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: posts[0].GetBody(),
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: world.selfId}},
	}
	authority := world.sidecar.authority()
	unrelated := *effect
	statement := &bridge.SidecarRevoke{}
	postedBody(t, posts[0], statement)
	statement.Header.Nonce[0] ^= 0x80
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	unrelated.Body = body
	if got := watches[0].cloud.applied(authority, entry, &unrelated); got.scope.enrollment.identity != nil {
		t.Fatal("watch accepted a different statement")
	}

	cloud := watches[0].cloud.applied(authority, entry, effect)
	if cloud.scope.enrollment.identity == nil {
		t.Fatal("watch lost the exact statement's original enrollment")
	}
	identity := world.sidecar.currentIdentity()
	identity.NetworkId, identity.ClientId = NewId(), NewId()
	identity.Generation++
	cloudRevokeTestEnroll(t, world.sidecar, identity)
	t.Cleanup(world.sidecar.InstallAuthority(nil))
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	world.sidecar.runCloudRevoke(t.Context(), cloud, entry.Pin)
	if calls != 0 {
		t.Fatal("a late callback dispatched to the replacement enrollment")
	}
}
