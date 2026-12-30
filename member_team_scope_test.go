//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A committed synthetic enrollment and genuine signed config, with no provider.
func newTestMemberTeamScope(t *testing.T) (*Sidecar, *MemberReplica, *testConfigNet, *MemberTeamScope) {
	t.Helper()
	net := newTestConfigNet(t)
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, net.ownerMemberId, net.owner)
	follower := replica.follower
	client := follower.client
	client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	client.ctx, client.cancel = context.WithCancel(follower.ctx)
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !scope.Current() {
		t.Fatalf("the enrolled member could not capture its verified state: %v", err)
	}
	return core, replica, net, scope
}

// The bound member's role comes from the signed config row.
func TestMemberTeamScopeCapturesSignedRole(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	if role, ok := scope.MemberRole(net.ownerMemberId); !ok || role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatalf("the signed owner role was %v, %t", role, ok)
	}
	other := testConfigId("unlisted team member")
	if _, ok := scope.MemberRole(other); ok {
		t.Fatal("an unlisted member acquired a signed role")
	}
	if result, err := core.CaptureMemberTeamScope(t.Context(), other); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another member's admission was %v, %v", result, err)
	}
}

// Pin advancement retires a read even if the member's role was unchanged.
func TestMemberTeamScopeRefusesAnAdvancedHead(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	memberId, _ := net.consentedMember("new member after the read opened")
	if scope.Current() {
		t.Fatal("a cached page could publish under a later head")
	}
	current, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !current.Current() {
		t.Fatalf("the new head did not give the owner a new scope: %v", err)
	}
	if _, ok := current.MemberRole(memberId); !ok {
		t.Fatal("the new scope did not reflect the signed new member")
	}
}

// A device names its own member from its admission, and none before it and once it is revoked.
func TestOwnMemberId(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	if memberId, ok := core.OwnMemberId(); !ok || memberId != net.ownerMemberId {
		t.Fatalf("the enrolled device names %s, %t", memberId, ok)
	}
	if role, _ := core.OwnRole(); role != "owner" {
		t.Fatalf("the Owner's device says %q", role)
	}
	other := newTestSidecar(t)
	if memberId, ok := other.OwnMemberId(); ok || memberId != (Id{}) {
		t.Fatalf("a device that was never admitted names %s", memberId)
	}
	if role, shared := other.OwnRole(); role != "" || shared {
		t.Fatalf("a device that was never admitted says %q", role)
	}
	tablet := net.device("owner's tablet", net.ownerMemberId)
	net.admitDevice(net.owner, tablet, 0)
	net.mustPost(tablet, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if memberId, ok := core.OwnMemberId(); ok {
		t.Fatalf("the revoked device names %s", memberId)
	}
}

// DUE-19 to DUE-25. The enrollment a scope pinned stands under a later head and beside a keychain write, for the links
// opened with it, and ends with this device's own admission.
func TestMemberTeamScopeStandsUnderALaterHead(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.member)
	if err != nil || scope.standing() != net.log.State() {
		t.Fatalf("a current scope doesn't stand: %v", err)
	}
	net.admitRemoteHarnessDevice("tablet")
	scope.keychain.persistLock.Lock()
	current, state := scope.Current(), scope.standing()
	scope.keychain.persistLock.Unlock()
	if current || state == nil || state != net.log.State() {
		t.Fatalf("under a later head and a busy keychain the scope is current %t and stands under %v", current, state)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: net.sponsorDevice.sidecarId.Bytes(), SuspendId: testConfigId("scope suspension").Bytes(),
	})
	if scope.standing() != nil {
		t.Fatal("the scope stands though this device is suspended")
	}
}

// A locked instance, terminated generation or dead config cannot authorize a cached result.
func TestMemberTeamScopeRefusesRetiredAuthority(t *testing.T) {
	for _, test := range []struct {
		name   string
		retire func(*Sidecar, *MemberReplica)
	}{
		{name: "instance lock", retire: func(core *Sidecar, _ *MemberReplica) { core.instance.Lock() }},
		{name: "generation end", retire: func(core *Sidecar, _ *MemberReplica) { core.generationRefused(core.Identity().Generation) }},
		{name: "client close", retire: func(_ *Sidecar, replica *MemberReplica) { replica.follower.client.Close() }},
		{name: "replica close", retire: func(_ *Sidecar, replica *MemberReplica) { replica.Close() }},
		{name: "fallback fork", retire: func(_ *Sidecar, replica *MemberReplica) {
			replica.follower.client.configLog.Load().stopAtFork(&ConfigForkError{Reason: "synthetic fork"})
		}},
	} {
		core, replica, net, scope := newTestMemberTeamScope(t)
		test.retire(core, replica)
		if scope.Current() || scope.standing() != nil {
			t.Fatalf("%s left the old scope current", test.name)
		}
		if result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Fatalf("%s acquired another scope: %v, %v", test.name, result, err)
		}
	}
}

// A synchronous genesis alarm invalidates the old scope before unloading its installed authority.
func TestMemberTeamScopeRefusesDuringGenesisAlarm(t *testing.T) {
	core, replica, net, scope := newTestMemberTeamScope(t)
	follower := replica.follower
	observed := false
	remove := core.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == SidecarHeadAlarmFork {
			observed = true
			if follower.Client() != scope.client {
				t.Fatal("the callback ran after the original standing client was removed")
			}
			if scope.Current() || scope.standing() != nil {
				t.Fatal("the committed scope survived a genesis refusal during its alarm")
			}
		}
	})
	defer remove()
	follower.refuseGenesis(bridge.GenesisChain(net.signedGenesis), [32]byte{1})
	if !observed {
		t.Fatal("the synthetic mismatch produced no alarm")
	}
}

// A core as ur daemon hosts it: its running generation and its config component, with no member replica in front.
func newTestDaemonMemberTeamScope(t *testing.T) (*Sidecar, *MemberReplica, *testConfigNet, *MemberTeamScope) {
	t.Helper()
	core, replica, net, former := newTestMemberTeamScope(t)
	follower, client := replica.follower, replica.follower.client
	follower.ctx, follower.cancel = context.WithCancel(core.runningGeneration().ctx)
	client.ctx, client.cancel = context.WithCancel(follower.ctx)
	core.memberReplica = nil
	if former.Current() {
		t.Fatal("a scope of the replica stands without it")
	}
	scope, err := core.captureDaemonMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !scope.Current() {
		t.Fatalf("the hosted network's enrolled member has no scope: %v", err)
	}
	return core, replica, net, scope
}

// ur daemon opens no member replica, and its network's member still has a scope in the daemon's own form, which the Team
// read and a program's export and share that a person's control session asks for pin. Another member has none, and the
// scope ends with the generation, and where an app's replica takes its place.
func TestMemberTeamScopeStandsOnADaemonsGeneration(t *testing.T) {
	core, _, net, scope := newTestDaemonMemberTeamScope(t)
	if role, ok := scope.MemberRole(net.ownerMemberId); !ok || role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatalf("the signed owner role was %v, %t", role, ok)
	}
	if result, err := core.captureDaemonMemberTeamScope(t.Context(), testConfigId("unlisted team member")); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another member's admission was %v, %v", result, err)
	}
	core.generationRefused(core.Identity().Generation)
	if scope.Current() {
		t.Fatal("the scope outlived its generation")
	}
	if result, err := core.captureDaemonMemberTeamScope(t.Context(), net.ownerMemberId); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("an ended generation acquired a scope: %v, %v", result, err)
	}

	core, replica, _, scope := newTestDaemonMemberTeamScope(t)
	core.memberReplica = replica
	if scope.Current() {
		t.Fatal("the generation's scope stands behind a replica")
	}
}

// A writer's durable boundary and loss of the enrolled binding both fence publication.
func TestMemberTeamScopePinsTheCommittedKeychainRecord(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	scope.keychain.persistLock.Lock()
	current := scope.Current()
	scope.keychain.persistLock.Unlock()
	if current || !scope.Current() {
		t.Fatal("a busy keychain writer did not suspend publication")
	}
	if err := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace).Delete(sidecarIdentityRecordName); err != nil {
		t.Fatal(err)
	}
	if scope.Current() || scope.standing() != nil {
		t.Fatal("a former record still authorized publication")
	}
	if result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the identity-less owner acquired a scope: %v, %v", result, err)
	}
}

// A held lock is no answer about the member: the capture says busy, and answers once the lock is free.
func TestMemberTeamScopeSaysBusyForAHeldLock(t *testing.T) {
	core, replica, net, scope := newTestMemberTeamScope(t)
	for _, held := range []struct {
		name string
		lock sync.Locker
	}{
		{name: "enrollment", lock: &core.enrollLock},
		{name: "member replica", lock: &core.memberReplicaLock},
		{name: "sidecar", lock: &core.stateLock},
		{name: "authorities", lock: &core.authorities.stateLock},
		{name: "instance", lock: &core.instance.stateLock},
		{name: "instance operation", lock: &core.instance.operationLock},
		{name: "keychain writer", lock: &scope.keychain.persistLock},
		{name: "follower", lock: &replica.follower.stateLock},
		{name: "follower state", lock: &replica.follower.state.stateLock},
	} {
		held.lock.Lock()
		result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
		held.lock.Unlock()
		if result != nil || !errors.Is(err, ErrMemberTeamScopeBusy) || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("a capture under the held %s lock answered %v, %v", held.name, result, err)
		}
		if result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); err != nil || !result.Current() {
			t.Fatalf("the capture after the %s lock was let go: %v", held.name, err)
		}
	}
}

// A capture and a check of the scope, which every link to another device makes, share the replica with others that look
// at it: neither is busy for a look, and a run's start beside one still finds its vault's client.
func TestMemberTeamScopeSharesTheReplicaWithOtherLooks(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	core.memberReplicaLock.RLock()
	captured, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	isCurrent := scope.Current()
	core.memberReplicaLock.RUnlock()
	if err != nil || !captured.Current() || !isCurrent {
		t.Errorf("beside a look at the replica the capture answered %v and the scope was current: %t", err, isCurrent)
	}
	if err := scope.withCurrent(func() error {
		if !core.memberReplicaLock.TryRLock() {
			return errors.New("it holds the replica alone")
		}
		core.memberReplicaLock.RUnlock()
		return nil
	}); err != nil {
		t.Errorf("a look at the replica during the scope's check: %v", err)
	}
}

// What lasts is a refusal and never busy, so a caller that captures again on busy ends at once.
func TestMemberTeamScopeRefusalsThatLastAreNotBusy(t *testing.T) {
	core, replica, net, scope := newTestMemberTeamScope(t)
	refused := func(name string, memberId Id) {
		t.Helper()
		if result, err := core.CaptureMemberTeamScope(t.Context(), memberId); result != nil ||
			!errors.Is(err, ErrMemberTeamScopeRefused) || errors.Is(err, ErrMemberTeamScopeBusy) {
			t.Errorf("%s: %v, %v", name, result, err)
		}
	}
	refused("another member", testConfigId("unlisted team member"))
	refused("no member", Id{})
	replica.follower.stateLock.Lock()
	replica.follower.genesisRefused = true
	replica.follower.stateLock.Unlock()
	refused("a refused genesis", net.ownerMemberId)
	replica.follower.stateLock.Lock()
	replica.follower.genesisRefused = false
	replica.follower.stateLock.Unlock()
	core.generationRefused(scope.owner.identity.Generation)
	refused("an ended generation", net.ownerMemberId)
}

const testMemberTeamCaptureTimeout = 10 * time.Second

// Stops a real record write at the backend's file sync, with the opened keychain's persistence gate held.
func holdTestMemberTeamKeychainWrite(t *testing.T, ctx context.Context, core *Sidecar, write func() error) func() {
	t.Helper()
	backend := newGateBackend()
	backend.SidecarStoreBackend = core.instance.backend
	core.instance.backend = backend
	backend.armSync()
	release := sync.OnceFunc(func() { close(backend.release) })
	written := make(chan error, 1)
	go func() { written <- write() }()
	t.Cleanup(func() {
		release()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), testMemberTeamCaptureTimeout)
		defer cancel()
		select {
		case err := <-written:
			if err != nil {
				t.Errorf("the fixture keychain write failed: %v", err)
			}
		case <-cleanupCtx.Done():
			t.Error("the fixture keychain writer did not finish after release")
		}
	})
	select {
	case <-backend.entered:
	case <-ctx.Done():
		t.Fatal("the keychain writer never reached file sync")
	}
	return release
}

// Signals when Core reaches the admission select, while retaining the caller's actual deadline and cancellation.
type testMemberTeamWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (self *testMemberTeamWaitContext) Done() <-chan struct{} {
	self.once.Do(func() { close(self.waiting) })
	return self.Context.Done()
}

type testMemberTeamCaptureResult struct {
	scope *MemberTeamScope
	err   error
}

func startTestMemberTeamCapture(core *Sidecar, ctx context.Context, memberId Id) <-chan testMemberTeamCaptureResult {
	finished := make(chan testMemberTeamCaptureResult, 1)
	go func() {
		scope, err := core.CaptureMemberTeamScope(ctx, memberId)
		finished <- testMemberTeamCaptureResult{scope: scope, err: err}
	}()
	return finished
}

func awaitTestMemberTeamCaptureWait(t *testing.T, budget context.Context, ctx *testMemberTeamWaitContext, finished <-chan testMemberTeamCaptureResult) {
	t.Helper()
	select {
	case <-ctx.waiting:
	case <-finished:
		t.Fatal("the bounded capture returned before waiting on the held writer")
	case <-budget.Done():
		t.Fatal("the bounded capture never reached the keychain gate")
	}
}

func awaitTestMemberTeamCapture(t *testing.T, budget context.Context, finished <-chan testMemberTeamCaptureResult) testMemberTeamCaptureResult {
	t.Helper()
	select {
	case result := <-finished:
		return result
	case <-budget.Done():
		t.Fatal("the keychain capture never finished")
		return testMemberTeamCaptureResult{}
	}
}

// Initial capture waits for a committed write. A held scope still refuses while that same write is in flight.
func TestMemberTeamScopeCapturesAfterKeychainWrite(t *testing.T) {
	core, _, net, previous := newTestMemberTeamScope(t)
	budget, cancel := context.WithTimeout(t.Context(), testMemberTeamCaptureTimeout)
	defer cancel()
	secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	release := holdTestMemberTeamKeychainWrite(t, budget, core, func() error {
		return secrets.Put("team-test-unrelated", []byte("synthetic"))
	})
	request := &testMemberTeamWaitContext{Context: budget, waiting: make(chan struct{})}
	finished := startTestMemberTeamCapture(core, request, net.ownerMemberId)
	awaitTestMemberTeamCaptureWait(t, budget, request, finished)
	if previous.Current() {
		t.Fatal("the held writer allowed an existing scope to publish")
	}
	release()
	result := awaitTestMemberTeamCapture(t, budget, finished)
	if result.err != nil || result.scope == nil || !result.scope.Current() || result.scope.identityHash != previous.identityHash {
		t.Fatalf("the original signed owner was unavailable after the unrelated commit: %v", result.err)
	}
}

// Cancellation completes while the underlying writer still holds the persistence gate.
func TestMemberTeamScopeCancelsWhileKeychainWriterIsHeld(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	budget, stop := context.WithTimeout(t.Context(), testMemberTeamCaptureTimeout)
	defer stop()
	secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	holdTestMemberTeamKeychainWrite(t, budget, core, func() error {
		return secrets.Put("team-test-unrelated", []byte("synthetic"))
	})
	ctx, cancel := context.WithCancel(budget)
	defer cancel()
	request := &testMemberTeamWaitContext{Context: ctx, waiting: make(chan struct{})}
	finished := startTestMemberTeamCapture(core, request, net.ownerMemberId)
	awaitTestMemberTeamCaptureWait(t, budget, request, finished)
	cancel()
	result := awaitTestMemberTeamCapture(t, budget, finished)
	if result.scope != nil || !errors.Is(result.err, context.Canceled) {
		t.Fatalf("canceling the capture while the writer remained held returned %v", result.err)
	}
}

// Initial capture rechecks the pinned authority after the write when the enrollment or generation ends.
func TestMemberTeamScopeRefusesChangedOwnerAfterKeychainWrite(t *testing.T) {
	for _, retireBinding := range []bool{true, false} {
		func() {
			core, _, net, previous := newTestMemberTeamScope(t)
			budget, cancel := context.WithTimeout(t.Context(), testMemberTeamCaptureTimeout)
			defer cancel()
			secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
			release := holdTestMemberTeamKeychainWrite(t, budget, core, func() error {
				if retireBinding {
					return secrets.Delete(sidecarIdentityRecordName)
				}
				return secrets.Put("team-test-unrelated", []byte("synthetic"))
			})
			request := &testMemberTeamWaitContext{Context: budget, waiting: make(chan struct{})}
			finished := startTestMemberTeamCapture(core, request, net.ownerMemberId)
			awaitTestMemberTeamCaptureWait(t, budget, request, finished)
			if !retireBinding {
				core.generationRefused(previous.owner.identity.Generation)
			}
			release()
			result := awaitTestMemberTeamCapture(t, budget, finished)
			if result.scope != nil || !errors.Is(result.err, ErrMemberTeamScopeRefused) {
				t.Fatalf("the retired owner authorized a scope after the write (removed binding: %t): %v", retireBinding, result.err)
			}
		}()
	}
}

// A caller without a deadline retains the immediate contention refusal.
func TestMemberTeamScopeRefusesBusyKeychainWithoutDeadline(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	budget, cancel := context.WithTimeout(t.Context(), testMemberTeamCaptureTimeout)
	defer cancel()
	secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	holdTestMemberTeamKeychainWrite(t, budget, core, func() error {
		return secrets.Put("team-test-unrelated", []byte("synthetic"))
	})
	finished := startTestMemberTeamCapture(core, context.Background(), net.ownerMemberId)
	result := awaitTestMemberTeamCapture(t, budget, finished)
	if result.scope != nil || !errors.Is(result.err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a capture without a deadline did not refuse the held writer: %v", result.err)
	}
}

// A fresh capture verifies the signed inner record even when its outer enrolled identity still agrees.
func TestMemberTeamScopeRequiresTheMatchingSignedBinding(t *testing.T) {
	for _, kind := range []string{"malformed binding", "crossed generation", "crossed client key"} {
		func() {
			core, _, net, scope := newTestMemberTeamScope(t)
			secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
			record, err := loadSidecarIdentity(secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer record.keys.erase()
			fields, err := VerifySidecarIdentityBinding(record.binding)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "malformed binding":
				record.binding = []byte{0xff}
			case "crossed generation":
				fields.Generation++
				record.binding, err = NewSidecarIdentityBinding(fields, record.keys.identitySeed, record.keys.clientKeySeed)
			case "crossed client key":
				otherSeed := record.keys.clientKeySeedCopy()
				defer clear(otherSeed)
				otherSeed[0] ^= 1
				fields.ClientPublicKey = nil
				record.binding, err = NewSidecarIdentityBinding(fields, record.keys.identitySeed, otherSeed)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "malformed binding" {
				if _, err := VerifySidecarIdentityBinding(record.binding); err != nil {
					t.Fatal("the crossed inner binding was not independently valid")
				}
			}
			encoded := record.encode()
			defer clear(encoded)
			if err := secrets.Put(sidecarIdentityRecordName, encoded); err != nil {
				t.Fatal(err)
			}
			committed, err := loadSidecarIdentity(secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer committed.keys.erase()
			if !connectionStatusIdentityMatches(committed.identity, core.Identity()) || scope.Current() {
				t.Fatalf("%s did not replace just the original committed binding", kind)
			}
			if current, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); current != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
				t.Fatalf("%s authorized a new scope: %v, %v", kind, current, err)
			}
		}()
	}
}

// A device names the session that its sign-in names, and none for a token without one.
func TestOwnSessionId(t *testing.T) {
	core := newTestSidecar(t)
	if own, ok := core.OwnSessionId(); ok {
		t.Errorf("a device without an api names %s", own)
	}
	core.sidecarApi = newTestSidecarApi(t, answerWith(200, `{}`))
	sessionId := Id{0x53, 1}
	core.sidecarApi.SetByJwt(testClientJwt(fmt.Sprintf(`{"session_id":%q}`, sessionId)))
	if own, ok := core.OwnSessionId(); !ok || own != sessionId {
		t.Errorf("the device names %s, %t", own, ok)
	}
	core.sidecarApi.SetByJwt(testClientJwt(`{}`))
	if own, ok := core.OwnSessionId(); ok {
		t.Errorf("a token without a session names %s", own)
	}
}

// Each lock the check reads, held by other work: Current refuses at once, and SettledCurrent answers for the scope once
// that work lets go. A scope that no longer stands is refused with nothing waited for.
func TestMemberTeamScopeSettlesPastEachHeldLock(t *testing.T) {
	core, _, _, scope := newTestMemberTeamScope(t)
	for name, lock := range map[string]sync.Locker{
		"enrollment":          &core.enrollLock,
		"instance operation":  &core.instance.operationLock,
		"instance":            &core.instance.stateLock,
		"keychain write":      scope.keychain.persistLock,
		"keychain":            &scope.keychain.stateLock,
		"member replica":      &core.memberReplicaLock,
		"sidecar":             &core.stateLock,
		"authorities":         &core.authorities.stateLock,
		"config follower":     &scope.follower.stateLock,
		"follower's standing": &scope.follower.state.stateLock,
		"config log":          &scope.log.stateLock,
	} {
		lock.Lock()
		err := scope.withCurrent(nil)
		var busy *memberTeamScopeBusy
		if scope.Current() || !errors.As(err, &busy) || !errors.Is(err, ErrMemberTeamScopeRefused) || !errors.Is(err, ErrMemberTeamScopeBusy) {
			lock.Unlock()
			t.Fatalf("with the %s lock held the check answered %v", name, err)
		}
		settled := make(chan bool, 1)
		go func() { settled <- scope.SettledCurrent(t.Context()) }()
		lock.Unlock()
		if !<-settled {
			t.Fatalf("the scope did not settle once the %s lock was let go", name)
		}
	}
	core.generationRefused(scope.owner.identity.Generation)
	if scope.SettledCurrent(t.Context()) {
		t.Fatal("a scope whose generation ended settled as current")
	}
	if err := scope.withCurrent(nil); !errors.Is(err, ErrMemberTeamScopeRefused) || errors.Is(err, ErrMemberTeamScopeBusy) {
		t.Fatalf("a scope whose generation ended was told as a busy one: %v", err)
	}
}

// The config moves on while a capture waits for a keychain write, as on a device its team has just let in: that says
// nothing of the member, so the capture says that it may be made again, and the next one captures the member under the
// head that stands.
func TestMemberTeamScopeCaptureNamesAConfigThatMovedOn(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	budget, cancel := context.WithTimeout(t.Context(), testMemberTeamCaptureTimeout)
	defer cancel()
	secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	release := holdTestMemberTeamKeychainWrite(t, budget, core, func() error {
		return secrets.Put("team-test-unrelated", []byte("synthetic"))
	})
	request := &testMemberTeamWaitContext{Context: budget, waiting: make(chan struct{})}
	finished := startTestMemberTeamCapture(core, request, net.ownerMemberId)
	awaitTestMemberTeamCaptureWait(t, budget, request, finished)
	memberId, _ := net.consentedMember("new member while the capture waited")
	release()
	result := awaitTestMemberTeamCapture(t, budget, finished)
	if result.scope != nil || !errors.Is(result.err, ErrMemberTeamScopeBusy) || !errors.Is(result.err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a capture whose config moved on answered %v", result.err)
	}
	scope, err := core.settleMemberTeamScope(budget, core.CaptureMemberTeamScope, net.ownerMemberId)
	if err != nil || !scope.Current() {
		t.Fatalf("the member was not captured under the head that stands: %v", err)
	}
	if _, ok := scope.MemberRole(memberId); !ok {
		t.Fatal("the next capture did not hold the head that stands")
	}
}

// A settled capture is made again at once where a pin moved under it, with no lock to wait for, and holds what stands then.
func TestMemberTeamScopeSettlesPastAPinThatMoved(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	captures := 0
	scope, err := core.settleMemberTeamScope(t.Context(), func(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
		if captures += 1; captures == 1 {
			return nil, errMemberTeamScopeMoved
		}
		return core.CaptureMemberTeamScope(ctx, expectedMemberId)
	}, net.ownerMemberId)
	if err != nil || captures != 2 || !scope.Current() {
		t.Fatalf("after %d captures: %v", captures, err)
	}
}

// Each lock the capture tries, held by other work: the capture says that it was busy, which the sdk asks again on, and
// captures the member once that work lets go. The keychain's own state lock is left out, which the capture waits for in
// any case. An ended enrollment is refused and never told as a busy one.
func TestMemberTeamScopeCaptureNamesEachHeldLock(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	for name, lock := range map[string]sync.Locker{
		"enrollment":          &core.enrollLock,
		"instance operation":  &core.instance.operationLock,
		"instance":            &core.instance.stateLock,
		"keychain write":      scope.keychain.persistLock,
		"member replica":      &core.memberReplicaLock,
		"sidecar":             &core.stateLock,
		"authorities":         &core.authorities.stateLock,
		"config follower":     &scope.follower.stateLock,
		"follower's standing": &scope.follower.state.stateLock,
		"config log":          &scope.log.stateLock,
	} {
		lock.Lock()
		held, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
		lock.Unlock()
		if held != nil || !errors.Is(err, ErrMemberTeamScopeBusy) || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Fatalf("with the %s lock held the capture answered %v", name, err)
		}
		if _, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); err != nil {
			t.Fatalf("the member was not captured once the %s lock was let go: %v", name, err)
		}
	}
	core.generationRefused(scope.owner.identity.Generation)
	if ended, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); ended != nil ||
		!errors.Is(err, ErrMemberTeamScopeRefused) || errors.Is(err, ErrMemberTeamScopeBusy) {
		t.Fatalf("an ended enrollment was told as a busy one: %v", err)
	}
}
