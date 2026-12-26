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
	other := newTestSidecar(t)
	if memberId, ok := other.OwnMemberId(); ok || memberId != (Id{}) {
		t.Fatalf("a device that was never admitted names %s", memberId)
	}
	tablet := net.device("owner's tablet", net.ownerMemberId)
	net.admitDevice(net.owner, tablet, 0)
	net.mustPost(tablet, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if memberId, ok := core.OwnMemberId(); ok {
		t.Fatalf("the revoked device names %s", memberId)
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
		if scope.Current() {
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
			if scope.Current() {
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
	if scope.Current() {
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
