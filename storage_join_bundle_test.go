//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A pre-approved auth key on Community (storage_join_bundle.go; START-3; D-TEAM-37, owner decision 816): api holds no
// log, so the enrolled device holds its bundle for its join, admits itself on the store its key names and on no other,
// and joins it with nobody comparing a number; a holder away for a while gets the same signed bytes later, a restart
// between or not; and a store that refuses, one the person declined and a deadline leave it waiting for a person, its
// signing seed gone. Synthetic values only; every pass runs on the test's goroutine.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock the test moves, whose timers the test runs.
type storageJoinBundleTestClock struct {
	*identityTestClock
	timers []*storageJoinBundleTestTimer
}

// One wait of the test's clock: how long, what it runs, and whether it was stopped.
type storageJoinBundleTestTimer struct {
	timeout  time.Duration
	function func()
	stopped  bool
}

// Keeps the timer for the test to run.
func (self *storageJoinBundleTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	timer := &storageJoinBundleTestTimer{timeout: timeout, function: function}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.timers = append(self.timers, timer)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopped := !timer.stopped
		timer.stopped = true
		return stopped
	}
}

// Runs each timer of timeout that still stands.
func (self *storageJoinBundleTestClock) expire(timeout time.Duration) {
	self.stateLock.Lock()
	functions := []func(){}
	for _, timer := range self.timers {
		if !timer.stopped && timer.timeout == timeout {
			timer.stopped = true
			functions = append(functions, timer.function)
		}
	}
	self.stateLock.Unlock()
	for _, function := range functions {
		function()
	}
}

// A Community network's store whose holder takes statements, a Delegation on its log for one device of the tag ci, and
// the device its key's bundle enrolled.
type storageJoinBundleTestWorld struct {
	*storageJoinTestWorld
	t          *testing.T
	delegation *testConfigDelegation
	bundle     *AuthKeyBundle
	agent      testConfigDevice
	device     *storageJoinTestDevice
	clock      *storageJoinBundleTestClock
	// the statements posted, and the next answers: "away" is a holder that answers 503 and applies nothing, "refused"
	// one that refuses the statement; it judges and applies any other
	posts   [][]byte
	answers []string
}

// That store and network, the key's bundle not used yet.
func newStorageJoinBundleTestWorld(t *testing.T) *storageJoinBundleTestWorld {
	t.Helper()
	joinWorld := newStorageJoinTestWorld(t)
	net := joinWorld.net
	net.withTagOwner(testConfigId("tag ci"), net.ownerMemberId)
	world := &storageJoinBundleTestWorld{storageJoinTestWorld: joinWorld, t: t, agent: net.device("pre-approved runner", Id{})}
	world.delegation, world.bundle = (&testEnrollLog{net: net}).preApproved(t, "ci", 1)
	world.bundle.HolderSidecarId = world.holder.sidecarId.Bytes()
	world.store.publish(net)
	world.store.post = world.take
	world.clock = &storageJoinBundleTestClock{identityTestClock: &identityTestClock{current: time.UnixMilli(net.timeMs)}}
	world.device = newStorageJoinTestDevice(t, net.networkId, world.agent)
	world.device.holders.serve(world.holder.sidecarId, world.store)
	world.device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net)))
	world.start()
	return world
}

// The Sidecar the device runs now: on the test's clock, its passes the test's own.
func (self *storageJoinBundleTestWorld) start() {
	sidecar := self.device.sidecar
	sidecar.clock = self.clock
	sidecar.ctx = self.t.Context()
	join := sidecar.storageJoin()
	join.stateLock.Lock()
	join.started = true
	join.stateLock.Unlock()
}

// The holder's answer to a posted statement.
func (self *storageJoinBundleTestWorld) take(signed []byte) (*sidecarConfigPinReply, *ConfigSequencerError) {
	self.posts = append(self.posts, bytes.Clone(signed))
	answer := ""
	if len(self.answers) != 0 {
		answer, self.answers = self.answers[0], self.answers[1:]
	}
	refused := &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_refused", Err: errors.New("refused at the tip")}
	switch answer {
	case "away":
		return nil, &ConfigSequencerError{Status: http.StatusServiceUnavailable, Code: "unavailable", Err: errors.New("the holder is away")}
	case "refused":
		return nil, refused
	}
	if !self.net.log.Check(signed, self.net.timeMs+1000).Accepted() {
		return nil, refused
	}
	verdict := self.net.push(self.net.makeEntry(bridge.AuthEntryKindStatement, signed))
	self.store.publish(self.net)
	return &sidecarConfigPinReply{N: verdict.Pin.GetVersion(), Chain: verdict.Pin.GetChain()}, nil
}

// Hands the device its key's bundle as its enrollment does: the anchor is recorded, then the admission is held.
func (self *storageJoinBundleTestWorld) hold() *sidecarBundleAdmission {
	self.t.Helper()
	sidecar := self.device.sidecar
	anchor, err := sidecarAnchorOfCredential(&SidecarEnrollCredential{}, self.bundle)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := persistSidecarAnchor(sidecar.currentCoreSecrets(), anchor); err != nil {
		self.t.Fatal(err)
	}
	admission := &sidecarBundleAdmission{
		networkId: self.net.networkId,
		identity:  &SidecarIdentity{NetworkId: self.net.networkId, SidecarId: self.agent.sidecarId, IdentityPublicKey: self.agent.publicKey()},
		bundle:    self.bundle.clone(),
		anchor:    anchor,
	}
	if holdStoreBundleAdmission == nil || !holdStoreBundleAdmission(sidecar, admission) {
		self.t.Fatal("the join holds no bundle")
	}
	return admission
}

// How many devices the Delegation admitted, as the log counts them.
func (self *storageJoinBundleTestWorld) admissions() uint32 {
	return self.net.log.State().Delegation(self.delegation.id).GetAdmissions()
}

// Whether the admission's signing seed is zero.
func storageJoinBundleTestErased(admission *sidecarBundleAdmission) bool {
	return bytes.Equal(admission.bundle.DelegationSigningSeed, make([]byte, authKeySeedByteCount))
}

// A forged store of the same network id beside the one the key names: the device admits itself on the named store alone,
// with exactly the Delegation's tag and not_after, and joins it with nobody comparing a number.
func TestStorageJoinByAPreApprovedKeyNeedsNobody(t *testing.T) {
	world := newStorageJoinBundleTestWorld(t)
	forged := newStorageJoinTestNet(t, "joined network", "forger")
	forged.mustPost(forged.owner, bridge.SignedType_SIGNED_INDEXER_SET, forged.storeIndexerSet(forged.owner))
	forgedStore, forgedPosts := newStorageJoinTestStore(forged), 0
	forgedStore.post = func(signed []byte) (*sidecarConfigPinReply, *ConfigSequencerError) {
		forgedPosts += 1
		return nil, &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_refused", Err: errors.New("refused")}
	}
	world.device.holders.serve(forged.owner.sidecarId, forgedStore)
	world.device.listing.set(
		storageJoinTestEntry(forged.owner, SocketStoreAppModeNetwork, storageJoinTestGenesis(forged)),
		storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)),
	)
	admission := world.hold()
	status := world.device.pass()
	honest, forgery := status.Candidate(world.holder.sidecarId), status.Candidate(forged.owner.sidecarId)
	if status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId || honest == nil || honest.ConfirmedBy != StorageJoinConfirmedAuthKey {
		t.Fatalf("the store the key names: %+v, %+v", status, honest)
	}
	if forgery == nil || forgery.Confirmed || forgery.Admitted || forgedPosts != 0 {
		t.Errorf("the forged store got %d posts: %+v", forgedPosts, forgery)
	}
	holderId := world.holder.sidecarId
	if inUse := world.device.inUse(); !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) || !bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Errorf("InUse is %+v", inUse)
	}
	row := world.net.log.State().SidecarRow(world.agent.sidecarId)
	if row == nil || !bytes.Equal(row.GetDelegationId(), world.delegation.id) || row.GetNotAfter() != world.delegation.notAfter || row.GetEphemeral() ||
		len(row.GetTagIds()) != 1 || !bytes.Equal(row.GetTagIds()[0], testConfigId("tag ci").Bytes()) {
		t.Errorf("the admission's row %+v", row)
	}
	if len(world.posts) != 1 || world.admissions() != 1 || !storageJoinBundleTestErased(admission) {
		t.Errorf("%d posts, %d admissions, erased %t", len(world.posts), world.admissions(), storageJoinBundleTestErased(admission))
	}
	if pendings, err := world.device.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d pending: %v", len(pendings), err)
	}
}

// A holder away as the admission is posted: the signing seed is erased with the signature, the signed bytes stay on the
// disk, and a later pass of the device's next run posts the same ones, once on the log.
func TestStorageJoinByAPreApprovedKeySurvivesARestart(t *testing.T) {
	world := newStorageJoinBundleTestWorld(t)
	world.answers = []string{"away"}
	admission := world.hold()
	status := world.device.pass()
	if status.Joined != nil || !storageJoinBundleTestErased(admission) || world.admissions() != 0 {
		t.Fatalf("with the holder away: %+v, %d admissions", status, world.admissions())
	}
	pendings, err := world.device.sidecar.pendingStatements()
	if err != nil || len(pendings) != 1 || len(world.posts) != 1 || !bytes.Equal(pendings[0].signed, world.posts[0]) {
		t.Fatalf("%d pending, %d posts: %v", len(pendings), len(world.posts), err)
	}
	// api, which holds no log, is not sent it: the join posts it
	if _, err := world.device.sidecar.postPendingInOrder(t.Context(), pendings[0]); !errors.Is(err, errSidecarPendingAwaitsStore) {
		t.Errorf("a generation posts the store's admission: %v", err)
	}

	world.device.restart()
	world.start()
	status = world.device.pass()
	if status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId || status.Joined.ConfirmedBy != StorageJoinConfirmedAuthKey {
		t.Fatalf("after a restart: %+v", status)
	}
	if len(world.posts) != 2 || !bytes.Equal(world.posts[0], world.posts[1]) || world.admissions() != 1 {
		t.Errorf("%d posts, %d admissions", len(world.posts), world.admissions())
	}
	if pendings, err := world.device.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d pending: %v", len(pendings), err)
	}
}

// What leaves the device unadmitted, for a person to admit: nothing lands, the signing seed is erased or, where no
// store was offered it, still held; and no later pass signs or posts again.
func TestStorageJoinByAPreApprovedKeyRefusals(t *testing.T) {
	for name, test := range map[string]struct {
		edit func(world *storageJoinBundleTestWorld)
		// the posts it makes, and whether the seed stays held
		posts int
		held  bool
	}{
		"a revoked Delegation": {edit: func(world *storageJoinBundleTestWorld) {
			world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, world.net.delegationRevoke(world.delegation.id, 0))
			world.store.publish(world.net)
		}},
		"a used Delegation": {edit: func(world *storageJoinBundleTestWorld) {
			earlier := world.net.device("an earlier runner", Id{})
			admit := world.net.agentAdmission(world.delegation, earlier, false, world.delegation.notAfter)
			if verdict := world.net.postByDelegation(world.delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); !verdict.Accepted() {
				t.Fatal(verdict.Refusal)
			}
			world.store.publish(world.net)
		}},
		"a store that refuses it": {posts: 1, edit: func(world *storageJoinBundleTestWorld) { world.answers = []string{"refused"} }},
		"a store below the key's head": {held: true, edit: func(world *storageJoinBundleTestWorld) {
			world.store.publishThrough(world.net, world.bundle.HeadVersion-1)
		}},
		"no store listed": {held: true, edit: func(world *storageJoinBundleTestWorld) { world.device.listing.set() }},
	} {
		world := newStorageJoinBundleTestWorld(t)
		test.edit(world)
		admissions := world.admissions()
		admission := world.hold()
		for range 2 {
			if status := world.device.pass(); status.Joined != nil {
				t.Errorf("%s: joined %+v", name, status.Joined)
			}
		}
		if len(world.posts) != test.posts || world.admissions() != admissions || world.net.log.State().SidecarRow(world.agent.sidecarId) != nil {
			t.Errorf("%s: %d posts, %d admissions of %d", name, len(world.posts), world.admissions(), admissions)
		}
		if storageJoinBundleTestErased(admission) == test.held {
			t.Errorf("%s: the signing seed is erased: %t", name, !test.held)
		}
		if pendings, err := world.device.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
			t.Errorf("%s: %d pending: %v", name, len(pendings), err)
		}
		// the deadline erases what is still held, and nothing is left to sign once the store is there
		world.clock.expire(world.device.sidecar.bundleSettings().StoreTimeout)
		if !storageJoinBundleTestErased(admission) || world.device.sidecar.storageJoin().takeBundle(nil) != nil {
			t.Errorf("%s: the bundle is held past its deadline", name)
		}
	}
}

// An enrollment on Community: api answers that a local store holds the log, so the device is enrolled with its anchor
// and reader key kept, nothing is posted to api, no record holds the signing seed, and the join holds the admission in
// memory.
func TestAPreApprovedKeyOnCommunityHoldsItsBundleForTheStore(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	log.refusal = &testApiRefusal{status: http.StatusConflict, code: "local_store"}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	anchor, err := world.sidecar.Anchor()
	if err != nil || anchor.Source != SidecarAnchorAuthKey || !bytes.Equal(anchor.GenesisSha256, bundle.GenesisSha256) ||
		!proto.Equal(anchor.Head, &bridge.AuthPin{Version: bundle.HeadVersion, Chain: bundle.HeadChain}) {
		t.Errorf("the anchor %+v: %v", anchor, err)
	}
	if _, err := world.sidecar.delegationPrivateKey(); err != nil {
		t.Errorf("the reader key: %v", err)
	}
	secrets := world.sidecar.currentCoreSecrets()
	names, err := secrets.List("")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if value, _ := secrets.Get(name); bytes.Contains(value, delegation.seed) {
			t.Errorf("%s holds the signing seed", name)
		}
	}
	if len(world.api.deltaPosts) != 0 {
		t.Errorf("%d posts to an api that holds no log", len(world.api.deltaPosts))
	}
	join := world.sidecar.storageJoin()
	join.stateLock.Lock()
	admission := join.bundle
	join.stateLock.Unlock()
	if admission == nil || storageJoinBundleTestErased(admission) || !bytes.Equal(admission.bundle.DelegationReaderSeed, make([]byte, authKeySeedByteCount)) {
		t.Fatal("the join does not hold the signing seed alone")
	}
	world.sidecar.storageJoin().takeBundle(admission).erase()
}

// A clock whose timers are due as they are set, and run before the setter goes on, up to a lock that the setter holds.
type storageJoinBundleDueClock struct {
	*identityTestClock
	done chan struct{}
}

// Runs the one timer as it is set, up to the setter's lock; no other ever runs.
func (self *storageJoinBundleDueClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	if timeout != DefaultSidecarBundleSettings().StoreTimeout {
		return func() bool { return true }
	}
	go func() {
		defer close(self.done)
		function()
	}()
	guard := time.After(testScaled(30 * time.Second))
	for !testParkedAt("sync.Mutex.Lock", "sidecar.(*storageJoinBundleDueClock).AfterFunc.func") {
		select {
		case <-self.done:
			return func() bool { return false }
		case <-guard:
			panic("the timer's function neither ended nor waits for a lock")
		default:
			runtime.Gosched()
		}
	}
	return func() bool { return false }
}

// A deadline that is due before the join has taken the bundle still erases it: no order of the two leaves a signing seed
// held with nothing to end it.
func TestStorageJoinDropsABundleDueAtOnce(t *testing.T) {
	world := newStorageJoinBundleTestWorld(t)
	clock := &storageJoinBundleDueClock{identityTestClock: world.clock.identityTestClock, done: make(chan struct{})}
	world.device.sidecar.clock = clock
	admission := world.hold()
	<-clock.done
	if !storageJoinBundleTestErased(admission) || world.device.sidecar.storageJoin().takeBundle(nil) != nil {
		t.Error("the bundle is held past its deadline")
	}
}
