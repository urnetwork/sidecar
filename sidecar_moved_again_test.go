//go:build !sidecar_http && !ios_extension

package sidecar

// What signing for merged repos asks of their stores, and how long anybody waits for it: many repos at once, a store that
// is away, and what waits beside them.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stores of several merged repos, each with one ref. Safe for looks at several at once.
type testMovedAgainStores struct {
	state func() *ConfigState
	// what each call waits for and fails with, nil for nothing
	look func(ctx context.Context, repoId Id) error
	sign func(ctx context.Context, repoId Id) error

	stateLock sync.Mutex
	// who signed in each merged repo
	signerIds map[Id]Id
	lookedIds []Id
	signedIds []Id
}

// The client of ownId over the stores: what it signs again it then stands for.
func (self *testMovedAgainStores) client(ownId Id) *EvsClient {
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
	client.movedAgain.look = func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error) {
		signerId, merged := func() (Id, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			signerId, merged := self.signerIds[repoId]
			if merged {
				self.lookedIds = append(self.lookedIds, repoId)
			}
			return signerId, merged
		}()
		if !merged {
			return &evsMovedLook{}, nil
		}
		if self.look != nil {
			if err := self.look(ctx, repoId); err != nil {
				return nil, err
			}
		}
		look := &evsMovedLook{merged: true, signerIds: []Id{signerId}}
		if slices.Contains(leavingIds, signerId) || !EvsRepoAdminStands(self.state(), repoId, signerId) {
			look.owed = []*EvsMovedOwed{{RefId: testConfigId("a ref"), Version: 1, SignerId: signerId}}
		}
		return look, nil
	}
	client.movedAgain.sign = func(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error {
		var err error
		if self.sign != nil {
			err = self.sign(ctx, repoId)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.signedIds = append(self.signedIds, repoId)
		if err == nil {
			self.signerIds[repoId] = ownId
		}
		return err
	}
	return client
}

// The repos looked at and signed for since the last call.
func (self *testMovedAgainStores) take() (lookedIds []Id, signedIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lookedIds, signedIds = self.lookedIds, self.signedIds
	self.lookedIds, self.signedIds = nil, nil
	return lookedIds, signedIds
}

// repoCount repos that phone moved in and the network's owner reads.
func (self *testConfigNet) movedReposOfPhone(phone testConfigDevice, repoCount int) *testMovedAgainStores {
	self.t.Helper()
	stores := &testMovedAgainStores{state: self.log.State, signerIds: map[Id]Id{}}
	for i := range repoCount {
		repoId := self.movedRepo(phone, fmt.Sprintf("a repo moved in, %d", i))
		self.mustPost(phone, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: self.header(), RepoId: repoId.Bytes(), Subject: self.owner.memberId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
		stores.signerIds[repoId] = phone.sidecarId
	}
	return stores
}

// Stores that do not answer keep a removal, and its review, for one wait however many repos the member administers, and a
// signing that gets no answer is the last one begun. Each repo is named still. One store that refuses keeps no other
// repo's from being signed for.
func TestAStoreThatIsAwayKeepsARemovalForOneWait(t *testing.T) {
	net := newTestConfigNet(t)
	member, phone := net.consentedMember("leaving member")
	stores := net.movedReposOfPhone(phone, 9)
	client, ownId, state := stores.client(net.owner.sidecarId), net.owner.sidecarId, net.log.State()
	client.settings.MovedAgainWait = 20 * time.Millisecond
	end := state.movedRemoval([]Id{phone.sidecarId}, &member)

	var stateLock sync.Mutex
	deadlines := map[time.Time]bool{}
	stores.look = func(ctx context.Context, repoId Id) error {
		deadline, _ := ctx.Deadline()
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			deadlines[deadline] = true
		}()
		<-ctx.Done()
		return ctx.Err()
	}
	held, err := client.signMovedAgainLeaving(t.Context(), state, ownId, end)
	if err != nil || len(held) != 9 || len(deadlines) != 1 {
		t.Errorf("before the removal: %d repos held after %d waits, %v", len(held), len(deadlines), err)
	}
	clear(deadlines)
	rows, err := client.movedRowsAfter(t.Context(), state, ownId, end)
	if err != nil || len(rows) != 9 || len(deadlines) != 1 || !slices.IsSortedFunc(rows, func(a *InboxKeys, b *InboxKeys) int { return a.RepoId.Cmp(b.RepoId) }) {
		t.Errorf("the review: %d repos named after %d waits, %v", len(rows), len(deadlines), err)
	}

	stores.look = nil
	stores.sign = func(ctx context.Context, repoId Id) error { return context.DeadlineExceeded }
	stores.take()
	held, err = client.signMovedAgainLeaving(t.Context(), state, ownId, end)
	if _, signedIds := stores.take(); err != nil || len(held) != 9 || len(signedIds) != 1 {
		t.Errorf("a store that takes no signing is asked %d times, %d repos held, %v", len(signedIds), len(held), err)
	}
	refusedId := state.movedRepoIds()[slices.IndexFunc(state.movedRepoIds(), func(repoId Id) bool { _, merged := stores.signerIds[repoId]; return merged })]
	stores.sign = func(ctx context.Context, repoId Id) error {
		if repoId == refusedId {
			return errTestMovedAgainAway
		}
		return nil
	}
	held, err = client.signMovedAgainLeaving(t.Context(), state, ownId, end)
	if _, signedIds := stores.take(); err != nil || len(held) != 1 || held[0].RepoId != refusedId || len(signedIds) != 9 {
		t.Errorf("beside one repo that is refused %d are signed for, %d held, %v", len(signedIds), len(held), err)
	}
}

// Repos are looked at side by side, and one that needs long is not cut short where nobody waits: neither a look nor a
// signing of the keeper's has an end of its own.
func TestMovedReposAreLookedAtSideBySide(t *testing.T) {
	net := newTestConfigNet(t)
	_, phone := net.consentedMember("the member who moved them in")
	stores := net.movedReposOfPhone(phone, 8)
	client := stores.client(net.owner.sidecarId)
	parallelCount := client.settings.MovedAgainParallelCount
	if parallelCount < 2 {
		t.Fatalf("%d looks at once", parallelCount)
	}
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	testEnd, _ := ctx.Deadline()
	unbounded := func(ctx context.Context) bool {
		end, _ := ctx.Deadline()
		return end.Equal(testEnd)
	}

	var stateLock sync.Mutex
	looking := 0
	together := make(chan struct{})
	stores.look = func(ctx context.Context, repoId Id) error {
		if !unbounded(ctx) {
			t.Error("a look nobody waits for ends before its store is through")
		}
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			if looking += 1; looking == parallelCount {
				close(together)
			}
		}()
		select {
		case <-together:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	stores.sign = func(ctx context.Context, repoId Id) error {
		if !unbounded(ctx) {
			t.Error("a signing ends before its store is through")
		}
		return nil
	}
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	if _, err := client.signMovedAgainPass(ctx, state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false); err != nil {
		t.Fatalf("a pass over several repos: %v", err)
	}
	if lookedIds, signedIds := stores.take(); len(lookedIds) != 8 || len(signedIds) != 8 {
		t.Errorf("%d repos looked at, %d signed for", len(lookedIds), len(signedIds))
	}
}

// Calls go out in turn, one at a time where no more are asked for, and none after one that failed.
func TestMovedEachEndsAfterAFailure(t *testing.T) {
	for i, row := range []struct {
		count, parallelCount, failsAt int
		want                          int
	}{
		{count: 0, parallelCount: 4, failsAt: -1, want: 0},
		{count: 10, parallelCount: 1, failsAt: -1, want: 10},
		{count: 10, parallelCount: 1, failsAt: 3, want: 4},
		{count: 10, parallelCount: 0, failsAt: 0, want: 1},
		{count: 3, parallelCount: 8, failsAt: -1, want: 3},
	} {
		var stateLock sync.Mutex
		calls := []int{}
		evsMovedEach(row.count, row.parallelCount, func(call int) bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			calls = append(calls, call)
			return call != row.failsAt
		})
		if row.parallelCount <= 1 && !slices.IsSorted(calls) {
			t.Errorf("row %d: out of turn: %v", i, calls)
		}
		slices.Sort(calls)
		if len(calls) != row.want || 0 < len(calls) && calls[len(calls)-1] != len(calls)-1 {
			t.Errorf("row %d: calls %v", i, calls)
		}
	}
}

// Right after a lost device's revocation only the repos it signed in are looked at, since its bridge block waits; any
// device's end has the others looked at once more, which the keeper does.
func TestALostDevicesOwnPassLeavesTheOtherReposToTheKeeper(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	stores := &testMovedAgainStores{state: net.log.State, signerIds: map[Id]Id{}}
	for i := range 3 {
		stores.signerIds[net.movedRepo(net.owner, fmt.Sprintf("a repo of the laptop's, %d", i))] = net.owner.sidecarId
	}
	lostId := net.movedRepo(net.owner, "a repo the phone moved in")
	net.repoAdmin(net.owner, lostId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	stores.signerIds[lostId] = phone.sidecarId
	client := stores.client(net.owner.sidecarId)
	pass := func(atOnce bool) ([]Id, []Id) {
		t.Helper()
		state := net.log.State()
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), atOnce); err != nil {
			t.Fatal(err)
		}
		return stores.take()
	}
	if lookedIds, _ := pass(false); len(lookedIds) != 4 {
		t.Fatalf("a start looks at %d repos", len(lookedIds))
	}
	net.revokeLost(net.owner, phone.sidecarId)
	if lookedIds, signedIds := pass(true); !slices.Equal(lookedIds, []Id{lostId}) || !slices.Equal(signedIds, []Id{lostId}) {
		t.Errorf("at once: looked at %d repos, signed for %d", len(lookedIds), len(signedIds))
	}
	if lookedIds, signedIds := pass(false); len(lookedIds) != 4 || len(signedIds) != 0 {
		t.Errorf("the keeper: looked at %d repos, signed for %d", len(lookedIds), len(signedIds))
	}
}

// Once a base passed an end, the hold for it is over, and what a device that ends later moved in is held for anew: in a
// repo this device signs in, and in one it does not read, where it never learns that anything was signed.
func TestAHoldBeginsAnewForALaterEnd(t *testing.T) {
	for _, reads := range []bool{true, false} {
		net := newTestConfigNet(t)
		var first, second testConfigDevice
		var repoId Id
		if reads {
			first, second = net.admitAdmin("lost phone"), net.admitAdmin("second admin")
			repoId = net.movedRepo(net.owner, "a repo moved in")
			for _, device := range []testConfigDevice{first, second} {
				net.repoAdmin(net.owner, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
			}
		} else {
			member, phone := net.consentedMember("another member")
			first, second = phone, net.device("their laptop", member)
			repoId = net.movedRepo(first, "their repo")
			tablet := net.device("their tablet", member)
			for _, device := range []testConfigDevice{second, tablet} {
				net.admitDevice(net.owner, device, 0)
				net.repoAdmin(first, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
			}
		}
		store := &testMovedAgainStore{repoId: repoId, signerId: first.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
		client := store.client(net.owner.sidecarId)
		start, hold := time.UnixMilli(net.log.State().TimeMs()), client.settings.MovedAgainHold
		requireHeld := func(name string, after time.Duration, want bool) {
			t.Helper()
			err := client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, true, start.Add(after))
			if errors.Is(err, ErrConfigBaseMovedOwed) != want || !want && err != nil {
				t.Errorf("reads %v, %s: %v", reads, name, err)
			}
		}
		net.revokeLost(net.owner, first.sidecarId)
		requireHeld("the first end", 0, true)
		requireHeld("the first hold is over", hold, false)
		state := net.log.State()
		if verdict := net.fold(net.owner, state.Pin().GetVersion(), state.Base().GetConfigVersion()); !verdict.Accepted() {
			t.Fatalf("the base past the first end: %v", verdict.Refusal)
		}
		store.signerId = second.sidecarId
		net.revokeLost(net.owner, second.sidecarId)
		requireHeld("a later end", hold+time.Minute, true)
		requireHeld("while the later hold lasts", 2*hold, true)
		requireHeld("the later hold is over", 2*hold+time.Minute, false)
	}
}

// A store that is away holds no base because some device ended: only where who signed there, or an admin the repo's rows
// name, is gone. Where it answers that the device signed there after this one's last look, the base is held.
func TestAStoreThatIsAwayHoldsNoBaseForADeviceThatSignedNothing(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	store := &testMovedAgainStore{repoId: repoId, signerId: net.owner.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
	client := store.client(net.owner.sidecarId)
	now := time.UnixMilli(net.log.State().TimeMs())
	if _, err := client.signMovedAgainPass(t.Context(), net.log.State(), net.owner.sidecarId, now, false); err != nil || store.lookCount != 1 {
		t.Fatalf("the keeper's first look: %d looks, %v", store.lookCount, err)
	}
	net.revokeLost(net.owner, phone.sidecarId)
	hold := func(own bool) error {
		return client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, own, now)
	}
	store.lookErr = errTestMovedAgainAway
	for _, own := range []bool{false, true} {
		if err := hold(own); err != nil {
			t.Errorf("the loop's own %v: %v", own, err)
		}
	}
	store.lookErr, store.signerId = nil, phone.sidecarId
	if err := hold(false); !errors.Is(err, ErrConfigBaseMovedOwed) {
		t.Errorf("a base goes on over what the lost phone signed: %v", err)
	}
}

// A device that administers a repo by its member's role alone and signed there is named as leaving it, with the store
// away, once this device has seen that it signed.
func TestARepoIsNamedWhoseKnownSignerLeavesWhileItsStoreIsAway(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("an admin by role")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{member.Bytes()},
	})
	repoId := testConsentRowsRepo(net, net.owner, "a Team record moved in", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	state := net.log.State()
	end := state.movedRemoval([]Id{laptop.sidecarId}, &member)
	if state.movedRowAdminLeaves(repoId, []Id{laptop.sidecarId}) || !EvsRepoAdminStands(state, repoId, laptop.sidecarId) {
		t.Fatal("the laptop administers the record by a row")
	}
	for _, seen := range []bool{false, true} {
		store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State}
		client := store.client(net.owner.sidecarId)
		if seen {
			if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false); err != nil {
				t.Fatal(err)
			}
		}
		store.lookErr = errTestMovedAgainAway
		rows, err := client.movedRowsAfter(t.Context(), state, net.owner.sidecarId, end)
		if err != nil || (len(rows) == 1 && rows[0].RepoId == repoId && rows[0].Keys == InboxKeysWaiting) != seen || !seen && len(rows) != 0 {
			t.Errorf("seen to have signed %v: %d repos named, %v", seen, len(rows), err)
		}
		held, err := client.signMovedAgainLeaving(t.Context(), state, net.owner.sidecarId, end)
		if err != nil || (len(held) == 1) != seen {
			t.Errorf("seen to have signed %v: %d repos hold the removal, %v", seen, len(held), err)
		}
	}
}

// Keys that no key server answers for, counted.
type testMovedKeysAway struct {
	GkmClient
	stateLock sync.Mutex
	askCount  int
}

// Counts the question, which nobody answers.
func (self *testMovedKeysAway) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askCount += 1
	return Id{}, false, context.DeadlineExceeded
}

// Fails, as nothing is known to be owed.
func (self *testMovedKeysAway) VouchMovedForm(ctx context.Context, repoId Id) error {
	return errors.New("vouched for keys nobody said are owed")
}

// A key server that does not answer is waited for once in a pass, and keeps no EvsMoved from being signed again; each
// repo's keys are asked about again later.
func TestAKeyServerThatIsAwayIsAskedOnceInAPass(t *testing.T) {
	net := newTestConfigNet(t)
	_, phone := net.consentedMember("the member who moved them in")
	stores := net.movedReposOfPhone(phone, 6)
	client := stores.client(net.owner.sidecarId)
	client.settings.MovedAgainParallelCount = 1
	keys := &testMovedKeysAway{}
	client.args = &EvsClientArgs{Gkm: keys}
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	for range 2 {
		_, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a pass whose keys nobody answered for: %v", err)
		}
	}
	lookedIds, signedIds := stores.take()
	if keys.askCount != 2 || len(lookedIds) != 12 || len(signedIds) != 6 {
		t.Errorf("in two passes the keys are asked about %d times, %d looks, %d signed for", keys.askCount, len(lookedIds), len(signedIds))
	}
}

// The keys of every repo of stores, owed until they are vouched for.
type testMovedKeysOwed struct {
	GkmClient
	stores *testMovedAgainStores

	stateLock  sync.Mutex
	askCount   int
	vouchedIds []Id
	// how many repos stores had signed for as each was vouched for
	signedCounts []int
}

func (self *testMovedKeysOwed) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askCount += 1
	return Id{}, !slices.Contains(self.vouchedIds, repoId), nil
}

func (self *testMovedKeysOwed) VouchMovedForm(ctx context.Context, repoId Id) error {
	signedCount := func() int {
		self.stores.stateLock.Lock()
		defer self.stores.stateLock.Unlock()
		return len(self.stores.signedIds)
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vouchedIds, self.signedCounts = append(self.vouchedIds, repoId), append(self.signedCounts, signedCount)
	return nil
}

// No base waits for the keys a merge carried in. The signing right after a lost device's revocation, which its bridge
// block waits for, asks about none of them and leaves them to the keeper, whose pass signs for every history before it
// vouches for the first keys.
func TestMovedKeysAreVouchedForAfterEveryHistory(t *testing.T) {
	const repoCount = 3
	net := newTestConfigNet(t)
	_, phone := net.consentedMember("the member who moved them in")
	stores := net.movedReposOfPhone(phone, repoCount)
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	now := time.UnixMilli(state.TimeMs())
	for _, atOnce := range []bool{true, false} {
		for repoId := range stores.signerIds {
			stores.signerIds[repoId] = phone.sidecarId
		}
		stores.take()
		keys := &testMovedKeysOwed{stores: stores}
		client := stores.client(net.owner.sidecarId)
		client.args = &EvsClientArgs{Gkm: keys}
		if atOnce {
			if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, now, true); err != nil {
				t.Fatalf("right after the revocation: %v", err)
			}
			if _, signedIds := stores.take(); len(signedIds) != repoCount || keys.askCount != 0 || len(keys.vouchedIds) != 0 {
				t.Errorf("right after the revocation %d repos are signed for, the keys asked about %d times and vouched for in %d",
					len(signedIds), keys.askCount, len(keys.vouchedIds))
			}
		}
		// the owner alone may sign, so each is its turn at once
		wait, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, now, false)
		if err != nil || wait != 0 || len(keys.vouchedIds) != repoCount {
			t.Errorf("the keeper, after a signing at once %v: vouched for the keys of %d repos, waits %s: %v", atOnce, len(keys.vouchedIds), wait, err)
		}
		if _, signedIds := stores.take(); !atOnce && (len(signedIds) != repoCount || !slices.Equal(keys.signedCounts, []int{repoCount, repoCount, repoCount})) {
			t.Errorf("the keeper signs for %d repos, and vouched for keys once %v were signed for", len(signedIds), keys.signedCounts)
		}
	}
}

// No base waits for a vault's merge streams, so what a held base was for is saved right after a pass that leaves nothing
// else to be signed for, also where the store of a vault that no merge made does not answer.
func TestAVaultsMergeStreamsKeepNoBaseHeld(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a vault")
	net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	now := time.UnixMilli(state.TimeMs())
	history := &EvsMovedOwed{RefId: testConfigId("a ref"), Version: 1, SignerId: phone.sidecarId}
	stream := &EvsMovedOwed{
		RefId: testConfigId("a merge stream"), Version: 1, SignerId: phone.sidecarId,
		vouch: func(ctx context.Context, auth *bridge.AuthPin) error { return errTestMovedAgainAway },
	}
	for i, row := range []struct {
		merged    bool
		owed      []*EvsMovedOwed
		lookErr   error
		wantOwing bool
	}{
		{owed: []*EvsMovedOwed{stream}},
		{merged: true, owed: []*EvsMovedOwed{stream}},
		{merged: true, owed: []*EvsMovedOwed{stream, history}, wantOwing: true},
		{lookErr: errTestMovedAgainAway},
		{merged: true, lookErr: errTestMovedAgainAway, wantOwing: true},
	} {
		client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
		client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
			if lookedId != repoId {
				return &evsMovedLook{}, nil
			}
			return &evsMovedLook{merged: row.merged, vault: true, signerIds: []Id{phone.sidecarId}, owed: row.owed}, row.lookErr
		}
		client.movedAgain.sign = func(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error { return errTestMovedAgainAway }
		// an earlier look, which tells what the vault is where the store does not answer
		client.movedAgain.keep(repoId, &evsMovedLook{merged: row.merged, vault: true, signerIds: []Id{phone.sidecarId}}, 0)
		_, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, now, true)
		if owing := client.movedAgain.isOwing(); !errors.Is(err, errTestMovedAgainAway) || owing != row.wantOwing {
			t.Errorf("row %d: a base waits %v: %v", i, owing, err)
		}
	}
}

// A vault that a merge made is looked at in every pass until the record is bound, which alone knows its merge streams.
// The keys that merge carried in need nothing of the record: they are vouched for at once, and once.
func TestAVaultsKeysAreVouchedForBeforeItsRecordIsBound(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := net.movedRepo(net.owner, "a vault moved in")
	state := net.log.State()
	keys := &testMovedKeys{repoId: repoId, owed: true}
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger(), args: &EvsClientArgs{Gkm: keys}}
	lookCount, unbound := 0, true
	client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
		if lookedId != repoId {
			return &evsMovedLook{}, nil
		}
		lookCount += 1
		return &evsMovedLook{merged: true, vault: true, unbound: unbound, signerIds: []Id{net.owner.sidecarId}}, nil
	}
	for i, row := range []struct {
		unbound             bool
		lookCount, askCount int
	}{
		{unbound: true, lookCount: 1, askCount: 1},
		// asked once more, since the store alone says that the vouch stands
		{unbound: true, lookCount: 2, askCount: 2},
		{unbound: true, lookCount: 3, askCount: 2},
		{lookCount: 4, askCount: 2},
		{lookCount: 4, askCount: 2},
	} {
		unbound = row.unbound
		// the owner alone may sign, so it is its turn at once
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false); err != nil {
			t.Fatalf("pass %d: %v", i+1, err)
		}
		if lookCount != row.lookCount || keys.askCount != row.askCount || keys.vouchCount != 1 {
			t.Errorf("after pass %d: %d looks, asked %d times about the keys and vouched for %d times", i+1, lookCount, keys.askCount, keys.vouchCount)
		}
	}
}

// A pass that failed goes again later each time, but no later than this device's turn in another repo, and at once for a
// device that ended since.
func TestAFailedPassKeepsNoOtherRepoWaiting(t *testing.T) {
	settings := DefaultEvsSettings()
	now := time.UnixMilli(testConfigStartMs)
	retry := evsMovedAgainRetry{}
	want := settings.MovedAgainRetryWait
	for try := range 8 {
		if wait := retry.passed(settings, now, 5, 0, true); wait != want || retry.left(now, 5) != want || retry.left(now.Add(want), 5) != 0 {
			t.Fatalf("failure %d: again in %s, want %s", try+1, wait, want)
		}
		want = min(2*want, settings.MovedAgainMaxRetryWait)
	}
	if want != settings.MovedAgainMaxRetryWait {
		t.Fatalf("eight failures wait %s", want)
	}
	if wait := retry.passed(settings, now, 5, settings.MovedAgainTurnWait, true); wait != settings.MovedAgainTurnWait || retry.left(now, 5) != wait {
		t.Errorf("its turn in another repo comes in %s", wait)
	}
	if left := retry.left(now, 6); left != 0 {
		t.Errorf("a device that ended since waits %s", left)
	}
	if wait := retry.passed(settings, now, 6, 0, true); wait != settings.MovedAgainRetryWait {
		t.Errorf("its own first failure waits %s", wait)
	}
	if wait := retry.passed(settings, now, 6, time.Minute, false); wait != time.Minute || retry.left(now, 6) != 0 {
		t.Errorf("a pass that did not fail waits %s", wait)
	}
}

// What a held base was for is saved again after each wait while it is held, with nothing moving in the log, and once more
// as nothing holds it.
func TestAHeldBaseIsSavedAgainAfterAWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	clock := newTestConfigClock()
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
	saves, saveCount := make(chan struct{}, 8), 0
	client.movedAgain.save = func(ctx context.Context) {
		if saveCount += 1; saveCount < 3 {
			// its base is held as well
			client.movedAgain.swapHeld(true)
		}
		saves <- struct{}{}
	}
	running := &Sidecar{clock: clock}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		running.runHeldBase(ctx, client)
	}()
	client.movedAgain.swapHeld(true)
	for save := range 3 {
		select {
		case wait := <-clock.armed:
			if wait != client.settings.MovedAgainRetryWait {
				t.Fatalf("save %d waits %s", save+1, wait)
			}
		case <-ctx.Done():
			t.Fatalf("nobody saves what the held base was for a %d. time", save+1)
		}
		if len(saves) != 0 {
			t.Fatalf("save %d did not wait", save+1)
		}
		clock.Advance(client.settings.MovedAgainRetryWait)
		select {
		case <-saves:
		case <-ctx.Done():
			t.Fatalf("save %d did not follow its wait", save+1)
		}
	}
	if client.movedAgain.swapHeld(false) {
		t.Error("held after a save that nothing held")
	}
	cancel()
	<-ended
}
