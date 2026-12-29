//go:build !sidecar_http && !ios_extension

package sidecar

// What signing for merged repos asks of their stores, and how long anybody waits for it: many repos at once, a store that
// is away, and what waits beside them.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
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

// A keeper's turn is counted anew the same way: from the later end, not from the one that a base passed.
func TestAKeepersTurnBeginsAnewForALaterEnd(t *testing.T) {
	net := newTestConfigNet(t)
	first, second, third := net.admitAdmin("lost phone"), net.admitAdmin("second admin"), net.admitAdmin("third admin")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	for _, device := range []testConfigDevice{first, second, third} {
		net.repoAdmin(net.owner, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	}
	store := &testMovedAgainStore{repoId: repoId, signerId: first.sidecarId, state: net.log.State}
	start := time.UnixMilli(net.log.State().TimeMs())
	net.revokeLost(net.owner, first.sidecarId)
	// the last of those left once the second admin is gone too, so its turn is the second
	signers := slices.DeleteFunc(net.log.State().movedSigners(repoId, nil), func(signerId Id) bool { return signerId == second.sidecarId })
	if len(signers) != 2 {
		t.Fatalf("%d devices may sign once both ended", len(signers))
	}
	keeperId := signers[1]
	client := store.client(keeperId)
	turnWait := client.settings.MovedAgainTurnWait
	pass := func(name string, at time.Time, wantSigned int, wantWait time.Duration) {
		t.Helper()
		wait, err := client.signMovedAgainPass(t.Context(), net.log.State(), keeperId, at, false)
		if err != nil || store.signCount != wantSigned || wantWait != 0 && wait != wantWait {
			t.Fatalf("%s: signed %d times, waits %s, %v", name, store.signCount, wait, err)
		}
	}
	pass("the first end", start, 0, 0)
	state := net.log.State()
	if verdict := net.fold(net.owner, state.Pin().GetVersion(), state.Base().GetConfigVersion()); !verdict.Accepted() {
		t.Fatalf("the base past the first end: %v", verdict.Refusal)
	}
	store.signerId = second.sidecarId
	net.revokeLost(net.owner, second.sidecarId)
	later := start.Add(10 * turnWait)
	pass("a later end", later, 0, turnWait)
	pass("the turn since the later end", later.Add(turnWait), 1, 0)
}

// The log gives the end of a role no position. What a device that goes with its role moved in holds a base as any other's
// does, at each try, and anew where a base passed such an end before; for the one that base passed, which it may be nobody
// can sign for, there is no other hold.
func TestAHoldBeginsAnewForARoleThatEnds(t *testing.T) {
	net := newTestConfigNet(t)
	firstId, first := net.consentedMember("an admin by role")
	secondId, second := net.consentedMember("another admin by role")
	adminSet := func(admins ...[]byte) {
		t.Helper()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
			Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: admins,
		})
	}
	// the second admin comes as the first goes: with three Owners and Admins a change of them takes two signatures
	adminSet(firstId.Bytes())
	repoId := testConsentRowsRepo(net, net.owner, "a Team record moved in", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	store := &testMovedAgainStore{repoId: repoId, signerId: first.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
	client := store.client(net.owner.sidecarId)
	start, hold := time.UnixMilli(net.log.State().TimeMs()), client.settings.MovedAgainHold
	if _, err := client.signMovedAgainPass(t.Context(), net.log.State(), net.owner.sidecarId, start, false); err != nil || store.lookCount != 1 {
		t.Fatalf("the keeper's first look: %d looks, %v", store.lookCount, err)
	}
	requireHeld := func(name string, after time.Duration, want bool) {
		t.Helper()
		err := client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, true, start.Add(after))
		if errors.Is(err, ErrConfigBaseMovedOwed) != want || !want && err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	adminSet(secondId.Bytes())
	if end := net.log.State().movedAdminEnd(repoId, first.sidecarId); end != 0 || EvsRepoAdminStands(net.log.State(), repoId, first.sidecarId) {
		t.Fatalf("the first role ended at %d", end)
	}
	requireHeld("the first role's end", 0, true)
	requireHeld("the next try", time.Minute, true)
	requireHeld("the first hold is over", hold, false)
	state := net.log.State()
	if verdict := net.fold(net.owner, state.Pin().GetVersion(), state.Base().GetConfigVersion()); !verdict.Accepted() {
		t.Fatalf("the base past the first role's end: %v", verdict.Refusal)
	}
	requireHeld("an end that a base passed", hold+time.Minute, false)
	store.signerId = second.sidecarId
	adminSet()
	requireHeld("a later role's end", hold+2*time.Minute, true)
	requireHeld("while the later hold lasts", 2*hold+time.Minute, true)
	requireHeld("the later hold is over", 2*hold+2*time.Minute, false)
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

// The rows give no position to the end of a row that counts no more though nothing removed it, as of a Team record's or a
// directory's maker whose role ended, or of a suspended device. Such an end since the newest base holds the next one, also
// where the row was removed and filed again before, and one that a base passed holds none: neither where a device that
// starts finds the store away, nor where what was moved in is owed still, as with nobody who can prove it.
func TestABaseThatPassedTheEndOfARoleHoldsNoOther(t *testing.T) {
	for _, kind := range []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_GENERAL,
	} {
		net := newTestConfigNet(t)
		member, laptop := net.consentedMember("the member who moved it in")
		byRole := kind != protocol.RepoKind_REPO_KIND_GENERAL
		adminSet := func(admins ...[]byte) {
			t.Helper()
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: admins,
			})
		}
		fold := func() {
			t.Helper()
			state := net.log.State()
			if verdict := net.fold(net.owner, state.Pin().GetVersion(), state.Base().GetConfigVersion()); !verdict.Accepted() {
				t.Fatalf("%s, a base: %v", kind, verdict.Refusal)
			}
		}
		if byRole {
			adminSet(member.Bytes())
		}
		repoId := testConsentRowsRepo(net, laptop, "a repo moved in", kind)
		switch kind {
		case protocol.RepoKind_REPO_KIND_TEAM_RECORD:
			net.repoAdmin(net.owner, repoId, laptop.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE)
			net.repoAdmin(laptop, repoId, laptop.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
		case protocol.RepoKind_REPO_KIND_GENERAL:
			net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
				Header: net.header(), RepoId: repoId.Bytes(), Subject: net.ownerMemberId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
			})
		}
		fold()

		store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
		requireHeld := func(name string, client *EvsClient, want bool) {
			t.Helper()
			state := net.log.State()
			err := client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, true, time.UnixMilli(state.TimeMs()))
			if errors.Is(err, ErrConfigBaseMovedOwed) != want || !want && err != nil {
				t.Errorf("%s, %s, the store's error %v: %v", kind, name, store.lookErr, err)
			}
		}
		requireStarted := func(name string, want bool) {
			t.Helper()
			for _, lookErr := range []error{nil, errTestMovedAgainAway} {
				store.lookErr = lookErr
				requireHeld(name, store.client(net.owner.sidecarId), want)
			}
			store.lookErr = nil
		}
		requireStarted("while the maker stands", false)
		if byRole {
			state := net.log.State()
			end := state.movedRoleChange(MemberRoleMove{MemberId: member, Role: testRoleAdmin, NewRole: testRoleMember})
			if leaving := end.leavingIds(state, repoId); !slices.Equal(leaving, []Id{laptop.sidecarId}) {
				t.Errorf("%s: a change of roles ends %v", kind, leaving)
			}
			adminSet()
		} else {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: net.header(), Subject: laptop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("who moved a repo in"),
			})
		}
		// a row removed before names the maker beside the one filed since
		if gone, at := net.log.State().movedRowAdminsGone(repoId, nil); !slices.Equal(slices.Compact(gone), []Id{laptop.sidecarId}) || at != 0 {
			t.Fatalf("%s: %v are gone, at %d", kind, gone, at)
		}
		requireStarted("an end since the newest base", true)
		fold()
		store.lookCount, store.signCount = 0, 0
		requireStarted("an end that the newest base passed", false)
		if store.lookCount != 0 {
			t.Errorf("%s: the store is asked %d times about an end that a base passed", kind, store.lookCount)
		}
		looked := store.client(net.owner.sidecarId)
		looked.movedAgain.keep(repoId, &evsMovedLook{merged: true, signerIds: []Id{laptop.sidecarId}}, net.log.State().Pin().GetVersion())
		requireHeld("what is owed still past that base", looked, false)
		if store.lookCount != 1 || store.signCount != 0 {
			t.Errorf("%s: past that base %d looks and %d signings", kind, store.lookCount, store.signCount)
		}
	}
}

// The row of whoever made the Team's directory ends with their role as that of its record's maker does, at no position the
// rows name (§8.8's directory and team_record rows). With the store away that is all a device that has just started can
// tell, so its base is held as for any admin who is gone, and no longer. Once the store said that another signed there, the
// row tells nothing more, and some device's end holds no base.
func TestAStoreThatIsAwayHoldsABaseWhereATeamsRepoLostItsMaker(t *testing.T) {
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_DIRECTORY} {
		net := newTestConfigNet(t)
		member, laptop := net.consentedMember("an admin who made it")
		tablet := net.admitMemberDevice("lost tablet")
		adminSet := func(admins ...[]byte) {
			t.Helper()
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: admins,
			})
		}
		adminSet(member.Bytes())
		repoId := testConsentRowsRepo(net, laptop, "the Team's own repo", kind)
		adminSet()
		if gone, at := net.log.State().movedRowAdminsGone(repoId, nil); !slices.Equal(gone, []Id{laptop.sidecarId}) || at != 0 {
			t.Fatalf("%s: once the role ended %v are gone, at %d", kind, gone, at)
		}
		store := &testMovedAgainStore{repoId: repoId, signerId: net.owner.sidecarId, state: net.log.State, lookErr: errTestMovedAgainAway}
		client := store.client(net.owner.sidecarId)
		start := time.UnixMilli(net.log.State().TimeMs())
		hold := func(own bool, after time.Duration) error {
			return client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, own, start.Add(after))
		}
		for i, row := range []struct {
			own   bool
			after time.Duration
			held  bool
		}{
			{own: false, after: 0, held: true},
			{own: true, after: 0, held: true},
			{own: false, after: client.settings.MovedAgainSaveHold},
			{own: true, after: client.settings.MovedAgainSaveHold, held: true},
			{own: true, after: client.settings.MovedAgainHold},
		} {
			if err := hold(row.own, row.after); errors.Is(err, ErrConfigBaseMovedOwed) != row.held || !row.held && err != nil {
				t.Errorf("%s, row %d: %v", kind, i, err)
			}
		}

		store.lookErr, store.lookCount = nil, 0
		if _, err := client.signMovedAgainPass(t.Context(), net.log.State(), net.owner.sidecarId, start, false); err != nil || store.lookCount != 1 || store.signCount != 0 {
			t.Fatalf("%s, the keeper's look: %d looks, signed %d times, %v", kind, store.lookCount, store.signCount, err)
		}
		store.lookErr = errTestMovedAgainAway
		net.revokeLost(net.owner, tablet.sidecarId)
		for _, own := range []bool{false, true} {
			if err := hold(own, 0); err != nil {
				t.Errorf("%s, another signed there, the loop's own %v: %v", kind, own, err)
			}
		}
		if store.lookCount != 3 {
			t.Errorf("%s: each base after a device's end asks the store once, not %d times in all", kind, store.lookCount)
		}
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
	repoIds := slices.SortedFunc(maps.Keys(stores.signerIds), Id.Cmp)
	for pass := range 2 {
		state := net.log.State()
		_, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a pass whose keys nobody answered for: %v", err)
		}
		if pass == 0 {
			// a signing makes its device an admin of the repo in the log, which the next pass reads
			for _, repoId := range repoIds {
				net.repoAdmin(net.owner, repoId, net.owner.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
			}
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

// Counts the question. Nobody vouches for a repo's keys until this device does.
func (self *testMovedKeysOwed) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askCount += 1
	return Id{}, !slices.Contains(self.vouchedIds, repoId), nil
}

// Keeps the vouch, with how many histories were signed for by then.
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

// A merged vault's keys need no record: they are vouched for while the record, which looks at the vault's merge streams,
// is not bound here, and the vault is looked at again at each pass until it is.
func TestAMergedVaultsKeysWaitForNoRecord(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := net.movedRepo(net.owner, "a merged vault")
	keys := &testMovedKeys{repoId: repoId, owed: true}
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger(), args: &EvsClientArgs{Gkm: keys}}
	lookCount := 0
	client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
		if lookedId != repoId {
			return &evsMovedLook{}, nil
		}
		lookCount += 1
		return &evsMovedLook{merged: true, vault: true, unbound: true, signerIds: []Id{net.owner.sidecarId}}, nil
	}
	state := net.log.State()
	for pass := range 2 {
		wait, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false)
		if err != nil || wait != 0 || keys.vouchCount != 1 || lookCount != pass+1 {
			t.Errorf("pass %d: %d looks, vouched for the keys %d times, waits %s: %v", pass+1, lookCount, keys.vouchCount, wait, err)
		}
	}
}

// What a held base was for is saved again once a pass leaves no history owed: a vault's merge streams that nobody could
// vouch for keep it no more than keys do, and a ref that a merge moved does.
func TestMergeStreamsThatAreOwedLeaveNoBaseWaiting(t *testing.T) {
	for _, moved := range []bool{false, true} {
		net := newTestConfigNet(t)
		phone := net.admitAdmin("lost phone")
		repoId := net.movedRepo(net.owner, "a vault")
		net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
		net.revokeLost(net.owner, phone.sidecarId)
		client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
		client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
			if lookedId != repoId {
				return &evsMovedLook{}, nil
			}
			look := &evsMovedLook{merged: moved, vault: true, signerIds: []Id{phone.sidecarId}}
			look.owed = append(look.owed, &EvsMovedOwed{RefId: testConfigId("a merge stream"), Version: 1, SignerId: phone.sidecarId, vouch: func(ctx context.Context, auth *bridge.AuthPin) error {
				return errTestMovedAgainAway
			}})
			if moved {
				look.owed = append(look.owed, &EvsMovedOwed{RefId: testConfigId("a ref"), Version: 1, SignerId: phone.sidecarId})
			}
			return look, nil
		}
		client.movedAgain.sign = func(ctx context.Context, signedId Id, owed []*EvsMovedOwed) error { return errTestMovedAgainAway }
		state := net.log.State()
		_, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false)
		if !errors.Is(err, errTestMovedAgainAway) || client.movedAgain.isOwing() != moved {
			t.Errorf("with a moved ref %v: a base waits: %v, %v", moved, client.movedAgain.isOwing(), err)
		}
		// the signing that failed had the look forgotten, and the next base asks again for a history alone
		if owed, passed := client.movedAgain.owedSeen(state, repoId); owed != moved || passed {
			t.Errorf("with a moved ref %v: a base asks again: %v, for an end that a base passed: %v", moved, owed, passed)
		}
		// nor does a look at it that fails have a base wait, where the last one found no ref that a merge moved
		away := false
		client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
			if away {
				return nil, errTestMovedAgainAway
			}
			return &evsMovedLook{merged: moved, vault: true, signerIds: []Id{phone.sidecarId}}, nil
		}
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false); err != nil || client.movedAgain.isOwing() {
			t.Errorf("with a moved ref %v, after a look that found nothing owed: a base waits: %v, %v", moved, client.movedAgain.isOwing(), err)
		}
		away = true
		_, err = client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false)
		if !errors.Is(err, errTestMovedAgainAway) || client.movedAgain.isOwing() != moved {
			t.Errorf("with a moved ref %v, after a look that failed: a base waits: %v, %v", moved, client.movedAgain.isOwing(), err)
		}
	}
}

// A signing has the look before it forgotten, whether it came to stand or not. Where the next look then gets no answer, no
// base waits for a vault that owed merge streams alone, and the vault is looked at and signed for once its store answers.
func TestASigningLeavesNoBaseWaitingForMergeStreams(t *testing.T) {
	for _, signs := range []bool{false, true} {
		net := newTestConfigNet(t)
		phone := net.admitAdmin("lost phone")
		repoId := net.movedRepo(net.owner, "a vault")
		net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
		net.revokeLost(net.owner, phone.sidecarId)
		state := net.log.State()
		now := time.UnixMilli(state.TimeMs())
		away, signs, lookCount, signCount := false, signs, 0, 0
		client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
		client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
			if lookedId != repoId {
				return &evsMovedLook{}, nil
			}
			lookCount += 1
			if away {
				return nil, errTestMovedAgainAway
			}
			// a signer whose key changed stands for no stream, though it administers the vault
			return &evsMovedLook{vault: true, signerIds: []Id{net.owner.sidecarId}, owed: []*EvsMovedOwed{{
				RefId: testConfigId("a merge stream"), Version: 1, SignerId: net.owner.sidecarId,
				vouch: func(ctx context.Context, auth *bridge.AuthPin) error { return nil },
			}}}, nil
		}
		client.movedAgain.sign = func(ctx context.Context, signedId Id, owed []*EvsMovedOwed) error {
			signCount += 1
			if signs {
				return nil
			}
			return errTestMovedAgainAway
		}
		pass := func(when string, fails bool, looks int, signings int) {
			t.Helper()
			_, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, now, false)
			if errors.Is(err, errTestMovedAgainAway) != fails || client.movedAgain.isOwing() || lookCount != looks || signCount != signings {
				t.Errorf("signs %v, %s: a base waits %v, %d looks, %d signings: %v", signs, when, client.movedAgain.isOwing(), lookCount, signCount, err)
			}
		}
		pass("the first pass", !signs, 1, 1)
		away = true
		pass("a pass with the store away", true, 2, 1)
		for _, own := range []bool{false, true} {
			if err := client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, own, now); err != nil {
				t.Errorf("signs %v: a base, the loop's own %v, waits: %v", signs, own, err)
			}
		}
		away, signs = false, true
		pass("a pass with the store back", false, 3, 2)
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

// A repo that its store has yet to open as a device looks, as while a merge brings it, is looked at again until it opens,
// with nothing moving in the log. So the device can sign once whoever moved it in is gone: what it has never looked at it
// can prove nothing of. A repo that the store refuses for good is left alone.
func TestARepoOnItsWayInIsLookedAtUntilItOpens(t *testing.T) {
	errUnproven := errors.New("nothing this device verified proves the merged history")
	for name, unopened := range map[string]error{
		"on its way in":  &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
		"not placed yet": &EvsError{Status: http.StatusNotFound, Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
		"at a cut-over":  ErrEvsMovedNotActive,
	} {
		t.Run(name, func(t *testing.T) {
			net := newTestConfigNet(t)
			phone := net.admitAdmin("the phone that moves it in")
			stores := net.movedReposOfPhone(phone, 1)
			client, ownId := stores.client(net.owner.sidecarId), net.owner.sidecarId
			settings, start := client.settings, time.UnixMilli(net.log.State().TimeMs())
			opensAt, now, lookTimes, proven := start.Add(3*time.Minute), start, []time.Duration{}, false
			stores.look = func(ctx context.Context, repoId Id) error {
				lookTimes = append(lookTimes, now.Sub(start))
				if now.Before(opensAt) {
					return unopened
				}
				proven = proven || EvsRepoAdminStands(net.log.State(), repoId, phone.sidecarId)
				return nil
			}
			stores.sign = func(ctx context.Context, repoId Id) error {
				if !proven {
					return errUnproven
				}
				return nil
			}
			pass := func() time.Duration {
				t.Helper()
				wait, err := client.signMovedAgainPass(t.Context(), net.log.State(), ownId, now, false)
				if err != nil {
					t.Fatalf("after %s: %v", now.Sub(start), err)
				}
				return wait
			}
			// a move of the log right after the first look puts off no later one
			pass()
			for wait := pass(); 0 < wait; wait = pass() {
				if len(lookTimes) == 32 {
					t.Fatalf("no end of the looks: %s", lookTimes)
				}
				now = now.Add(wait)
			}
			wait := settings.MovedAgainRetryWait
			if want := []time.Duration{0, 0, wait, 2 * wait, 4 * wait, 8 * wait, 16 * wait, 32 * wait}; !slices.Equal(lookTimes, want) {
				t.Errorf("looked at after %s, want %s", lookTimes, want)
			}
			net.revokeLost(net.owner, phone.sidecarId)
			pass()
			if _, signedIds := stores.take(); len(signedIds) != 1 {
				t.Errorf("signed for %d repos once the phone is gone", len(signedIds))
			}
		})
	}

	net := newTestConfigNet(t)
	_, phone := net.consentedMember("a member")
	stores := net.movedReposOfPhone(phone, 1)
	client, state := stores.client(net.owner.sidecarId), net.log.State()
	stores.look = func(ctx context.Context, repoId Id) error {
		return &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED}
	}
	if wait, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), false); wait != 0 || err != nil {
		t.Errorf("a deleted repo is looked at again in %s, %v", wait, err)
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
		// the pass that a client's component runs, which follows no config here and has the held base saved beside it
		running.runMovedAgain(ctx, client)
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

// What a base was held for stays to be saved while this device's config follower does not stand, as while its authority
// is installed again, and is saved once it does.
func TestAHeldBaseWaitsForAConfigThatStands(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
	running := &Sidecar{clock: newTestConfigClock(), log: NewNoopLogger()}
	client.movedAgain.swapHeld(true)
	stopped, stop := context.WithCancel(ctx)
	stop()
	running.saveHeld(stopped, client)
	if !client.movedAgain.swapHeld(true) {
		t.Fatal("what the held base was for is dropped while no config stands")
	}
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		running.saveHeld(ctx, client)
	}()
	config := &ConfigClient{}
	running.configFollower.Store(&SidecarConfigFollower{client: config, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	running.setAuthority(&ConfigAuthority{client: config})
	select {
	case <-saved:
	case <-ctx.Done():
		t.Fatal("what the held base was for is not saved once the config stands")
	}
	if client.movedAgain.swapHeld(false) {
		t.Error("held still, with its save made")
	}
}

// The removals a SCIM signer signs sign first for what each leaving member moved in, as a person's removal does. Nobody
// is there to ask, so stores that refuse the signing keep no removal back.
func TestTheScimSignerSignsForWhatALeaverMovedIn(t *testing.T) {
	for _, refused := range []error{nil, errTestMovedAgainAway} {
		net := newTestConfigNet(t)
		leaver, phone := net.consentedMember("queued leaver")
		stores := net.movedReposOfPhone(phone, 2)
		sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
		// the owner's device, which reads the repos and may sign there once the phone is gone, is the scim_signer
		func() {
			sidecar.stateLock.Lock()
			defer sidecar.stateLock.Unlock()
			sidecar.identity.SidecarId = net.owner.sidecarId
		}()
		net.designateScimSigner(net.owner.sidecarId, 2)
		authority.setState(net.log.State())
		sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{&EvsComponent{client: stores.client(net.owner.sidecarId)}}}
		pauses := atomic.Int64{}
		stores.sign = func(ctx context.Context, repoId Id) error {
			if pauses.Load() != 1 {
				t.Errorf("repo %s is signed for on the time of the request that asks, %d pauses", repoId, pauses.Load())
			}
			if posts := deltaApi.postsSoFar(); len(posts) != 0 {
				t.Errorf("repo %s is signed for after %d statements went out", repoId, len(posts))
			}
			return refused
		}
		signer := NewConfigScimSigner(t.Context(), sidecar, &testScimChangeSource{memberIds: []Id{leaver}}, &ConfigScimSignerSettings{PassMaxCount: 64})
		defer signer.Close()
		pass, err := signer.Pass(withRequestPause(t.Context(), func() func() {
			pauses.Add(1)
			return func() { pauses.Add(-1) }
		}))
		if err != nil || !slices.Equal(pass.Signed, []Id{leaver}) || len(deltaApi.postsSoFar()) != 1 {
			t.Fatalf("stores that answer %v: %+v, %v, %d statements", refused, pass, err, len(deltaApi.postsSoFar()))
		}
		if pauses.Load() != 0 {
			t.Errorf("stores that answer %v: %d pauses outlast the pass", refused, pauses.Load())
		}
		if _, signedIds := stores.take(); len(signedIds) != 2 {
			t.Errorf("stores that answer %v: %d of 2 repos were signed for before the removal", refused, len(signedIds))
		}
	}
}
