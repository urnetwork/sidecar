//go:build !sidecar_http && !ios_extension

package sidecar

// A repo whose mover is removed: who signs for it again, in whose turn, that no base passes the end meanwhile, and
// what the person who removes them reads first.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A general repo of a member's, made by creator, that no inbox is.
func (self *testConfigNet) movedRepo(creator testConfigDevice, label string) Id {
	self.t.Helper()
	repoId := testConfigId(label)
	self.mustPost(creator, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	return repoId
}

// Posts a change of repoId's admins, signed by signer.
func (self *testConfigNet) repoAdmin(signer testConfigDevice, repoId Id, sidecarId Id, change protocol.RepoAdminChange) {
	self.t.Helper()
	self.mustPost(signer, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: self.header(), RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: change,
	})
}

// Posts the revocation of a device its owner lost.
func (self *testConfigNet) revokeLost(signer testConfigDevice, sidecarId Id) {
	self.t.Helper()
	self.mustPost(signer, bridge.SignedType_SIGNED_SIDECAR_REVOKE, self.revocation(testConfigDevice{sidecarId: sidecarId}, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
}

// Who signs for a repo whose admin goes: its admins that stand, and without one the devices that may make themselves one,
// a config writer that reads it. A member who only reads it never may.
func TestMovedSignersAreWhoCouldSignAMoveThere(t *testing.T) {
	net := newTestConfigNet(t)
	leaving := net.admitAdmin("leaving admin")
	member, reader := net.consentedMember("reading member")
	repoId := net.movedRepo(leaving, "a repo moved in")
	net.mustPost(leaving, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: member.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	leavingIds := []Id{leaving.sidecarId}
	requireSigners := func(name string, leavingIds []Id, want ...Id) {
		t.Helper()
		if got := net.log.State().movedSigners(repoId, leavingIds); !slices.Equal(got, want) {
			t.Errorf("%s: %v may sign, want %v", name, got, want)
		}
	}
	requireSigners("before", nil, leaving.sidecarId)
	// no config writer but the leaving one reads it
	requireSigners("the admin leaves", leavingIds)
	if !net.log.State().movedReadersStay(repoId, leavingIds, nil) {
		t.Error("the member who reads it is not counted")
	}
	if net.log.State().movedReadersStay(repoId, []Id{leaving.sidecarId, reader.sidecarId}, nil) {
		t.Error("somebody goes on reading a repo everyone left")
	}

	net.mustPost(leaving, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: net.owner.memberId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	requireSigners("a config writer reads it", leavingIds, net.owner.sidecarId)
	net.repoAdmin(leaving, repoId, reader.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	requireSigners("another admin stands", leavingIds, reader.sidecarId)

	if gone, at := net.log.State().movedRowAdminsGone(repoId, nil); len(gone) != 0 || at != 0 {
		t.Errorf("%v are gone before anybody is, at %d", gone, at)
	}
	net.revokeLost(net.owner, leaving.sidecarId)
	revokedAt := net.log.State().Pin().GetVersion()
	if gone, at := net.log.State().movedRowAdminsGone(repoId, nil); !slices.Equal(gone, leavingIds) || at != revokedAt || net.log.State().movedNewestEnd(repoId) != revokedAt {
		t.Fatalf("after the revocation at %d: %v are gone, at %d", revokedAt, gone, at)
	}
	if EvsRepoAdminStands(net.log.State(), repoId, leaving.sidecarId) {
		t.Error("a revoked device administers the repo still")
	}
}

// What a store that is away answers.
var errTestMovedAgainAway = errors.New("the store is away")

// A store that holds one merged repo, whose EvsMoved signerId signed.
type testMovedAgainStore struct {
	repoId    Id
	signerId  Id
	state     func() *ConfigState
	lookErr   error
	proofErr  error
	signErr   error
	lookCount int
	signCount int
}

// The client of ownId over the store: what it signs again it then stands for.
func (self *testMovedAgainStore) client(ownId Id) *EvsClient {
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
	client.movedAgain.look = func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error) {
		if repoId != self.repoId {
			return &evsMovedLook{}, nil
		}
		self.lookCount += 1
		if self.lookErr != nil {
			return nil, self.lookErr
		}
		look := &evsMovedLook{merged: true, signerIds: []Id{self.signerId}}
		if slices.Contains(leavingIds, self.signerId) || !EvsRepoAdminStands(self.state(), repoId, self.signerId) {
			look.owed = []*EvsMovedOwed{{RefId: testConfigId("a ref"), Version: 1, SignerId: self.signerId, Err: self.proofErr}}
		}
		return look, nil
	}
	client.movedAgain.sign = func(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error {
		self.signCount += 1
		if self.signErr == nil {
			self.signerId = ownId
		}
		return self.signErr
	}
	return client
}

// No base passes the end of an admin while what they moved in is owed: the loop's is held for MovedAgainHold and one a
// person waits for for MovedAgainSaveHold, each asking again; once signed, or where a store takes none, it goes on.
func TestABaseWaitsForWhatARemovedDeviceMovedIn(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	store := &testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
	client := store.client(net.owner.sidecarId)
	start := time.UnixMilli(net.log.State().TimeMs())
	hold := func(own bool, after time.Duration) error {
		return client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, own, start.Add(after))
	}
	if err := hold(true, 0); err != nil || store.lookCount != 0 {
		t.Errorf("a base before anybody is gone asks the store %d times: %v", store.lookCount, err)
	}
	net.revokeLost(net.owner, phone.sidecarId)
	for i, row := range []struct {
		own   bool
		after time.Duration
		held  bool
	}{
		{own: false, after: 0, held: true},
		{own: true, after: 0, held: true},
		{own: false, after: client.settings.MovedAgainSaveHold - 1, held: true},
		{own: false, after: client.settings.MovedAgainSaveHold},
		{own: true, after: client.settings.MovedAgainSaveHold, held: true},
		{own: true, after: client.settings.MovedAgainHold - 1, held: true},
		{own: true, after: client.settings.MovedAgainHold},
	} {
		if err := hold(row.own, row.after); errors.Is(err, ErrConfigBaseMovedOwed) != row.held || !row.held && err != nil {
			t.Errorf("row %d: %v", i, err)
		}
	}
	if store.signCount != 5 {
		t.Errorf("each held base tries to sign first, not %d times", store.signCount)
	}
	if !client.movedAgain.swapHeld(false) {
		t.Error("nobody saves what the held base was for")
	}

	store.lookErr = errTestMovedAgainAway
	if err := hold(false, 0); !errors.Is(err, ErrConfigBaseMovedOwed) {
		t.Errorf("a store that is away, which can't say that nothing is owed: %v", err)
	}
	store.lookErr, store.signErr = nil, ErrEvsMovedAgainUnsupported
	if err := hold(false, 0); err != nil {
		t.Errorf("a store that takes none holds the log: %v", err)
	}
	store.signErr = nil
	for range 2 {
		if err := hold(false, 0); err != nil || store.signerId != net.owner.sidecarId {
			t.Errorf("signed again: %v", err)
		}
	}
	looks := store.lookCount
	if err := hold(true, 0); err != nil || store.lookCount != looks {
		t.Errorf("what is signed is asked about %d times more: %v", store.lookCount-looks, err)
	}
}

// A repo the writer does not read holds its loop's base alone, and none once a base passed the end or nobody may sign.
func TestABaseOfAWriterThatDoesNotReadTheRepoWaitsInItsLoopAlone(t *testing.T) {
	net := newTestConfigNet(t)
	member, phone := net.consentedMember("another member")
	repoId := net.movedRepo(phone, "their repo")
	laptop := net.device("their laptop", member)
	net.admitDevice(net.owner, laptop, 0)
	net.repoAdmin(phone, repoId, laptop.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	net.revokeLost(net.owner, phone.sidecarId)
	store := &testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State}
	client := store.client(net.owner.sidecarId)
	hold := func(own bool) error {
		state := net.log.State()
		return client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, own, time.UnixMilli(state.TimeMs()))
	}
	if err := hold(false); err != nil {
		t.Errorf("a person's change waits for a repo nobody here can sign for: %v", err)
	}
	if err := hold(true); !errors.Is(err, ErrConfigBaseMovedOwed) {
		t.Errorf("the loop does not wait for its reader: %v", err)
	}
	net.fold(net.owner, net.log.State().Pin().GetVersion(), net.log.State().Base().GetConfigVersion())
	if err := hold(true); err != nil {
		t.Errorf("held after a base passed: %v", err)
	}
	if store.lookCount != 0 || store.signCount != 0 {
		t.Errorf("a device looks %d times at a repo it does not read, and signs %d times", store.lookCount, store.signCount)
	}
}

// The keeper's turns: the first of the admins that stand signs at once and the next after MovedAgainTurnWait, a removal's
// own device whatever its turn. What stands is not asked about again until a device ends; whoever signed for the phone
// and goes in turn is signed for the same way.
func TestMovedAgainIsSignedInTurn(t *testing.T) {
	net := newTestConfigNet(t)
	phone, second := net.admitAdmin("lost phone"), net.admitAdmin("second admin")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	for _, device := range []testConfigDevice{phone, second} {
		net.repoAdmin(net.owner, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	}
	store := &testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State}
	pass := func(client *EvsClient, ownId Id, at time.Time, atOnce bool) time.Duration {
		t.Helper()
		wait, err := client.signMovedAgainPass(t.Context(), net.log.State(), ownId, at, atOnce)
		if err != nil {
			t.Errorf("a pass: %v", err)
		}
		return wait
	}
	start := time.UnixMilli(net.log.State().TimeMs())
	keeper := store.client(net.owner.sidecarId)
	for range 2 {
		if wait := pass(keeper, net.owner.sidecarId, start, false); wait != 0 || store.lookCount != 1 || store.signCount != 0 {
			t.Fatalf("while everybody stands: %d looks, signed %d times, waits %s", store.lookCount, store.signCount, wait)
		}
	}
	net.revokeLost(net.owner, phone.sidecarId)
	signers := net.log.State().movedSigners(repoId, nil)
	if len(signers) != 2 {
		t.Fatalf("%d devices may sign", len(signers))
	}
	for turn, ownId := range signers {
		store.signerId, store.signCount = phone.sidecarId, 0
		client := store.client(ownId)
		due := time.Duration(turn) * client.settings.MovedAgainTurnWait
		if wait := pass(client, ownId, start, false); wait != due || store.signCount != 1-turn {
			t.Errorf("turn %d: signed %d times, waits %s", turn, store.signCount, wait)
		}
		for range 2 {
			if wait := pass(client, ownId, start.Add(due), false); wait != 0 || store.signCount != 1 {
				t.Errorf("turn %d when due: signed %d times, waits %s", turn, store.signCount, wait)
			}
		}
		store.signerId = phone.sidecarId
		if pass(store.client(ownId), ownId, start, true); store.signCount != 2 {
			t.Errorf("turn %d, at once: signed %d times", turn, store.signCount)
		}
	}

	store.signerId, store.signCount = second.sidecarId, 0
	pass(keeper, net.owner.sidecarId, start, true)
	if store.signCount != 0 {
		t.Error("signed over the second admin, who stands")
	}
	net.revokeLost(net.owner, second.sidecarId)
	pass(keeper, net.owner.sidecarId, start, true)
	if store.signCount != 1 || store.signerId != net.owner.sidecarId {
		t.Errorf("the second admin gone in turn: signed %d times", store.signCount)
	}
}

// The keys a merge carried in, which wait for one of the admins to vouch for them.
type testMovedKeys struct {
	GkmClient
	repoId     Id
	voucherId  Id
	owed       bool
	owedErr    error
	askCount   int
	vouchErr   error
	vouchCount int
}

// Who vouches for repoId's form and whether it still waits for somebody, as the test set them, counting the question.
func (self *testMovedKeys) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error) {
	if repoId != self.repoId {
		return Id{}, false, nil
	}
	self.askCount += 1
	return self.voucherId, self.owed, self.owedErr
}

// Counts the vouch, which ends the wait unless it fails.
func (self *testMovedKeys) VouchMovedForm(ctx context.Context, repoId Id) error {
	self.vouchCount += 1
	self.owed = self.owed && self.vouchErr != nil
	return self.vouchErr
}

// The keys a merge carried in are vouched for in the same turns, again after a failure, also where another admin signed
// every EvsMoved already.
func TestMovedKeysAreVouchedForInTurn(t *testing.T) {
	net := newTestConfigNet(t)
	second := net.admitAdmin("second admin")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	net.repoAdmin(net.owner, repoId, second.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	state := net.log.State()
	start := time.UnixMilli(state.TimeMs())
	for turn, ownId := range state.movedSigners(repoId, nil) {
		keys := &testMovedKeys{repoId: repoId, owed: true, vouchErr: errTestMovedAgainAway}
		client := (&testMovedAgainStore{repoId: repoId, signerId: second.sidecarId, state: net.log.State}).client(ownId)
		client.args = &EvsClientArgs{Gkm: keys}
		due := time.Duration(turn) * client.settings.MovedAgainTurnWait
		if wait, err := client.signMovedAgainPass(t.Context(), state, ownId, start, false); keys.vouchCount != 1-turn || wait != due || (err == nil) != (turn == 1) {
			t.Errorf("turn %d: vouched %d times, waits %s: %v", turn, keys.vouchCount, wait, err)
		}
		keys.vouchErr, keys.vouchCount = nil, 0
		for range 2 {
			if wait, err := client.signMovedAgainPass(t.Context(), state, ownId, start.Add(due), false); keys.vouchCount != 1 || wait != 0 || err != nil {
				t.Errorf("turn %d when due: vouched %d times, waits %s: %v", turn, keys.vouchCount, wait, err)
			}
		}
	}
}

// The keys need nothing of the history: they are vouched for where the store takes no EvsMoved again, or this device can't
// prove one, which no later pass changes, and a base's look at the history alone leaves them to be asked about.
func TestMovedKeysAreVouchedForWhateverBecomesOfTheHistory(t *testing.T) {
	net := newTestConfigNet(t)
	phone, second := net.admitAdmin("lost phone"), net.admitAdmin("second admin")
	_, reader := net.consentedMember("reading member")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	for _, device := range []testConfigDevice{phone, second} {
		net.repoAdmin(net.owner, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	}
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	now := time.UnixMilli(state.TimeMs())
	// the owner's turn at both is due by then, whichever it is
	turned := now.Add(DefaultEvsSettings().MovedAgainTurnWait)
	for _, signErr := range []error{ErrEvsMovedAgainUnsupported, ErrEvsMovedUnproven} {
		keys := &testMovedKeys{repoId: repoId, owed: true}
		client := (&testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State, signErr: signErr}).client(net.owner.sidecarId)
		client.args = &EvsClientArgs{Gkm: keys}
		client.movedAgain.seenTime(state, repoId, nil, state.movedNewestEnd(repoId), true, now)
		client.movedAgain.seenKeysTime(repoId, now)
		for range 2 {
			if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, turned, false); !errors.Is(err, signErr) || keys.vouchCount != 1 {
				t.Errorf("with %v: vouched %d times: %v", signErr, keys.vouchCount, err)
			}
		}
	}

	// the second admin signed the history, and a base looked at that before the keeper's pass
	keys := &testMovedKeys{repoId: repoId, owed: true}
	store := &testMovedAgainStore{repoId: repoId, signerId: second.sidecarId, state: net.log.State}
	client := store.client(net.owner.sidecarId)
	client.args = &EvsClientArgs{Gkm: keys}
	if err := client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, true, now); err != nil || store.lookCount != 1 {
		t.Fatalf("the base looked %d times: %v", store.lookCount, err)
	}
	client.movedAgain.seenKeysTime(repoId, now)
	pass := func() {
		t.Helper()
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, turned, false); err != nil {
			t.Errorf("a pass: %v", err)
		}
	}
	if pass(); keys.vouchCount != 1 {
		t.Errorf("after a base's look the keys are vouched for %d times", keys.vouchCount)
	}
	// once somebody vouches the store is asked no more, until whoever does may form the group no more
	keys.voucherId, keys.askCount = second.sidecarId, 0
	for range 2 {
		if pass(); keys.askCount != 1 {
			t.Errorf("asked %d times about keys that the second admin vouches for", keys.askCount)
		}
	}
	client.movedAgain.keepKeys(repoId, reader.sidecarId, state.Pin().GetVersion())
	if pass(); keys.askCount != 2 {
		t.Errorf("asked %d times once the voucher may form the group no more", keys.askCount)
	}
	if store.lookCount != 1 {
		t.Errorf("the history is looked at %d times for the keys", store.lookCount)
	}
}

// No base waits for the keys, and keys that waited long leave the hold for a history its whole length: a device removed
// since is signed for before a base passes its end.
func TestMovedKeysThatWaitTouchNoBase(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	start := time.UnixMilli(net.log.State().TimeMs())
	keys := &testMovedKeys{repoId: repoId}
	store := &testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
	client := store.client(net.owner.sidecarId)
	client.args = &EvsClientArgs{Gkm: keys}
	pass := func(at time.Time, atOnce bool) {
		t.Helper()
		if _, err := client.signMovedAgainPass(t.Context(), net.log.State(), net.owner.sidecarId, at, atOnce); !errors.Is(err, errTestMovedAgainAway) {
			t.Errorf("a pass: %v", err)
		}
	}
	// due by the keeper's pass whatever the owner's turn, as nobody waits for one while everybody stands
	client.movedAgain.seenKeysTime(repoId, start)
	turned := start.Add(client.settings.MovedAgainTurnWait)
	keys.owedErr = errTestMovedAgainAway
	if pass(turned, false); client.movedAgain.isOwing() {
		t.Error("a base waits for the keys, which the store did not answer about")
	}
	keys.owedErr, keys.owed, keys.vouchErr = nil, true, errTestMovedAgainAway
	if pass(turned, false); client.movedAgain.isOwing() || keys.vouchCount != 1 {
		t.Errorf("a base waits for the keys, vouched for %d times", keys.vouchCount)
	}

	net.revokeLost(net.owner, phone.sidecarId)
	late := start.Add(2 * client.settings.MovedAgainHold)
	if err := client.holdBaseMovedOwed(t.Context(), net.log.State(), net.owner.sidecarId, true, late); !errors.Is(err, ErrConfigBaseMovedOwed) {
		t.Errorf("a base passes the end of a device whose history is owed: %v", err)
	}
	if pass(late, true); !client.movedAgain.isOwing() {
		t.Error("no base waits for a history that is not signed for")
	}
}

// What a removal's review says of a repo the leaving phone moved in, as the device that asks sees it, and that the
// removal of a member is held for it: nothing where this device signs for it, and otherwise who could.
func TestARemovalSaysWhatNobodyWouldSignFor(t *testing.T) {
	net := newTestConfigNet(t)
	member, phone := net.consentedMember("leaving member")
	repoId := net.movedRepo(phone, "a repo moved in")
	leavingIds := []Id{phone.sidecarId}
	store := &testMovedAgainStore{repoId: repoId, signerId: phone.sidecarId, state: net.log.State}
	client := store.client(net.owner.sidecarId)
	requireRow := func(name string, ownId Id, memberId *Id, want string, holds bool) {
		t.Helper()
		rows, err := client.movedRowsAfter(t.Context(), net.log.State(), ownId, net.log.State().movedRemoval(leavingIds, memberId))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want == "" {
			if len(rows) != 0 {
				t.Errorf("%s: %s", name, rows[0].Notice())
			}
			return
		}
		if len(rows) != 1 || rows[0].RepoId != repoId || !rows[0].Moved || rows[0].Keys != want || (inboxKeysHold(rows) != nil) != holds {
			t.Errorf("%s: %d rows, want one %s", name, len(rows), want)
		}
	}
	// nobody else reads it: it goes with the member
	requireRow("a repo of the leaving member's alone", net.owner.sidecarId, &member, "", false)

	staying, reader := net.consentedMember("staying member")
	grant := func(memberId Id) {
		net.mustPost(phone, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: repoId.Bytes(), Subject: memberId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
	}
	grant(staying)
	requireRow("a device that does not read it", net.owner.sidecarId, &member, InboxKeysUnread, false)
	requireRow("a reader who may not sign", reader.sidecarId, &member, InboxKeysNobody, true)

	grant(net.owner.memberId)
	requireRow("a reader, where a config writer may sign", reader.sidecarId, &member, InboxKeysOthers, false)
	requireRow("the one device that may sign", net.owner.sidecarId, &member, "", false)
	store.proofErr = ErrEvsMovedUnproven
	requireRow("the one device that may sign, which never read it", net.owner.sidecarId, &member, InboxKeysWaiting, true)
	store.proofErr, store.lookErr = nil, errTestMovedAgainAway
	requireRow("a store that is away", net.owner.sidecarId, &member, InboxKeysWaiting, true)
	// and where the caller's time is over the repo is still named
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := client.movedRowsAfter(ended, net.log.State(), net.owner.sidecarId, net.log.State().movedRemoval(leavingIds, &member)); !errors.Is(err, context.Canceled) || len(rows) != 1 || rows[0].Keys != InboxKeysWaiting {
		t.Errorf("a plan whose time is over names %d repos, %v", len(rows), err)
	}
	store.lookErr = nil

	// the removal's own signing, before it: the member's plan is held where the store takes none
	store.signErr = errTestMovedAgainAway
	held, err := client.signMovedAgainLeaving(t.Context(), net.log.State(), net.owner.sidecarId, net.log.State().movedRemoval(leavingIds, &member))
	if err != nil || len(held) != 1 || inboxKeysHold(held) == nil {
		t.Errorf("a removal goes on over a signing that did not stand: %v", err)
	}
	store.signErr = nil
	held, err = client.signMovedAgainLeaving(t.Context(), net.log.State(), net.owner.sidecarId, net.log.State().movedRemoval(leavingIds, &member))
	if err != nil || len(held) != 0 || store.signerId != net.owner.sidecarId {
		t.Errorf("signed before the removal: %d held, %v", len(held), err)
	}
	// which its own RepoAdmin{add} went ahead of
	net.repoAdmin(net.owner, repoId, net.owner.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	requireRow("once signed for", reader.sidecarId, &member, "", false)
}

// The two plans a person reads before a removal, a member's and a device's, name the repo the leaving phone moved in, as
// a device that does not read it sees it.
func TestARemovalsPlansNameWhatWasMovedIn(t *testing.T) {
	ctx := t.Context()
	world := newTestConfigClientWorld(t)
	member, phone := world.net.consentedMember("leaving member")
	staying, _ := world.net.consentedMember("staying member")
	repoId := world.net.movedRepo(phone, "a repo moved in")
	world.net.mustPost(phone, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: world.net.header(), RepoId: repoId.Bytes(), Subject: staying.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	admin, _ := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)

	plan, err := admin.PlanMemberRevokeWithKeys(ctx, member)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Inboxes) != 1 || !plan.Inboxes[0].Moved || plan.Inboxes[0].RepoId != repoId || plan.Inboxes[0].Keys != InboxKeysUnread {
		t.Errorf("the member's plan names %d repos", len(plan.Inboxes))
	}
	items := admin.previewInboxKeys(ctx, &DeviceRevokePlan{SidecarId: phone.sidecarId})
	if len(items) != 1 || items[0].Effect != DeviceRevokeEffectLose || items[0].Kind != DeviceRevokeKindMoved || !bytes.Equal(items[0].Id, repoId.Bytes()) {
		t.Errorf("the device's plan: %+v", items)
	}
}

// A role ends the word of whoever administers by it alone. The Team record that an Admin's device signed for by its role
// is signed for again before the role changes, and holds the change where this device can't. An admin whom another
// device's row names goes on whatever the role, and a role that administers the record too ends nothing.
func TestAChangeOfRolesIsSignedForAsARemovalIs(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("an admin by role")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{member.Bytes()},
	})
	repoId := testConsentRowsRepo(net, net.owner, "a Team record moved in", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State}
	client := store.client(net.owner.sidecarId)
	change := func(role bridge.MemberRole) *configMovedEnd {
		return net.log.State().movedRoleChange(MemberRoleMove{MemberId: member, Role: testRoleAdmin, NewRole: role})
	}
	held := func(role bridge.MemberRole) bool {
		t.Helper()
		rows, err := client.movedRowsAfter(t.Context(), net.log.State(), net.owner.sidecarId, change(role))
		if err != nil || 1 < len(rows) || len(rows) == 1 && (rows[0].RepoId != repoId || rows[0].Keys != InboxKeysWaiting) {
			t.Fatalf("a change to %s: %d rows, %v", role, len(rows), err)
		}
		return inboxKeysHold(rows) != nil
	}

	if leaving := change(testRoleMember).leavingIds(net.log.State(), repoId); !slices.Equal(leaving, []Id{laptop.sidecarId}) {
		t.Fatalf("a change to member ends %v", leaving)
	}
	if state := net.log.State(); state.Member(member).GetRole() != testRoleAdmin || !EvsRepoAdminStands(state, repoId, laptop.sidecarId) {
		t.Fatal("a change that is only planned stands in the state it is planned at")
	}
	store.proofErr = ErrEvsMovedUnproven
	if !held(testRoleMember) || !held(testRoleAuditor) {
		t.Error("a role goes that nobody signs for")
	}
	if held(bridge.MemberRole_MEMBER_ROLE_OWNER) {
		t.Error("a role that administers the record too is held")
	}
	store.proofErr = nil
	if held(testRoleMember) {
		t.Error("held where this device signs for it")
	}
	unsigned, err := client.signMovedAgainLeaving(t.Context(), net.log.State(), net.owner.sidecarId, change(testRoleMember))
	if err != nil || len(unsigned) != 0 || store.signerId != net.owner.sidecarId || store.signCount != 1 {
		t.Errorf("before the change: signed %d times, %d held, %v", store.signCount, len(unsigned), err)
	}

	net.repoAdmin(net.owner, repoId, laptop.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	if leaving := change(testRoleMember).leavingIds(net.log.State(), repoId); len(leaving) != 0 {
		t.Errorf("a change of roles ends %v, which the repo's row names", leaving)
	}
}

// The device that moved the Team record in made it there, so the record has its row, by its own word: that counts only
// while its member is an Owner or Admin (§8.8's team_record row). The change of role is signed for first, as without a
// row. Where it was not, no base passes it before the store is asked and another admin signed, though the rows name no
// position of that end.
func TestATeamRecordsMakerIsSignedForAsTheirRoleEnds(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("an admin who moved the Team record in")
	_, phone := net.consentedMember("another member")
	adminSet := func(admins ...[]byte) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
			Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: admins,
		})
	}
	adminSet(member.Bytes())
	repoId := testConsentRowsRepo(net, laptop, "a Team record its maker moved in", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State, proofErr: ErrEvsMovedUnproven}
	state := net.log.State()
	end := state.movedRoleChange(MemberRoleMove{MemberId: member, Role: testRoleAdmin, NewRole: testRoleMember})
	rows, err := store.client(net.owner.sidecarId).movedRowsAfter(t.Context(), state, net.owner.sidecarId, end)
	if err != nil || len(rows) != 1 || rows[0].RepoId != repoId || rows[0].Keys != InboxKeysWaiting || inboxKeysHold(rows) == nil {
		t.Errorf("before the change: %d rows, %v", len(rows), err)
	}

	hold := func(client *EvsClient) error {
		state := net.log.State()
		return client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, true, time.UnixMilli(state.TimeMs()))
	}
	store.lookCount, store.proofErr, store.signErr = 0, nil, errTestMovedAgainAway
	if err := hold(store.client(net.owner.sidecarId)); err != nil || store.lookCount != 0 {
		t.Errorf("a base while the maker stands asks the store %d times: %v", store.lookCount, err)
	}
	adminSet()
	if gone, at := net.log.State().movedRowAdminsGone(repoId, nil); !slices.Equal(gone, []Id{laptop.sidecarId}) || at != 0 {
		t.Fatalf("after the change %v are gone, at %d", gone, at)
	}
	// a device that starts now has looked at nothing yet, so a store that is away may hide what the maker signed
	store.lookErr = errTestMovedAgainAway
	if err := hold(store.client(net.owner.sidecarId)); !errors.Is(err, ErrConfigBaseMovedOwed) || store.signCount != 0 {
		t.Errorf("a base passes over a store that is away, signed for %d times: %v", store.signCount, err)
	}
	store.lookErr = nil
	client := store.client(net.owner.sidecarId)
	if err := hold(client); !errors.Is(err, ErrConfigBaseMovedOwed) || store.signCount != 1 {
		t.Errorf("a base passes what the maker moved in, signed for %d times: %v", store.signCount, err)
	}
	store.signErr = nil
	for range 2 {
		if err := hold(client); err != nil || store.signerId != net.owner.sidecarId || store.signCount != 2 {
			t.Errorf("signed again, %d times: %v", store.signCount, err)
		}
	}
	looks := store.lookCount
	if err := hold(client); err != nil || store.lookCount != looks {
		t.Errorf("what is signed is asked about %d times more: %v", store.lookCount-looks, err)
	}
	// the last look tells who signs there now, so that a device which ends elsewhere holds no base while the store is away
	net.revokeLost(net.owner, phone.sidecarId)
	store.lookErr = errTestMovedAgainAway
	if err := hold(client); err != nil || store.lookCount == looks {
		t.Errorf("after another device ended, %d looks more: %v", store.lookCount-looks, err)
	}
}

// The review of a change of roles names the repo an Auditor's device signed for by a rule of the policy, once the phone
// that moved it in is gone: nobody could sign for it after. A device that reads it holds the change; the Owner's, which
// does not, says that it can't tell.
func TestAChangeOfRolesPlanNamesWhatWasMovedIn(t *testing.T) {
	net := newTestConfigNet(t)
	_, phone := net.consentedMember("the member who moved it in")
	auditor, laptop := net.consentedMember("an auditor")
	net.admitMember(net.owner, auditor, testRoleAuditor)
	repoId := net.movedRepo(phone, "a repo moved in")
	net.mustPost(phone, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: auditor.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	rows := net.groupReadRows()
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	aclRows.Rules = append(aclRows.Rules, &protocol.AclRule{
		RuleId:   testConfigId("auditors administer it").Bytes(),
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR).Bytes()},
		Targets:  []*protocol.AclTarget{aclRepoTarget(repoId)},
		Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_ADMIN)},
	})
	rows.Acl = testConfigMarshal(t, aclRows)
	if verdict := net.push(net.policyBase(rows)); !verdict.Accepted() {
		t.Fatalf("the policy base: %v", verdict.Refusal)
	}
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	if !EvsRepoAdminStands(state, repoId, laptop.sidecarId) {
		t.Fatal("the rule makes the auditor's device no admin")
	}

	store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State}
	end := state.movedRoleChange(MemberRoleMove{MemberId: auditor, Role: testRoleAuditor, NewRole: testRoleMember})
	seen, err := store.client(laptop.sidecarId).movedRowsAfter(t.Context(), state, laptop.sidecarId, end)
	if err != nil || len(seen) != 1 || seen[0].RepoId != repoId || seen[0].Keys != InboxKeysNobody || inboxKeysHold(seen) == nil {
		t.Errorf("as a device that reads it sees it: %d rows, %v", len(seen), err)
	}
	owner, _, _ := newTestMemberRoleSidecar(t, net, net.owner)
	plan, err := owner.PlanMemberRole(t.Context(), auditor, testRoleMember)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Inboxes) != 1 || !plan.Inboxes[0].Moved || plan.Inboxes[0].RepoId != repoId || plan.Inboxes[0].Keys != InboxKeysUnread || plan.Held() != nil {
		t.Errorf("the Owner's plan names %d repos: %v", len(plan.Inboxes), plan.Held())
	}
}

// Another admin who is asked to sign a member's removal reads which repos may lose what that member's devices moved into
// them, as their own device sees it.
func TestAProposalNamesWhatWasMovedIn(t *testing.T) {
	team := newTestConfigTeam(t)
	staying, _ := team.consentedMember("staying member")
	repoId := team.movedRepo(team.adminC, "a repo moved in")
	team.mustPost(team.adminC, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: team.header(), RepoId: repoId.Bytes(), Subject: staying.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	verdict, _ := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE,
		&bridge.MemberRevoke{Header: team.header(), MemberId: team.adminC.memberId.Bytes()})
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	cosigner, _, _ := newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
	proposals, err := cosigner.ReadMemberProposals(t.Context())
	if err != nil || len(proposals) != 1 || !proposals[0].MaySign {
		t.Fatalf("the open changes: %d, %v", len(proposals), err)
	}
	if rows := proposals[0].Inboxes; len(rows) != 1 || !rows[0].Moved || rows[0].RepoId != repoId || rows[0].Keys != InboxKeysUnread {
		t.Errorf("the removal another admin is asked to sign names %d repos", len(rows))
	}
}

// Every notice says what is lost, and a name reaches the person alone, never an error.
func TestMovedRepoNoticesNameTheRepoToThePersonAlone(t *testing.T) {
	rows := []*InboxKeys{}
	for _, keys := range []string{InboxKeysWaiting, InboxKeysNobody, InboxKeysOthers, InboxKeysUnread} {
		row := &InboxKeys{RepoId: testConfigId("a repo moved in"), Moved: true, Keys: keys, Name: "holiday photos"}
		if notice := row.Notice(); !strings.Contains(notice, "holiday photos") || !strings.Contains(notice, "moved into it") || row.Kind() != "moved" {
			t.Errorf("%s: %q", keys, notice)
		}
		rows = append(rows, row)
	}
	err := inboxKeysHold(rows)
	held := &InboxKeysError{}
	if !errors.As(err, &held) || len(held.Inboxes) != 2 || strings.Contains(err.Error(), "holiday photos") {
		t.Errorf("held for %v", err)
	}
}

// The change itself signs first: where its signing does not come to stand, nothing of the change is posted, unless the
// person said to lose it, and once it stands the change goes.
func TestAChangeOfRolesSignsBeforeItPosts(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("an admin by role")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{member.Bytes()},
	})
	repoId := testConsentRowsRepo(net, net.owner, "a Team record moved in", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	owner, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	store := &testMovedAgainStore{repoId: repoId, signerId: laptop.sidecarId, state: net.log.State, signErr: errTestMovedAgainAway}
	client := store.client(net.owner.sidecarId)
	owner.leg = &sidecarConnectLeg{sidecar: owner, components: []SidecarComponent{&EvsComponent{client: client}}}
	// no key of an inbox is on its way here
	owner.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return nil }
	args := &MemberRoleArgs{MemberId: member, Role: testRoleMember, Origin: SidecarActConfirmed}

	var held *InboxKeysError
	if _, err := owner.ChangeMemberRole(t.Context(), args); !errors.As(err, &held) || store.signCount != 1 || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a change whose signing did not stand: %v, signed %d times, posted %d", err, store.signCount, len(deltaApi.postsSoFar()))
	}
	store.signErr = nil
	if _, err := owner.ChangeMemberRole(t.Context(), args); err != nil || store.signerId != net.owner.sidecarId || store.signCount != 2 || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("the change: %v, signed %d times, posted %d", err, store.signCount, len(deltaApi.postsSoFar()))
	}
}
