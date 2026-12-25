//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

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

func (self *testConfigNet) repoAdmin(signer testConfigDevice, repoId Id, sidecarId Id, change protocol.RepoAdminChange) {
	self.t.Helper()
	self.mustPost(signer, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: self.header(), RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: change,
	})
}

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

	if ended := net.log.State().endedRepoAdmins(nil); len(ended) != 0 {
		t.Errorf("an admin ended before anything did: %+v", ended[0])
	}
	net.revokeLost(net.owner, leaving.sidecarId)
	revokedAt := net.log.State().Pin().GetVersion()
	ended := net.log.State().endedRepoAdmins(nil)
	if len(ended) != 1 || ended[0].repoId != repoId || ended[0].endedAt != revokedAt || ended[0].leaving {
		t.Fatalf("after the revocation: %d rows", len(ended))
	}
	if EvsRepoAdminStands(net.log.State(), repoId, leaving.sidecarId) {
		t.Error("a revoked device administers the repo still")
	}
}

// What a store that is away answers.
var errTestMovedAgainAway = errors.New("the store is away")

// A client that answers what is owed as sign does.
func newTestMovedAgainClient(sign func(ctx context.Context, repoId Id) error) *EvsClient {
	client := &EvsClient{settings: DefaultEvsSettings()}
	client.movedAgain.sign = sign
	return client
}

// No base passes the end of an admin while what they moved in is owed: the loop's is held for MovedAgainHold and one a
// person waits for for MovedAgainSaveHold, each asking again; once signed, or where a store takes none, it goes on.
func TestABaseWaitsForWhatARemovedDeviceMovedIn(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	start := time.UnixMilli(state.TimeMs())

	signErr, signCount := errTestMovedAgainAway, 0
	client := newTestMovedAgainClient(func(ctx context.Context, signedId Id) error {
		if signedId != repoId {
			t.Errorf("signs for %s", signedId)
		}
		signCount += 1
		return signErr
	})
	hold := func(own bool, after time.Duration) error {
		return client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, own, start.Add(after))
	}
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
	if signCount != 5 {
		t.Errorf("each held base tries to sign first, not %d times", signCount)
	}
	if !client.movedAgain.swapHeld(false) {
		t.Error("nobody saves what the held base was for")
	}

	signErr = ErrEvsMovedAgainUnsupported
	if err := hold(false, 0); err != nil {
		t.Errorf("a store that takes none holds the log: %v", err)
	}
	signErr = nil
	if err := hold(false, 0); err != nil {
		t.Errorf("signed again: %v", err)
	}
	signCount, signErr = 0, errTestMovedAgainAway
	if err := hold(true, 0); err != nil || signCount != 0 {
		t.Errorf("what is signed is asked about %d times more: %v", signCount, err)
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
	client := newTestMovedAgainClient(func(ctx context.Context, repoId Id) error {
		t.Error("a device signs for a repo it does not read")
		return nil
	})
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
}

// The keeper's turns: the first of the admins that stand signs at once and the next after MovedAgainTurnWait, a removal's
// own device whatever its turn; what is signed is never asked about again.
func TestMovedAgainIsSignedInTurn(t *testing.T) {
	net := newTestConfigNet(t)
	phone, second := net.admitAdmin("lost phone"), net.admitAdmin("second admin")
	repoId := net.movedRepo(net.owner, "a repo moved in")
	for _, device := range []testConfigDevice{phone, second} {
		net.repoAdmin(net.owner, repoId, device.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	}
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	start := time.UnixMilli(state.TimeMs())
	signers := state.movedSigners(repoId, nil)
	if len(signers) != 2 {
		t.Fatalf("%d devices may sign", len(signers))
	}
	for turn, ownId := range signers {
		signCount := 0
		client := newTestMovedAgainClient(func(ctx context.Context, repoId Id) error {
			signCount += 1
			return nil
		})
		due := time.Duration(turn) * client.settings.MovedAgainTurnWait
		if wait, err := client.signMovedAgainPass(t.Context(), state, ownId, start, false); err != nil || wait != due || signCount != 1-turn {
			t.Errorf("turn %d: signed %d times, waits %s, %v", turn, signCount, wait, err)
		}
		for range 2 {
			if wait, err := client.signMovedAgainPass(t.Context(), state, ownId, start.Add(due), false); err != nil || wait != 0 || signCount != 1 {
				t.Errorf("turn %d when due: signed %d times, waits %s, %v", turn, signCount, wait, err)
			}
		}
		atOnce := newTestMovedAgainClient(client.movedAgain.sign)
		if _, err := atOnce.signMovedAgainPass(t.Context(), state, ownId, start, true); err != nil || signCount != 2 {
			t.Errorf("turn %d, at once: signed %d times, %v", turn, signCount, err)
		}
	}

	// whoever signed for the phone goes in turn: that is looked at anew
	signCount := 0
	client := newTestMovedAgainClient(func(ctx context.Context, repoId Id) error {
		signCount += 1
		return nil
	})
	for ends := 1; ends <= 2; ends += 1 {
		if _, err := client.signMovedAgainPass(t.Context(), net.log.State(), net.owner.sidecarId, start, true); err != nil || signCount != ends {
			t.Errorf("after %d admins ended: signed %d times, %v", ends, signCount, err)
		}
		if ends == 1 {
			net.revokeLost(net.owner, second.sidecarId)
		}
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
