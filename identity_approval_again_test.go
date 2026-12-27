package sidecar

// An answer to an approval closes its item once it is signed, so one whose statement is then refused or lapses has to be
// asked again: an OwnerConfirm, an alarm's revocation, a recovery's veto, a cleanup's revocations. A device's admission
// is identity_waiting_devices_test.go's, a browser's identity_browser_admission_test.go's.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The items of kind that wait for a decision.
func testPendingOfKind(t *testing.T, sidecar *Sidecar, kind string) []*SidecarApprovalItem {
	t.Helper()
	items, err := sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(items, func(item *SidecarApprovalItem) bool { return item.Kind != kind })
}

// Has the one pending statement dropped: past its not_after, or refused by the log.
func testDropPending(t *testing.T, sidecar *Sidecar, delta *testDeltaApi, clock *identityTestClock, lapsed bool) {
	t.Helper()
	if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 1 {
		t.Fatalf("%d statements pending: %v", len(pendings), err)
	}
	if lapsed {
		clock.advance(sidecar.settings.StatementTimeout + time.Second)
	} else {
		delta.answers = []string{"refused"}
	}
	if err := sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Fatalf("%d statements still pending: %v", len(pendings), err)
	}
}

// The delta route of a world whose Sidecar newActTestSidecar made.
func testDeltaOf(sidecar *Sidecar) *testDeltaApi {
	return sidecar.sidecarApi.Transport().(*absoluteUrlTransport).transport.(*testDeltaApi)
}

// Decides item with its answer lost, drops the statement, and answers the item the person is then asked: another id, which
// no app has decided, named by the approvals event. Nothing is asked while the statement can still land.
func testAskedAgain(t *testing.T, sidecar *Sidecar, delta *testDeltaApi, clock *identityTestClock, events *alarmTestEvents,
	item *SidecarApprovalItem, decision string, lapsed bool) *SidecarApprovalItem {
	t.Helper()
	before := len(events.of(SidecarEventApprovalPending))
	delta.answers = []string{"lost", "lost"}
	if err := sidecar.DecideApproval(t.Context(), item.ApprovalId, decision, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("%s %s with its answer lost: %v", item.Kind, decision, err)
	}
	if err := sidecar.PostPendingStatements(t.Context()); err == nil {
		t.Fatal("a second lost answer went unsaid")
	}
	if items := testPendingOfKind(t, sidecar, item.Kind); len(items) != 0 {
		t.Fatalf("%s: %d items while the answer goes again", item.Kind, len(items))
	}
	testDropPending(t, sidecar, delta, clock, lapsed)
	items, asked := testPendingOfKind(t, sidecar, item.Kind), events.of(SidecarEventApprovalPending)[before:]
	if len(items) != 1 || items[0].ApprovalId == item.ApprovalId || items[0].Position != item.Position ||
		!bytes.Equal(items[0].ProposalId, item.ProposalId) || !slices.Contains(items[0].Decisions, decision) {
		t.Fatalf("%s, lapsed %t: asked again: %+v", item.Kind, lapsed, items)
	}
	if len(asked) != 1 || asked[0].ApprovalId == nil || *asked[0].ApprovalId != items[0].ApprovalId {
		t.Fatalf("%s, lapsed %t: the approvals events: %+v", item.Kind, lapsed, asked)
	}
	return items[0]
}

// The windows' entry that opens, ends or closes proposalId's.
func (self *alarmTestWorld) moveWindow(proposalId [sha256.Size]byte, sidecarId Id, state string, start uint64) {
	self.apply(func(entry *SidecarAuthorityEntry) {
		entry.AdminMemberIds = []Id{self.memberId}
		entry.Windows = []SidecarRecoveryWindow{{ProposalId: proposalId[:], State: state, Start: start, MemberId: self.memberId,
			SidecarId: &sidecarId, RecoverySigned: true}}
	})
}

// A device its person confirmed stays parked where the OwnerConfirm never landed, so they are asked about it again, and
// their second confirmation is a new statement.
func TestAnOwnerConfirmThatNeverLandedIsAskedAgain(t *testing.T) {
	for _, lapsed := range []bool{true, false} {
		world := newAlarmTestWorld(t)
		world.consentSelf()
		_, item := openTestAdmissionAlarm(t, world)
		delta := testDeltaOf(world.sidecar)
		again := testAskedAgain(t, world.sidecar, delta, world.clock, world.events, item, SidecarDecisionApprove, lapsed)
		if again.SafetyNumber != item.SafetyNumber || *again.SidecarId != *item.SidecarId {
			t.Fatalf("lapsed %t: another device is asked about: %+v", lapsed, again)
		}
		if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalUnknown) {
			t.Fatalf("lapsed %t: the id answered before: %v", lapsed, err)
		}
		if err := world.sidecar.DecideApproval(t.Context(), again.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
			t.Fatalf("lapsed %t: confirmed again: %v", lapsed, err)
		}
		posts := delta.postsSoFar()
		if bytes.Equal(posts[0], posts[len(posts)-1]) || len(testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm)) != 0 {
			t.Fatalf("lapsed %t: the second confirmation posted the dropped one's bytes, or left the item open", lapsed)
		}
	}
}

// A revocation an alarm offers that never landed leaves the device in place, whichever alarm offered it, so it is asked
// again.
func TestAnAlarmsRevocationThatNeverLandedIsAskedAgain(t *testing.T) {
	cases := []struct {
		kind  string
		alarm func(world *revokeTestWorld, entry *SidecarAuthorityEntry, suspect Id)
	}{
		{kind: SidecarApprovalAdmissionAlarm, alarm: func(world *revokeTestWorld, entry *SidecarAuthorityEntry, suspect Id) {
			entry.Effects = []*SidecarAuthorityEffect{alarmTestAdmit(t, suspect, world.memberId, alarmTestSigner(NewId()))}
		}},
		{kind: SidecarApprovalRecoveryRebind, alarm: func(world *revokeTestWorld, entry *SidecarAuthorityEntry, suspect Id) {
			entry.VoidedBindings = []SidecarVoidedBinding{{MemberId: world.memberId, KeySha256: make([]byte, sha256.Size), Signer: suspect.Bytes()}}
		}},
		// a window this device never saw open
		{kind: SidecarApprovalRecoveryUnseen, alarm: func(world *revokeTestWorld, entry *SidecarAuthorityEntry, suspect Id) {
			proposalId := sha256.Sum256(suspect.Bytes())
			entry.Windows = []SidecarRecoveryWindow{{ProposalId: proposalId[:], State: SidecarRecoveryWindowActivated, Start: world.n,
				MemberId: world.memberId, SidecarId: &suspect, RecoverySigned: true}}
		}},
	}
	for _, c := range cases {
		for _, lapsed := range []bool{true, false} {
			world := newRevokeTestWorld(t)
			suspect := NewId()
			world.admit(suspect, world.memberId, world.n+1)
			world.apply(func(entry *SidecarAuthorityEntry) { c.alarm(world, entry, suspect) })
			items := testPendingOfKind(t, world.sidecar, c.kind)
			if len(items) != 1 {
				t.Fatalf("%s: %d items", c.kind, len(items))
			}
			again := testAskedAgain(t, world.sidecar, world.deltaApi, world.clock, world.events, items[0], SidecarDecisionRevoke, lapsed)
			if again.SidecarId == nil || *again.SidecarId != suspect {
				t.Fatalf("%s, lapsed %t: another device is asked about: %+v", c.kind, lapsed, again)
			}
			// another of the member's devices revokes it: nothing is left to ask
			world.editRow(suspect, func(row *bridge.SidecarRow) { row.RevokedAt = world.n + 1 })
			world.apply(nil)
			if items := testPendingOfKind(t, world.sidecar, c.kind); len(items) != 0 {
				t.Fatalf("%s, lapsed %t: still asked about a revoked device: %+v", c.kind, lapsed, items)
			}
		}
	}
}

// A recovery the person refused goes on while their veto is not in the log, so a veto refused there is asked again as long
// as the window is open, and a recovery that takes effect all the same alarms and offers to revoke its device, though it
// ran its whole 72 h in this device's sight.
func TestAVetoThatNeverLandedIsAskedAgain(t *testing.T) {
	world := newAlarmTestWorld(t)
	delta := testDeltaOf(world.sidecar)
	recovered := NewId()
	proposalId := sha256.Sum256([]byte("a recovery the person refuses"))
	start := world.n + 1
	world.moveWindow(proposalId, recovered, SidecarRecoveryWindowPending, start)
	items := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow)
	if len(items) != 1 {
		t.Fatalf("%d recovery windows", len(items))
	}
	again := testAskedAgain(t, world.sidecar, delta, world.clock, world.events, items[0], SidecarDecisionDeny, false)

	// the second veto lands, and its entry closes the window: nothing more to ask or to alarm
	if err := world.sidecar.DecideApproval(t.Context(), again.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posts := postedStatements(t, world.sidecar)
	if signed := posts[len(posts)-1]; bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_RECOVERY_VETO ||
		bytes.Equal(signed.GetBody(), posts[0].GetBody()) {
		t.Fatal("the second veto is no veto of its own")
	}
	world.moveWindow(proposalId, recovered, SidecarRecoveryWindowVetoed, start)
	if unseen := world.events.of(SidecarEventRecoveryUnseen); len(unseen) != 0 || len(testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow)) != 0 {
		t.Fatalf("a veto that landed: %d recovery_unseen", len(unseen))
	}
}

// The recovery takes effect after its whole window: silent where the person let it run, an alarm with the offer to revoke
// its device where they vetoed it and the veto never landed, whether it still waits then, was dropped and asked again, or
// lapses later. A window that starts anew under a late recovery cosign changes neither answer.
func TestARecoveryThatTakesEffectDespiteAVetoAlarms(t *testing.T) {
	for _, answer := range []string{"let run", "pending", "pending as it starts anew", "let run as it starts anew", "asked again", "let run when asked again"} {
		world := newAlarmTestWorld(t)
		delta := testDeltaOf(world.sidecar)
		recovered := NewId()
		proposalId := sha256.Sum256([]byte(answer))
		start := world.n + 1
		world.moveWindow(proposalId, recovered, SidecarRecoveryWindowPending, start)
		item := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow)[0]
		switch answer {
		case "let run":
			if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
		case "pending", "pending as it starts anew", "let run as it starts anew":
			delta.answers = []string{"lost"}
			if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
				t.Fatal(err)
			}
			if answer == "pending" {
				break
			}
			start = world.n + 1
			world.moveWindow(proposalId, recovered, SidecarRecoveryWindowPending, start)
			anew := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow)
			if len(anew) != 1 || anew[0].ApprovalId == item.ApprovalId || anew[0].Position != start {
				t.Fatalf("%s: the items: %+v", answer, anew)
			}
			if answer == "let run as it starts anew" {
				if err := world.sidecar.DecideApproval(t.Context(), anew[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
					t.Fatal(err)
				}
			}
		default:
			again := testAskedAgain(t, world.sidecar, delta, world.clock, world.events, item, SidecarDecisionDeny, false)
			if answer != "asked again" {
				if err := world.sidecar.DecideApproval(t.Context(), again.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
		world.clock.advance(world.sidecar.settings.alarmSettings().Recovery.Window)
		world.moveWindow(proposalId, recovered, SidecarRecoveryWindowActivated, start)
		vetoed := answer == "pending" || answer == "pending as it starts anew" || answer == "asked again"
		unseen, offers := world.events.of(SidecarEventRecoveryUnseen), testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryUnseen)
		if vetoed && (len(unseen) != 1 || *unseen[0].SidecarId != recovered || len(offers) != 1 || !slices.Contains(offers[0].Decisions, SidecarDecisionRevoke)) ||
			!vetoed && len(unseen)+len(offers) != 0 {
			t.Fatalf("%s: %d recovery_unseen, %d offers", answer, len(unseen), len(offers))
		}
		if strings.HasPrefix(answer, "pending") {
			// the lapsed veto asks nothing of a window that is over
			testDropPending(t, world.sidecar, delta, world.clock, true)
		}
		if items := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow); len(items) != 0 {
			t.Fatalf("%s: a window that ended is asked about: %+v", answer, items)
		}
	}
}

// A statement that landed with its answer lost and then lapsed here asks nothing for longer than this device takes to read
// its entry: at once where the state holds it, at the entry that brings it, or as the state is installed.
func TestAnAnswerThatLandedUnreadIsNotAskedAgain(t *testing.T) {
	for _, read := range []string{"before", "at an entry", "at the start"} {
		world := newAlarmTestWorld(t)
		world.consentSelf()
		byAdmin, item := openTestAdmissionAlarm(t, world)
		delta := testDeltaOf(world.sidecar)
		delta.answers = []string{"lost"}
		if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatal(err)
		}
		consent := func() {
			world.authority.stateLock.Lock()
			defer world.authority.stateLock.Unlock()
			world.authority.consents[[2]Id{byAdmin, world.memberId}] = true
		}
		before := len(world.events.of(SidecarEventApprovalPending))
		switch read {
		case "before":
			consent()
			testDropPending(t, world.sidecar, delta, world.clock, true)
			if events := world.events.of(SidecarEventApprovalPending); len(events) != before {
				t.Fatalf("asked about a device the log holds confirmed: %+v", events[before:])
			}
		case "at an entry":
			testDropPending(t, world.sidecar, delta, world.clock, true)
			if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 1 {
				t.Fatalf("%d items before the entry", len(items))
			}
			consent()
			world.apply(nil)
		case "at the start":
			world.sidecar.InstallAuthority(nil)
			testDropPending(t, world.sidecar, delta, world.clock, true)
			consent()
			t.Cleanup(world.sidecar.InstallAuthority(world.authority))
		}
		if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 0 {
			t.Fatalf("read %s: still asked: %+v", read, items)
		}
	}
}

// A statement dropped between its lost post and its item's closing is asked again all the same.
func TestAnAnswerDroppedWhileItsItemClosesIsAskedAgain(t *testing.T) {
	world := newAlarmTestWorld(t)
	world.consentSelf()
	byAdmin, item := openTestAdmissionAlarm(t, world)
	delta := testDeltaOf(world.sidecar)
	deciding := &sidecarApprovalRecord{ItemId: item.ApprovalId}
	delta.answers = []string{"lost"}
	if err := world.sidecar.runOneStatement(t.Context(), SidecarActConfirmed, nil, bridge.SignedType_SIGNED_OWNER_CONFIRM,
		&protocol.OwnerConfirm{SidecarId: byAdmin.Bytes()}); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	before := len(world.events.of(SidecarEventApprovalPending))
	testDropPending(t, world.sidecar, delta, world.clock, false)
	if events := world.events.of(SidecarEventApprovalPending); len(events) != before {
		t.Fatalf("an item still open is asked again: %+v", events[before:])
	}
	if err := world.sidecar.closeApprovalItem(deciding, SidecarDecisionApprove, true); err != nil {
		t.Fatal(err)
	}
	items, events := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm), world.events.of(SidecarEventApprovalPending)[before:]
	if len(items) != 1 || items[0].ApprovalId == item.ApprovalId || len(events) != 1 || *events[0].ApprovalId != items[0].ApprovalId {
		t.Fatalf("%d items, %d events", len(items), len(events))
	}
}

// A cleanup's revocations free no place where they never landed, and the cap's alarm goes off again only once the count
// rises, so the cleanup is asked again while the cap is near.
func TestACleanupThatNeverLandedIsAskedAgain(t *testing.T) {
	var memberM Id
	var laptopM testConfigDevice
	world := newTestCleanupWorld(t, 10, func(world *testCleanupWorld) {
		memberM, laptopM = world.net.consentedMember("m")
		for _, label := range []string{"m worker a", "m worker b", "m worker c", "m worker d", "m worker e"} {
			world.net.admitWorker(laptopM, label, memberM)
		}
	})
	world.refreshCap()
	world.net.admitWorker(laptopM, "m worker f", memberM)
	world.catchUp()
	item := world.cleanupItem()
	if _, err := world.sidecar.PreviewCleanup(t.Context(), item.ApprovalId); err != nil {
		t.Fatal(err)
	}
	world.api.answer("lost")
	revocation, err := world.sidecar.RevokeCleanup(t.Context(), item.ApprovalId, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrSidecarActPending) || len(revocation.Revoked) != 5 || len(world.cleanupItems()) != 0 {
		t.Fatalf("a cleanup whose answer was lost: %+v %v", revocation, err)
	}
	world.api.answer("refused", "refused", "refused", "refused", "refused")
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	again, events := world.cleanupItem(), world.events.of(SidecarEventApprovalPending)
	if again.ApprovalId == item.ApprovalId || len(events) != 1 || *events[0].ApprovalId != again.ApprovalId {
		t.Fatalf("asked again: %+v, %d events", again, len(events))
	}
	if _, err := world.sidecar.PreviewCleanup(t.Context(), again.ApprovalId); err != nil {
		t.Fatal(err)
	}
	if revocation, err := world.sidecar.RevokeCleanup(t.Context(), again.ApprovalId, SidecarActConfirmed, nil); err != nil || len(revocation.Revoked) != 5 {
		t.Fatalf("the cleanup signed again: %+v %v", revocation, err)
	}
	world.catchUp()
	if items := world.cleanupItems(); len(items) != 0 {
		t.Fatalf("still asked once it landed: %+v", items)
	}
}
