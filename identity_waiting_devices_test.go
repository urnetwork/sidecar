//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The devices that wait for an admission, and what their members are asked (identity_waiting_devices.go).

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Has the world's device look at the target as api's newest answer would name it.
func (self *testDeviceAdmission) look(t *testing.T, memberId Id) {
	t.Helper()
	self.lookAt(t, SidecarSyncCoreDevice{SidecarId: self.api.target, MemberId: memberId})
}

// Has the world's device look at devices, as api's newest answer would name them.
func (self *testDeviceAdmission) lookAt(t *testing.T, devices ...SidecarSyncCoreDevice) {
	t.Helper()
	awaitWaitingDevicesPass(t, self.sidecar)
	self.sidecar.waitingDevices.set(devices)
	if err := self.sidecar.openWaitingDevicesPass(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The items that wait for this device's person.
func (self *testDeviceAdmission) pending(t *testing.T) []*SidecarApprovalItem {
	t.Helper()
	items, err := self.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	return items
}

// A device api names and the log does not admit is asked about once, with the number of its own key, and its item
// closes when the log admits it, whoever signed.
func TestWaitingDeviceIsAskedAboutOnce(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 0 {
		t.Fatalf("an unconsented device asks about %+v", items[0])
	}
	world.consentSelf()
	for range 2 {
		world.look(t, world.memberId)
	}
	items, events := world.pending(t), world.events.of(SidecarEventApprovalPending)
	if len(items) != 1 || items[0].Kind != SidecarApprovalAdmission || *items[0].SidecarId != world.api.target || *items[0].MemberId != world.memberId ||
		items[0].SafetyNumber != world.number || !slices.Equal(items[0].Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	if len(events) != 1 || *events[0].ApprovalId != items[0].ApprovalId || *events[0].SidecarId != world.api.target {
		t.Fatalf("%d pending events: %+v", len(events), events)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements were signed with nobody asked", len(posts))
	}

	// a pairing's reach-only row lets the device in to nothing, so the question stands
	world.stand(func(row *bridge.SidecarRow) { row.Capabilities = configCapabilityPaired })
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 1 {
		t.Fatalf("a paired device left %d items", len(items))
	}
	world.stand(func(row *bridge.SidecarRow) {})
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 0 {
		t.Fatalf("an admitted device left %+v", items[0])
	}
}

// A later device of the person's own may name the invite that the person came by, having signed in by the same link. Only
// they can let it in, so their own device asks about it; another member's asks only by a join's proof.
func TestALaterDeviceNamingAnInviteIsItsMembersToLetIn(t *testing.T) {
	for _, own := range []bool{false, true} {
		world, memberId, inviteId := newTestDeviceAdmission(t), NewId(), NewId()
		if own {
			memberId = world.memberId
		}
		world.consentSelf()
		for range 2 {
			world.lookAt(t, SidecarSyncCoreDevice{SidecarId: world.api.target, MemberId: memberId, InviteId: &inviteId})
		}
		items := world.pending(t)
		if !own {
			if len(items) != 0 {
				t.Errorf("another member's device asks about %+v", items[0])
			}
			continue
		}
		if len(items) != 1 || items[0].Kind != SidecarApprovalAdmission || items[0].Invite != nil || *items[0].SidecarId != world.api.target || *items[0].MemberId != memberId {
			t.Errorf("%d items: %+v", len(items), items)
		}
	}
}

// A device that nothing names as another person's is still not let in as this person's own unless api lists it as one that
// they set up: a colleague's second device while each member lets in their own, which api names to nobody else. No list is
// a refusal too, and a device that the log has under this person already needs none.
func TestADeviceNobodySaysIsOnesOwnIsNotLetInAsOnesOwn(t *testing.T) {
	for _, c := range []struct {
		name         string
		notOwn       bool
		waitingError int
		paired       bool
		allowed      bool
	}{
		{name: "their own", allowed: true},
		{name: "a colleague's second device", notOwn: true},
		{name: "no answer", waitingError: http.StatusServiceUnavailable},
		{name: "their own, paired already", notOwn: true, paired: true, allowed: true},
	} {
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		running, target := world.sidecar, world.api.target
		running.waitingDevices.set(nil)
		world.api.notOwn, world.api.waitingError = c.notOwn, c.waitingError
		if c.paired {
			world.stand(func(row *bridge.SidecarRow) { row.Capabilities = configCapabilityPaired })
		}
		refused := func(err error) bool {
			if c.waitingError != 0 {
				return err != nil
			}
			return errors.Is(err, ErrSidecarAdmissionMember)
		}
		if _, err := running.PreviewDeviceAdmission(t.Context(), target); c.allowed && err != nil || !c.allowed && !refused(err) {
			t.Errorf("%s: previewed: %v", c.name, err)
		}
		if _, err := running.OpenDeviceAdmission(t.Context(), target, world.memberId); c.allowed && err != nil || !c.allowed && !refused(err) {
			t.Errorf("%s: opened: %v", c.name, err)
		}
		if items := world.pending(t); !c.allowed && len(items) != 0 {
			t.Errorf("%s: %+v waits to be approved", c.name, items[0])
		}
		if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
			t.Errorf("%s: %d statements were signed", c.name, len(posts))
		}
	}
}

// Somebody else's device is never let in as this person's own, whoever asks for it and by which way: one that api names under
// another member, one that a verified invitation brought, and one that either named only after its question was opened.
func TestAnothersDeviceIsNeverLetInAsOnesOwn(t *testing.T) {
	for _, invited := range []bool{false, true} {
		world, otherId := newTestDeviceAdmission(t), NewId()
		world.consentSelf()
		running, target := world.sidecar, world.api.target
		itemId, err := running.OpenAdmission(&SidecarAdmissionRequest{SidecarId: target, MemberId: world.memberId, IdentityPublicKey: world.key})
		if err != nil {
			t.Fatal(err)
		}
		if invited {
			err = running.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
				record.Items = append(record.Items, &sidecarApprovalRecord{ItemId: NewId(), Kind: SidecarApprovalAdmission, SidecarId: &target, MemberId: &otherId,
					IdentityPublicKey: bytes.Clone(world.key), Join: &sidecarMemberJoinProof{InviteId: NewId()}})
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
		} else {
			running.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: NewId(), MemberId: world.memberId}, {SidecarId: target, MemberId: otherId}})
		}
		if _, err := running.OpenDeviceAdmission(t.Context(), target, world.memberId); !errors.Is(err, ErrSidecarAdmissionMember) {
			t.Errorf("invited %v: opened as one's own: %v", invited, err)
		}
		if _, err := running.PreviewDeviceAdmission(t.Context(), target); !errors.Is(err, ErrSidecarAdmissionMember) {
			t.Errorf("invited %v: previewed as one's own: %v", invited, err)
		}
		if err := running.DecideApproval(t.Context(), itemId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarAdmissionMember) {
			t.Errorf("invited %v: an older question approved: %v", invited, err)
		}
		if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
			t.Fatalf("invited %v: %d statements were signed", invited, len(posts))
		}
		if invited {
			continue
		}
		running.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: target, MemberId: world.memberId}})
		if _, err := running.PreviewDeviceAdmission(t.Context(), target); err != nil {
			t.Errorf("one's own device: %v", err)
		}
	}
}

// A device paired for reach alone is asked about once the network's log names it to take the store over, so a phone, which
// has no terminal, can let in the server it named. One the log does not name is asked about nowhere.
func TestThePairedDeviceNamedToTakeTheStoreIsAskedAbout(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	running := world.sidecar
	thisId := running.currentIdentity().SidecarId
	running.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	running.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "phone", true })
	net := newTestConfigNet(t)
	server := net.device("paired server", net.ownerMemberId)
	server.sidecarId = world.api.target
	net.admitDevice(net.owner, server, configCapabilityPaired)
	authority := &storageJoinTestAuthority{testActAuthority: world.authority, state: net.log.State()}
	t.Cleanup(running.InstallAuthority(authority))
	world.stand(func(row *bridge.SidecarRow) { row.Capabilities = configCapabilityPaired })
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 0 {
		t.Fatalf("a device paired for reach alone is asked about: %+v", items[0])
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(server))
	authority.setState(net.log.State())
	for range 2 {
		world.look(t, world.memberId)
	}
	items := world.pending(t)
	if len(items) != 1 || items[0].Kind != SidecarApprovalAdmission || *items[0].SidecarId != world.api.target || items[0].SafetyNumber != world.number {
		t.Fatalf("%d items ask about the server named: %+v", len(items), items)
	}
}

// As many devices of one answer are looked at as the settings say, in the order api names them.
func TestWaitingDevicesAreLookedAtUpToTheirSetting(t *testing.T) {
	world := newTestDeviceAdmission(t)
	if count := world.sidecar.settings.waitingDeviceCount(); count != 16 || (&SidecarSettings{}).waitingDeviceCount() != count {
		t.Fatalf("by default %d devices are looked at", count)
	}
	world.consentSelf()
	// the settings are the pass's to read until it ended
	awaitWaitingDevicesPass(t, world.sidecar)
	for looked, want := range []int{0, 1} {
		world.sidecar.settings.WaitingDeviceCount = 1 + looked
		// api names this device too, which asks about nothing, before the one that waits
		world.lookAt(t, SidecarSyncCoreDevice{SidecarId: world.sidecar.currentIdentity().SidecarId, MemberId: world.memberId},
			SidecarSyncCoreDevice{SidecarId: world.api.target, MemberId: world.memberId})
		if items := world.pending(t); len(items) != want {
			t.Errorf("%d devices looked at ask %d questions, want %d", 1+looked, len(items), want)
		}
	}
}

// A person lets a device in by its id while a pass, which found nothing asked about it yet, reads it from api: the pass
// opens no second question, and tells the apps of none, since the one it comes to is answered.
func TestWaitingDeviceLetInDuringAPassIsNotAskedAbout(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	running, letIn := world.sidecar, false
	running.sidecarApi.setTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		// the pass's first read, which comes after it looked for a question
		if !letIn {
			letIn = true
			approvalId, err := running.OpenDeviceAdmission(t.Context(), world.api.target, world.memberId)
			if err == nil {
				err = running.DecideApproval(t.Context(), approvalId, SidecarDecisionApprove, SidecarActConfirmed, nil)
			}
			if err != nil {
				t.Errorf("the person's own yes: %v", err)
			}
		}
		return world.api.RoundTrip(request)
	}))
	world.look(t, world.memberId)
	if items, posts := world.pending(t), world.api.delta.postsSoFar(); !letIn || len(items) != 0 || len(posts) != 1 {
		t.Fatalf("let in %t: %d items and %d statements", letIn, len(items), len(posts))
	}
	if events := world.events.of(SidecarEventApprovalPending); len(events) != 0 {
		t.Errorf("the apps are told %d times that a device waits that was let in", len(events))
	}
}

// The pass runs under the context the Sidecar held when it was asked for, which its own goroutine does not read later: a
// test's world that set its context after its authority raced that read.
func TestWaitingDevicesPassKeepsTheContextItWasAskedUnder(t *testing.T) {
	type contextKey struct{}
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	// a call during a pass runs under that one's context, and the world's own authority began a pass
	awaitWaitingDevicesPass(t, world.sidecar)
	world.sidecar.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: world.api.target, MemberId: world.memberId}})
	read := make(chan any, 8)
	world.sidecar.sidecarApi.setTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		read <- request.Context().Value(contextKey{})
		return world.api.RoundTrip(request)
	}))
	world.sidecar.ctx = context.WithValue(t.Context(), contextKey{}, "asked")
	world.sidecar.openWaitingDevices()
	world.sidecar.ctx = context.WithValue(t.Context(), contextKey{}, "set later")
	awaitWaitingDevicesPass(t, world.sidecar)
	if items := world.pending(t); len(items) != 1 || len(read) == 0 {
		t.Fatalf("%d items after %d reads of api", len(items), len(read))
	}
	for range len(read) {
		if value := <-read; value != "asked" {
			t.Errorf("a read of api under the context %v", value)
		}
	}
}

// A refused device is not asked about again, and is still let in by a person who names it and compares its number.
func TestWaitingDeviceStaysRefusedUntilNamed(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	world.look(t, world.memberId)
	items := world.pending(t)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 0 || len(world.api.delta.postsSoFar()) != 0 {
		t.Fatalf("a refused device: %d items, %d statements", len(items), len(world.api.delta.postsSoFar()))
	}

	preview, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.ConfirmDeviceAdmission(t.Context(), world.api.target, *preview, nil); err != nil {
		t.Fatalf("a refused device named by its id: %v", err)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 1 {
		t.Fatalf("%d statements", len(posts))
	}
}

// An approval whose post was lost stands as the person's decision only while its statement can still land: once the
// statement lapses or api refuses it, the device is asked about again and the approvals event says so, in the list and by
// the device's id alike. Naming the device meanwhile signs no second admission.
func TestWaitingDeviceIsAskedAboutAgainOnceItsApprovalCannotLand(t *testing.T) {
	for _, lapsed := range []bool{true, false} {
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		world.look(t, world.memberId)
		items := world.pending(t)
		if len(items) != 1 {
			t.Fatalf("lapsed %t: %d items", lapsed, len(items))
		}
		preview, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
		if err != nil {
			t.Fatal(err)
		}
		world.api.delta.answers = []string{"lost"}
		if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("lapsed %t: an approval whose answer was lost: %v", lapsed, err)
		}
		world.look(t, world.memberId)
		if err := world.sidecar.ConfirmDeviceAdmission(t.Context(), world.api.target, *preview, nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("lapsed %t: the device named while its approval goes again: %v", lapsed, err)
		}
		if items, posts := world.pending(t), world.api.delta.postsSoFar(); len(items) != 0 || len(posts) != 1 {
			t.Fatalf("lapsed %t: %d items and %d statements while the approval goes again", lapsed, len(items), len(posts))
		}

		if lapsed {
			world.clock.advance(world.sidecar.settings.StatementTimeout + time.Second)
		} else {
			world.api.delta.answers = []string{"refused"}
		}
		if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
			t.Fatalf("lapsed %t: %d statements still pending: %v", lapsed, len(pendings), err)
		}
		world.look(t, world.memberId)
		again, events := world.pending(t), world.events.of(SidecarEventApprovalPending)
		// another id: an app goes on hiding one it decided
		if len(again) != 1 || again[0].ApprovalId == items[0].ApprovalId || again[0].SafetyNumber != world.number {
			t.Fatalf("lapsed %t: %d items once the approval cannot land", lapsed, len(again))
		}
		if len(events) != 2 || *events[1].ApprovalId != again[0].ApprovalId || *events[1].SidecarId != world.api.target {
			t.Fatalf("lapsed %t: %d pending events", lapsed, len(events))
		}

		signedBefore := len(world.api.delta.postsSoFar())
		if err := world.sidecar.ConfirmDeviceAdmission(t.Context(), world.api.target, *preview, nil); err != nil {
			t.Fatalf("lapsed %t: the device approved again: %v", lapsed, err)
		}
		posts := world.api.delta.postsSoFar()
		if len(posts) != signedBefore+1 || bytes.Equal(posts[0], posts[len(posts)-1]) {
			t.Fatalf("lapsed %t: %d statements after the second approval, or the first one's bytes", lapsed, len(posts)-signedBefore)
		}
	}
}

// A device whose item an earlier release closed, its approval lost and nothing pending for it, is let in by a person
// who names it, and so is one closed by an admission that the log no longer shows.
func TestWaitingDeviceNamedOpensAnAnswerWithNothingBehindIt(t *testing.T) {
	for _, decision := range []string{SidecarDecisionApprove, "closed"} {
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		world.look(t, world.memberId)
		func() {
			world.sidecar.alarms.stateLock.Lock()
			defer world.sidecar.alarms.stateLock.Unlock()
			record, err := world.sidecar.loadAlarmRecord()
			if err != nil || len(record.Items) != 1 {
				t.Fatalf("%s: the items: %v", decision, err)
			}
			record.Items[0].Decided, record.Items[0].Decision = true, decision
			if err := world.sidecar.persistAlarmRecord(record); err != nil {
				t.Fatal(err)
			}
		}()
		preview, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
		if err != nil {
			t.Fatal(err)
		}
		if err := world.sidecar.ConfirmDeviceAdmission(t.Context(), world.api.target, *preview, nil); err != nil {
			t.Fatalf("%s: %v", decision, err)
		}
		if posts := world.api.delta.postsSoFar(); len(posts) != 1 {
			t.Fatalf("%s: %d statements", decision, len(posts))
		}
	}
}

// Nobody is asked about another member's device while each member lets in their own, about this device itself, or on an
// island.
func TestWaitingDeviceOfNoneOfOurs(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	world.look(t, NewId())
	world.lookAt(t, SidecarSyncCoreDevice{SidecarId: world.sidecar.currentIdentity().SidecarId, MemberId: world.memberId})
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	world.look(t, world.memberId)
	if items := world.pending(t); len(items) != 0 {
		t.Fatalf("asked about %+v", items[0])
	}
}

// An authority whose network turned self_admit off, and whose log takes one signature as admits says.
type testSelfAdmitOffAuthority struct {
	*testAdmitsAloneAuthority
}

// None is pending.
func (self *testSelfAdmitOffAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	return nil
}

// Settings with self_admit off.
func (self *testSelfAdmitOffAuthority) Settings() *bridge.ProjectionSettings {
	return &bridge.ProjectionSettings{SelfAdmit: uint32(protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF)}
}

// Owner decision 112: while self_admit is off a member's own device asks its person about none of that member's others,
// says who can let one in, and signs nothing; an admin's own device goes on, since the log takes its one signature.
func TestAMembersDeviceAdmitsNoneWhileSelfAdmitIsOff(t *testing.T) {
	for _, admin := range []bool{false, true} {
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		t.Cleanup(world.sidecar.InstallAuthority(&testSelfAdmitOffAuthority{testAdmitsAloneAuthority: &testAdmitsAloneAuthority{
			testActAuthority: world.authority, admits: func(signerId Id, sidecarId Id, memberId Id) bool { return admin },
		}}))
		world.look(t, world.memberId)
		items := world.pending(t)
		_, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
		if admin {
			if len(items) != 1 || !slices.Contains(items[0].Decisions, SidecarDecisionApprove) || err != nil {
				t.Fatalf("an admin's own device is asked about %d devices and previews one with %v", len(items), err)
			}
			continue
		}
		if len(items) != 0 || !errors.Is(err, ErrSidecarAdmissionAdmin) || !errors.Is(err, ErrSidecarApprovalAuthority) {
			t.Fatalf("a member's own device is asked about %d devices and previews one with %v", len(items), err)
		}
		// a question opened before the setting changed takes a refusal alone
		itemId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: world.api.target, MemberId: world.memberId, IdentityPublicKey: world.key})
		if err != nil {
			t.Fatal(err)
		}
		if items := world.pending(t); len(items) != 1 || !slices.Equal(items[0].Decisions, []string{SidecarDecisionDeny}) {
			t.Fatalf("an older question: %+v", items)
		}
		if err := world.sidecar.DecideApproval(t.Context(), itemId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
			t.Fatalf("an older question approved: %v", err)
		}
		if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
			t.Fatalf("%d statements were signed", len(posts))
		}
	}
}

// A device whose client the network ended, as a removed phone's is, signs no admission: it would wait for a post that
// never lands, and its person would read it as made.
func TestAnEndedDeviceApprovesNoDevice(t *testing.T) {
	world := newTestDeviceAdmission(t)
	world.consentSelf()
	preview, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		world.sidecar.stateLock.Lock()
		defer world.sidecar.stateLock.Unlock()
		world.sidecar.lifecycle = sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonParentLost}
	}()
	if err := world.sidecar.ConfirmDeviceAdmission(t.Context(), world.api.target, *preview, nil); !errors.Is(err, ErrSidecarDevicesPrecondition) ||
		!strings.Contains(err.Error(), "approve on another") {
		t.Fatalf("an ended device's approval: %v", err)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements were signed", len(posts))
	}
}

// A core answer's named devices are read, one whose ids name nothing is dropped, and an older api names none.
func TestSyncCoreReadsTheNamedDevices(t *testing.T) {
	sidecarId, memberId := NewId(), NewId()
	read := func(devices string) []SidecarSyncCoreDevice {
		t.Helper()
		body := `{"version":"8","gates":[],"min_secure_version":0,"revoked":false` + devices + `}`
		api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusOK, body, nil), nil
		}})
		core, err := api.SyncCore(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return core.MemberDevices
	}
	if devices := read(""); devices != nil {
		t.Errorf("an older api names %+v", devices)
	}
	named := `{"sidecar_id":"` + sidecarId.String() + `","member_id":"` + memberId.String() + `"}`
	want := []SidecarSyncCoreDevice{{SidecarId: sidecarId, MemberId: memberId}}
	if devices := read(`,"member_devices":[null,{"sidecar_id":"none","member_id":"none"},` + named + `]`); !slices.Equal(devices, want) {
		t.Errorf("read %+v", devices)
	}
	// the invite a device came by is read with it, and one that names nothing leaves the device its own
	inviteId := NewId()
	invited := func(invite string) string {
		return `,"member_devices":[{"sidecar_id":"` + sidecarId.String() + `","member_id":"` + memberId.String() + `","invite_id":"` + invite + `"}]`
	}
	if devices := read(invited(inviteId.String())); len(devices) != 1 || devices[0].InviteId == nil || *devices[0].InviteId != inviteId {
		t.Errorf("an invited device: %+v", devices)
	}
	if devices := read(invited("none")); !slices.Equal(devices, want) {
		t.Errorf("an invite that names nothing: %+v", devices)
	}
}
