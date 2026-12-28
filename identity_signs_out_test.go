package sidecar

// What letting a browser in signs out: the person is told which browsers, exactly those go, and another list than the one
// they were shown signs nothing.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Opens the admission of the world's new browser, a page that only reads.
func (self *testStaleWorld) openNewWorker(t *testing.T) Id {
	t.Helper()
	approvalId, err := self.sidecar.OpenAdmission(&SidecarAdmissionRequest{
		SidecarId:         self.newWorkerId,
		MemberId:          self.memberId,
		IdentityPublicKey: bytes.Repeat([]byte{7}, bridge.SigningPublicKeySize),
		Capabilities:      uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY),
	})
	if err != nil {
		t.Fatal(err)
	}
	return approvalId
}

// What the item approvalId says it signs out, as an app reads it.
func (self *testStaleWorld) signsOut(t *testing.T, approvalId Id) *SidecarSignsOut {
	t.Helper()
	items, err := self.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	return self.sidecar.AdmissionSignsOut(t.Context(), items)[approvalId]
}

func (self *testStaleWorld) approve(ctx context.Context, approvalId Id) error {
	return self.sidecar.DecideApproval(ctx, approvalId, SidecarDecisionApprove, SidecarActConfirmed, nil)
}

// The browsers that the posts so far revoke, and whether one admits the new browser.
func (self *testStaleWorld) posted(t *testing.T) ([]Id, bool) {
	t.Helper()
	revoked, admitted := []Id{}, false
	for _, post := range self.deltaApi.postsSoFar() {
		switch signedType, id := testPostedStatement(t, post); signedType {
		case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
			revoked = append(revoked, id)
		case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
			admitted = admitted || id == self.newWorkerId
		}
	}
	return revoked, admitted
}

func TestTheClosedBrowsersThatWereShownAreSignedOut(t *testing.T) {
	world := newTestStaleWorld(t, true)
	first, second, live := world.admitWorker(), world.admitWorker(), world.admitWorker()
	world.view.set(first, true)
	world.view.set(second, true)
	world.view.set(live, false)
	approvalId := world.openNewWorker(t)

	shown := world.signsOut(t, approvalId)
	if shown == nil || !sidecarSameBrowsers(shown.Ids(), []Id{first, second}) || shown.Days != 90 || !shown.Mine {
		t.Fatalf("shown %+v", shown)
	}
	if err := world.approve(WithSignsOutShown(t.Context(), shown.Ids()), approvalId); err != nil {
		t.Fatal(err)
	}
	if revoked, admitted := world.posted(t); !sidecarSameBrowsers(revoked, shown.Ids()) || !admitted {
		t.Errorf("signed out %v, let in: %v", revoked, admitted)
	}
}

// Another list than the one that was shown signs nothing, whichever way it changed, and the item stays with the new list.
func TestAnotherListThanTheOneShownSignsNothing(t *testing.T) {
	for _, each := range []struct {
		name   string
		before int
		change func(world *testStaleWorld, closed []Id, open Id)
		after  int
	}{
		{name: "one more closed", before: 1, change: func(world *testStaleWorld, closed []Id, open Id) { world.view.set(open, true) }, after: 2},
		{name: "the first one closed", before: 0, change: func(world *testStaleWorld, closed []Id, open Id) { world.view.set(open, true) }, after: 1},
		{name: "one ran again", before: 2, change: func(world *testStaleWorld, closed []Id, open Id) { world.view.set(closed[0], false) }, after: 1},
		{name: "another in its place", before: 1, change: func(world *testStaleWorld, closed []Id, open Id) {
			world.view.set(closed[0], false)
			world.view.set(open, true)
		}, after: 1},
	} {
		world := newTestStaleWorld(t, true)
		closed, open := []Id{}, world.admitWorker()
		world.view.set(open, false)
		for range each.before {
			id := world.admitWorker()
			world.view.set(id, true)
			closed = append(closed, id)
		}
		approvalId := world.openNewWorker(t)
		shown := world.signsOut(t, approvalId)
		if len(shown.Ids()) != each.before {
			t.Fatalf("%s: shown %+v", each.name, shown)
		}
		each.change(world, closed, open)
		if err := world.approve(WithSignsOutShown(t.Context(), shown.Ids()), approvalId); !errors.Is(err, ErrSidecarSignsOutChanged) {
			t.Fatalf("%s: a list that changed: %v", each.name, err)
		}
		if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
			t.Fatalf("%s: %d posts", each.name, len(posts))
		}
		if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
			t.Fatalf("%s: %d statements signed: %v", each.name, len(pendings), err)
		}
		// shown again as it is now, with no wait for the next read
		again := world.signsOut(t, approvalId)
		if len(again.Ids()) != each.after {
			t.Fatalf("%s: shown again %+v", each.name, again)
		}
		if err := world.approve(WithSignsOutShown(t.Context(), again.Ids()), approvalId); err != nil {
			t.Fatal(each.name+":", err)
		}
		if revoked, admitted := world.posted(t); !sidecarSameBrowsers(revoked, again.Ids()) || !admitted {
			t.Errorf("%s: signed out %v, let in: %v", each.name, revoked, admitted)
		}
	}
}

// A yes that doesn't say what its person was shown lets the browser in and signs out nobody.
func TestAYesThatSaysNothingOfAListSignsNobodyOut(t *testing.T) {
	world := newTestStaleWorld(t, true)
	world.view.set(world.admitWorker(), true)
	if err := world.approve(t.Context(), world.openNewWorker(t)); err != nil {
		t.Fatal(err)
	}
	if revoked, admitted := world.posted(t); len(revoked) != 0 || !admitted {
		t.Errorf("signed out %v, let in: %v", revoked, admitted)
	}
}

// Where nothing can be read, nothing is said, nobody is signed out and the browser still gets in. A list that was shown and
// can't be read again at the yes is shown again.
func TestAReadThatFailsSignsNobodyOut(t *testing.T) {
	world := newTestStaleWorld(t, true)
	world.view.set(world.admitWorker(), true)
	fail := func() {
		world.view.stateLock.Lock()
		defer world.view.stateLock.Unlock()
		world.view.answerErr = errors.New("no answer")
	}
	approvalId := world.openNewWorker(t)
	shown := world.signsOut(t, approvalId)
	fail()
	if err := world.approve(WithSignsOutShown(t.Context(), shown.Ids()), approvalId); !errors.Is(err, ErrSidecarSignsOutChanged) {
		t.Fatalf("a list that can't be read again: %v", err)
	}
	// it isn't shown again from what was read before, and the browser gets in
	if again := world.signsOut(t, approvalId); again != nil {
		t.Fatalf("shown again %+v", again)
	}
	if err := world.approve(WithSignsOutShown(t.Context(), nil), approvalId); err != nil {
		t.Fatal(err)
	}
	if revoked, admitted := world.posted(t); len(revoked) != 0 || !admitted {
		t.Errorf("signed out %v, let in: %v", revoked, admitted)
	}

	other := newTestStaleWorld(t, true)
	other.view.set(other.admitWorker(), true)
	other.view.answerErr = errors.New("no answer")
	otherId := other.openNewWorker(t)
	if shown := other.signsOut(t, otherId); shown != nil {
		t.Fatalf("shown %+v", shown)
	}
	if err := other.approve(WithSignsOutShown(t.Context(), nil), otherId); err != nil {
		t.Fatal(err)
	}
	if revoked, admitted := other.posted(t); len(revoked) != 0 || !admitted {
		t.Errorf("signed out %v, let in: %v", revoked, admitted)
	}
}

// The list says nothing of a device that is no browser, one this device may not approve, or a request that isn't an
// admission, and an admin reads a colleague's without their names.
func TestOnlyALetInBrowserSignsOut(t *testing.T) {
	world := newTestStaleWorld(t, true)
	world.view.set(world.admitWorker(), true)
	laptop, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: NewId(), MemberId: world.memberId,
		IdentityPublicKey: bytes.Repeat([]byte{8}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	if shown := world.signsOut(t, laptop); shown != nil {
		t.Errorf("a laptop signs out %+v", shown)
	}
	item := &SidecarApprovalItem{ApprovalId: NewId(), Kind: SidecarApprovalAdmission, SidecarId: &world.newWorkerId, MemberId: &world.memberId,
		Decisions: []string{SidecarDecisionDeny}, letsInBrowser: true}
	if shown := world.sidecar.AdmissionSignsOut(t.Context(), []*SidecarApprovalItem{nil, item}); len(shown) != 0 {
		t.Errorf("one that this device can't approve signs out %+v", shown)
	}

	admin := newTestStaleWorld(t, false)
	browser := admin.admitWorker()
	admin.view.set(browser, true)
	item.MemberId, item.SidecarId, item.Decisions = &admin.memberId, &admin.newWorkerId, []string{SidecarDecisionApprove}
	shown := admin.sidecar.AdmissionSignsOut(t.Context(), []*SidecarApprovalItem{item})[item.ApprovalId]
	if shown == nil || shown.Mine || shown.Browsers[0].Name != "" || shown.Browsers[0].SidecarId != browser {
		t.Errorf("an admin is shown %+v", shown)
	}
}

// A full browser signs, and by the view it was closed for 90 days, since gkm hasn't its new key yet: nothing of it is
// revoked, shown or offered, and what it signs stands.
func TestABrowserThatSignsNeverSignsItselfOut(t *testing.T) {
	world := newTestStaleWorld(t, true)
	signer, closed := world.sidecar.currentIdentity().SidecarId, world.admitWorker()
	world.authority.stateLock.Lock()
	world.authority.sidecars[signer].Row.Capabilities = configCapabilityBrowser
	world.authority.stateLock.Unlock()
	world.view.set(signer, true)
	world.view.set(closed, true)

	_, revocations := world.admissionAct(t)
	if !slices.Equal(revocations.Revoked, []Id{closed}) || len(revocations.Offered) != 0 {
		t.Errorf("revoked %v, offered %+v", revocations.Revoked, revocations.Offered)
	}
	approvalId := world.openNewWorker(t)
	shown := world.signsOut(t, approvalId)
	if !slices.Equal(shown.Ids(), []Id{closed}) {
		t.Fatalf("shown %+v", shown)
	}
	if err := world.approve(WithSignsOutShown(t.Context(), shown.Ids()), approvalId); err != nil {
		t.Fatal(err)
	}
	if revoked, admitted := world.posted(t); !slices.Equal(revoked, []Id{closed}) || !admitted {
		t.Errorf("signed out %v, let in: %v", revoked, admitted)
	}
}

// A view that reads the log's row, as gkm's client does: it calls no revoked browser closed.
type testRowUseView struct {
	*testWorkerUseView
	authority *testActAuthority
}

func (self *testRowUseView) WorkerUses(ctx context.Context, workerIds []Id) ([]*SidecarWorkerUse, error) {
	uses, err := self.testWorkerUseView.WorkerUses(ctx, workerIds)
	for _, use := range uses {
		admission := self.authority.Admission(use.WorkerId)
		use.Stale = use.Stale && admission != nil && admission.Row.GetRevokedAt() == 0
	}
	return uses, err
}

// On Community a removal that api didn't answer goes again until it has, also once the log holds the revocation, where the
// view no longer calls the browser closed.
func TestARemovalGoesAgainOnceTheLogHoldsTheRevocation(t *testing.T) {
	world := newTestStaleWorld(t, true)
	t.Cleanup(world.sidecar.InstallWorkerUseView(&testRowUseView{testWorkerUseView: world.view, authority: world.authority}))
	removeApi := newRemoveTestApi(t, world.sidecar, world.deltaApi, true)
	browser := world.admitWorker()
	world.view.set(browser, true)
	revoke, err := proto.Marshal(&bridge.SidecarRevoke{SidecarId: browser.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: revoke, Type: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE)})
	if err != nil {
		t.Fatal(err)
	}
	remove := &sidecarPendingRemove{id: "11", signed: signed, stale: &sidecarStaleRevocation{workerId: browser, memberId: world.memberId}}
	if err := world.sidecar.keepPendingRemove(remove); err != nil {
		t.Fatal(err)
	}
	world.authority.stateLock.Lock()
	world.authority.sidecars[browser].Row.RevokedAt = 9
	world.authority.stateLock.Unlock()
	if left, err := world.sidecar.postPendingRemoves(t.Context()); err != nil || left != 0 {
		t.Fatalf("%d removals stay: %v", left, err)
	}
	if removes := removeApi.removesSoFar(); len(removes) != 1 {
		t.Errorf("%d removals reached api", len(removes))
	}
}
