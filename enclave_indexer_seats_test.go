//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Run the app's plan and confirmation and check the actual signed access log.
func testIndexerSeat(t *testing.T, world *testIndexerGrantWorld) *EnclaveMailboxPlan {
	t.Helper()
	plan, err := world.grant.Plan(t.Context(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.grant.Confirm(t.Context(), *plan, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	access, err := world.grant.access()
	if err != nil {
		t.Fatal(err)
	}
	readers := access.readers(plan.Consent.EnclaveId)
	if len(readers) == 0 || readers[len(readers)-1] != plan.SidecarId || access.mailboxId != world.mailbox {
		t.Fatal("missing scoped direct share", readers)
	}
	return plan
}

// The real signed revocation advances the holder watermark. A generation
// from the old authorization point cannot complete a withdrawal.
func TestIndexerGrantWithdrawalNeedsGeneration(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	before := world.net.log.Pin()
	var advanceCalls int
	world.grant.Seats.Covered = func(ctx context.Context, id Id, advance bool) (uint64, error) {
		if id != world.mailbox {
			t.Fatal("another mailbox")
		}
		if advance {
			advanceCalls++
		}
		return before.GetVersion(), nil
	}
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveWithdrawalPending) {
		t.Fatal("reported withdrawal before the generation", err)
	}
	now := time.UnixMilli(world.net.timeMs)
	state := world.net.log.State()
	after := world.net.log.Pin()
	if state.ShrunkAt(world.mailbox) != after.GetVersion() || GkmGatePasses(state, world.mailbox, before, now, now) ||
		!GkmGatePasses(state, world.mailbox, after, now, now) {
		t.Fatal("mailbox generation did not track the signed revoke")
	}
	retry, err := world.grant.Plan(t.Context(), true, false)
	if err != nil || retry.MailboxId != world.mailbox || advanceCalls != 1 {
		t.Fatal("pending withdrawal preview", retry, err, advanceCalls)
	}
	world.grant.Seats.Covered = func(ctx context.Context, id Id, advance bool) (uint64, error) {
		if !advance {
			return before.GetVersion(), nil
		}
		return after.GetVersion(), nil
	}
	if err := world.grant.Confirm(t.Context(), *retry, testMemberConfigConfirmed); err != nil || world.net.log.Pin().GetVersion() != after.GetVersion() {
		t.Fatal("rotation retry changed the signed log", err)
	}
}

// The device's saved choice is cleared first, even when the log cannot
// accept the revocation. A retry needs no provider and targets only the
// mailbox shared with this reader.
func TestIndexerGrantOfflineWithdrawalPending(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	offline := errors.New("synthetic log offline")
	revoke := world.grant.Seats.Revoke
	world.grant.Seats.Revoke = func(context.Context, *protocol.RepoRevoke) error { return offline }
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); !errors.Is(err, offline) || !errors.Is(err, ErrEnclaveWithdrawalPending) {
		t.Fatal("offline withdrawal", err)
	}
	if _, err := world.grant.Mailbox(t.Context()); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("saved grant remained", err)
	}
	world.grant.Verify = nil
	world.grant.Seats.Revoke = revoke
	retry, err := world.grant.Plan(t.Context(), true, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.grant.Confirm(t.Context(), *retry, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
}

// The device can sign its own shares. If its mailbox admin role lapses,
// the withdrawal stays pending and never adds an administrator implicitly.
func TestIndexerGrantWithdrawalWithoutAuthority(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	net := world.net
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: world.mailbox.Bytes(), SidecarId: net.sponsorDevice.sidecarId.Bytes(),
		Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
	})
	before := net.log.Pin()
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveWithdrawalPending) {
		t.Fatal("unavailable authority", err)
	}
	if net.log.Pin().GetVersion() != before.GetVersion() {
		t.Fatal("withdrawal attempted to change authority")
	}
}

// Every admitted replacement requires a fresh check on the member's own
// device. Withdrawal covers both live, overlapping direct seats.
func TestIndexerGrantReplacementReaders(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	first := testIndexerSeat(t, world)
	net := world.net
	next := net.incarnation("second search indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(next, first.Consent.EnclaveId))
	world.grant.Receives = func(id Id) bool { return id == next.sidecarId }
	second := testIndexerSeat(t, world)
	if first.SidecarId == second.SidecarId || second.SidecarId != next.sidecarId {
		t.Fatal("wrong replacement")
	}
	if err := world.grant.Revoke(t.Context(), second.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	access, err := world.grant.access()
	if err != nil || len(access.readers(first.Consent.EnclaveId)) != 0 {
		t.Fatal("remaining reader", err)
	}
}

// api answers a seat's statement before this device's own log holds it. A
// share and a withdrawal each wait for that log, so the grant that reads the
// readers right after finds the change instead of calling it pending.
func TestIndexerSeatsAnswerOnceThisDevicesLogHoldsThem(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	mailbox, enclaveId, host := testConfigId("member mailbox"), NewEnclaveId(), net.incarnation("search indexer")
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos, &protocol.AclRepo{
			RepoId: mailbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: net.member.Bytes(),
			ConsentedSidecarIds: [][]byte{net.sponsorDevice.sidecarId.Bytes()},
		})
	})
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: mailbox.Bytes(), SidecarId: net.sponsorDevice.sidecarId.Bytes(),
		Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	admission := net.indexerEnclaveAdmission(host, enclaveId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission)
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	transport.followsLater = true
	client.wake = make(chan struct{}, 1)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	client.position = NewMonitorValue(client.Pin().GetVersion())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Run act, which must wait for the follower, bring its entry, and tell
	// whether the device's own state then gives the indexer the mailbox.
	readsAfter := func(what string, act func() error) bool {
		t.Helper()
		acted := make(chan error, 1)
		go func() { acted <- act() }()
		select {
		case <-client.wake:
		case err := <-acted:
			t.Fatalf("%s answered before this device's log held it: %v", what, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := transport.publish(); err != nil {
			t.Fatal(err)
		}
		client.position.Set(net.log.Pin().GetVersion())
		select {
		case err := <-acted:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		state, err := device.verifiedConfigState()
		if err != nil {
			t.Fatal(err)
		}
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		return state.evsShareSubjectAt(acl, host.sidecarId, mailbox, net.timeMs)
	}
	seats := device.enclaveIndexerSeats()
	if !readsAfter("the share", func() error {
		return seats.Share(ctx, &protocol.EvsShare{RepoId: mailbox.Bytes(), Subject: host.sidecarId.Bytes(), Expires: admission.GetNotAfter()})
	}) {
		t.Fatal("the indexer does not read the mailbox after its share")
	}
	if readsAfter("the withdrawal", func() error {
		return seats.Revoke(ctx, &protocol.RepoRevoke{RepoId: mailbox.Bytes(), Subject: host.sidecarId.Bytes()})
	}) {
		t.Fatal("the indexer still reads the mailbox after its withdrawal")
	}
}
