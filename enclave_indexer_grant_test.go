//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One member's device, its own store and an indexer in the signed config.
// Two mailboxes and the member's vault stand beside one another.
type testIndexerGrantWorld struct {
	net      *testEnclaveNet
	config   *testMemberConfigWorld
	grant    *EnclaveIndexerGrant
	mailbox  Id
	consent  EnclaveIndexerConsent
	verdict  ComputeDisclosureVerdict
	verified []Id
}

// A verified device reports a fixed synthetic provider and its label.
func newTestIndexerGrantWorld(t *testing.T) *testIndexerGrantWorld {
	t.Helper()
	net := newTestEnclaveNet(t)
	enclaveId := NewEnclaveId()
	host := net.incarnation("search indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(host, enclaveId))
	key := testConfigSealKey(3)
	set := net.sealedIndexerSet(host, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_SEARCH)
	set.SidecarId, set.EnclaveId = nil, enclaveId.Bytes()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	mailbox := testConfigId("my mailbox")
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos,
			&protocol.AclRepo{RepoId: testConfigId("owner mailbox").Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: net.ownerMemberId.Bytes()},
			&protocol.AclRepo{RepoId: mailbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: net.member.Bytes(), ConsentedSidecarIds: [][]byte{net.sponsorDevice.sidecarId.Bytes()}})
	})
	deviceId := net.sponsorDevice.sidecarId
	// The device is already a mailbox admin before any review. Reading
	// the provider must leave this permission and the signed head alone.
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: mailbox.Bytes(), SidecarId: deviceId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	clock := newMailReceiverTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	config := newTestMemberConfigWorld(t)
	config.authority.members[deviceId] = net.member
	config.authority.consented[deviceId] = true
	config.authority.approvalCapable[deviceId] = true
	config.authority.vaults[net.member] = config.vaultId
	config.vault.writer = deviceId
	config.vault.put(deviceId, []byte(`{"version":1,"compute":{"disclosures":{"enclave:cathedral":2}}}`))
	world := &testIndexerGrantWorld{
		net: net, config: config, mailbox: mailbox,
		consent: EnclaveIndexerConsent{EnclaveId: enclaveId, Provider: EnclaveProviderCathedral},
		verdict: ComputeDisclosureVerdict{Id: EnclaveCathedralDisclosureId, Version: 2, Acknowledged: 2, Covered: true, Asks: true, Scope: ComputeDisclosureScopePerson},
	}
	world.grant = &EnclaveIndexerGrant{
		Config: config.storeOf(t, deviceId), Clock: clock,
		State:    func() (*ConfigState, error) { return net.log.State(), nil },
		Services: ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key }),
		Seats: &EnclaveIndexerSeats{
			Share: func(ctx context.Context, share *protocol.EvsShare) error {
				share.Header = net.header()
				net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_EVS_SHARE, share)
				return nil
			},
			Revoke: func(ctx context.Context, revoke *protocol.RepoRevoke) error {
				revoke.Header = net.header()
				net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_REVOKE, revoke)
				return nil
			},
			Covered: func(ctx context.Context, id Id, advance bool) (uint64, error) {
				if id != mailbox {
					t.Fatal("rotation of another mailbox")
				}
				return net.log.Pin().GetVersion(), nil
			},
		},
		Verify: func(ctx context.Context, id, sidecarId Id) (EnclaveIndexerConsent, error) {
			world.verified = append(world.verified, sidecarId)
			return world.consent, nil
		},
		Check: func(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) { return &world.verdict, nil },
	}
	return world
}

// A change to the signed access log during provider verification must
// still invalidate the entire review, even when the label stays put.
func TestIndexerGrantReviewRejectsChangedAccess(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	net := world.net
	before := net.log.Pin().GetVersion()
	if _, err := world.grant.Review(t.Context()); err != nil || net.log.Pin().GetVersion() != before {
		t.Fatal("the preview changed authority", err)
	}
	verify := world.grant.Verify
	world.grant.Verify = func(ctx context.Context, id, sidecarId Id) (EnclaveIndexerConsent, error) {
		net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			Header: net.header(), RepoId: world.mailbox.Bytes(), SidecarId: net.sponsorDevice.sidecarId.Bytes(),
			Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
		})
		return verify(ctx, id, sidecarId)
	}
	if review, err := world.grant.Review(t.Context()); !errors.Is(err, ErrEnclaveSettingsConflict) || review != nil || world.config.vault.writeCount != 0 {
		t.Fatal("reused the old review", review, err)
	}
}

// Only the member's own mailbox is in scope. The grant persists exactly
// the stable id, provider and label, leaving all other keys intact.
func TestIndexerGrantSeatsOnlyThatMailbox(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	ctx := t.Context()
	review, err := world.grant.Review(ctx)
	if err != nil || review.MailboxId != world.mailbox || review.MemberId != world.net.member {
		t.Fatal(review, err)
	}
	if _, err := world.grant.Mailbox(ctx); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("access before confirmation", err)
	}
	if err := world.grant.Grant(ctx, *review, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	read, err := world.grant.Config.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := read.Key("compute", "indexer_grant")
	var fields map[string]json.RawMessage
	if !ok || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["provider"] == nil ||
		fields["label"] == nil || fields["enclave_id"] == nil {
		t.Fatal("wrong stored fields")
	}
	seat, err := world.grant.Mailbox(ctx)
	if err != nil || *seat != *review || seat.MailboxId == world.config.vaultId {
		t.Fatal(seat, err)
	}
	if err := world.grant.Revoke(ctx, review.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := world.grant.Mailbox(ctx); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("revoked access survived", err)
	}
}

// The next admitted incarnation is checked independently. A provider or
// label change makes the old review insufficient.
func TestIndexerGrantVerifiedAgainAfterRestart(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	ctx := t.Context()
	review, err := world.grant.Review(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.grant.Grant(ctx, *review, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	net := world.net
	next := net.incarnation("replacement indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(next, review.Consent.EnclaveId))
	world.grant.Receives = func(id Id) bool { return id == next.sidecarId }
	seat, err := world.grant.Mailbox(ctx)
	if err != nil || seat.SidecarId != next.sidecarId || world.verified[len(world.verified)-1] != next.sidecarId {
		t.Fatal("new subject", seat, err)
	}
	world.consent.Label = "new label"
	if _, err := world.grant.Mailbox(ctx); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("moved without asking", err)
	}
}

// No tool or harness ancestor may prompt or create a grant.
func TestIndexerGrantRefusedToHarnessAncestor(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	for _, actor := range []*MemberHarnessConfigUpdateArgs{
		{Origin: SidecarActConfirmed, HarnessAncestor: true}, {Origin: SidecarActMcp}, {Origin: SidecarActUnconfirmed},
	} {
		err := world.grant.Grant(t.Context(), EnclaveMailboxReview{}, actor)
		if !errors.Is(err, ErrHarnessConfigRefused) || len(world.verified) != 0 || world.config.vault.writeCount != 0 {
			t.Fatal("reached the verifier or changed a grant", actor, err)
		}
	}
}

// A disclosure changed between preview and approval. A stale config write
// also rechecks acknowledgment after a concurrent update.
func TestIndexerGrantWaitsForDisclosure(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	ctx := t.Context()
	review, err := world.grant.Review(ctx)
	if err != nil {
		t.Fatal(err)
	}
	world.verdict.Version++
	if err := world.grant.Grant(ctx, *review, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("stale disclosure", err)
	}
	world.verdict.Version--
	world.config.vault.beforeWrite = func() {
		world.config.vault.put(world.net.sponsorDevice.sidecarId, []byte(`{"version":1}`))
	}
	if err := world.grant.Grant(ctx, *review, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) || world.config.vault.writeCount != 0 {
		t.Fatal("a concurrent update lost the acknowledgment", err)
	}
}

// A read-only preview can explain which current disclosure is needed. Only
// a matching grant works after the member acknowledges it on their device.
func TestIndexerGrantPreviewMatchesConfirmedMailbox(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	ctx := t.Context()
	if _, err := world.grant.Plan(ctx, false, true); !errors.Is(err, ErrHarnessConfigRefused) || len(world.verified) != 0 {
		t.Fatal("harness reached the verifier", err)
	}
	world.verdict.Acknowledged = 1
	plan, err := world.grant.Plan(ctx, false, false)
	if err != nil || !plan.NeedsDisclosure || plan.DisclosureVersion != 2 || plan.MailboxId != world.mailbox {
		t.Fatal("preview", plan, err)
	}
	if err := world.grant.Confirm(ctx, *plan, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("missing acknowledgment", err)
	}
	world.verdict.Acknowledged = 2
	moved := *plan
	moved.MailboxId = world.config.vaultId
	if err := world.grant.Confirm(ctx, moved, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("another mailbox", err)
	}
	moved = *plan
	moved.DisclosureVersion++
	if err := world.grant.Confirm(ctx, moved, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("another disclosure", err)
	}
	if world.config.vault.writeCount != 0 {
		t.Fatal("an unconfirmed plan changed the vault")
	}
	if err := world.grant.Confirm(ctx, *plan, testMemberConfigConfirmed); err != nil {
		t.Fatal("confirmed grant", err)
	}
	if _, err := world.grant.Mailbox(ctx); err != nil {
		t.Fatal("the confirmed grant did not stand", err)
	}
}

// Revocation needs no provider observation. A review for the wrong network
// cannot withdraw consent, and a successful withdrawal cannot grant access.
func TestIndexerGrantWithdrawWithoutProvider(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	ctx := t.Context()
	plan, err := world.grant.Plan(ctx, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.grant.Confirm(ctx, *plan, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	world.grant.Verify, world.grant.Check, world.grant.Services = nil, nil, nil
	revoke, err := world.grant.Plan(ctx, true, false)
	if err != nil || !revoke.Revoke || revoke.Consent != plan.Consent {
		t.Fatal("withdrawal", revoke, err)
	}
	other := *revoke
	other.NetworkId = testConfigId("another network")
	if err := world.grant.Confirm(ctx, other, testMemberConfigConfirmed); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("changed network", err)
	}
	if err := world.grant.Confirm(ctx, *revoke, testMemberConfigConfirmed); err != nil {
		t.Fatal("offline withdrawal", err)
	}
	if _, err := world.grant.Plan(ctx, true, false); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Fatal("a saved decision remained", err)
	}
}
