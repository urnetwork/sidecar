//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A revocation's plan names the shared inboxes it takes along wherever a person reads it before they sign: in an alarm's
// revoke answer, and in the proposal another Owner's or Admin's device signs, as in the plan from the list of devices.
func TestEveryPlanOfARevocationNamesTheInboxesItTakesAlong(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	phone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	admittedAt := net.n
	inbox := net.inbox(phone, "a group of one", protocol.RepoInbox_REPO_INBOX_GROUP)
	second, _ := net.consentedMember("second admin")
	third, _ := net.consentedMember("third admin")
	running, client := testServiceSettingsSidecar(t, world, "owner laptop", net.ownerMemberId)
	if running.ctx == nil {
		running.ctx = t.Context()
	}
	running.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return ErrGkmUnavailable }
	requireInbox := func(plan string, items []DeviceRevokeItem) {
		t.Helper()
		if !slices.ContainsFunc(items, func(item DeviceRevokeItem) bool {
			return item.Effect == DeviceRevokeEffectLose && item.Kind == DeviceRevokeKindInbox && bytes.Equal(item.Id, inbox.Bytes())
		}) {
			t.Errorf("%s does not name the inbox: %+v", plan, items)
		}
	}

	alarm := &sidecarApprovalRecord{ItemId: NewId(), Kind: SidecarApprovalAdmissionAlarm, SidecarId: &phone.sidecarId, Position: admittedAt}
	if err := func() error {
		running.alarms.stateLock.Lock()
		defer running.alarms.stateLock.Unlock()
		record, err := running.loadAlarmRecord()
		if err != nil {
			return err
		}
		record.open(alarm)
		return running.persistAlarmRecord(record)
	}(); err != nil {
		t.Fatal(err)
	}
	plan, err := running.PreviewApprovalRevoke(t.Context(), alarm.ItemId)
	if err != nil {
		t.Fatal(err)
	}
	requireInbox("an alarm's revoke answer", plan.Items)

	// two of three sign from here on
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{second.Bytes(), third.Bytes()},
	})
	verdict, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: phone.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	proposal, err := running.PreviewRevokeProposal(proposalId)
	if err != nil {
		t.Fatal(err)
	}
	requireInbox("a proposal", proposal.Items)
}
