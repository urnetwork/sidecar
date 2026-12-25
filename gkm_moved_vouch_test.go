//go:build !sidecar_http && !ios_extension

package sidecar_test

// Who vouches for the group of a repo that a device since removed moved in, so a new device can open what it holds.

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A phone moved a repo in, and a new device joins after a base passed the phone's GroupForm. It opens what was moved in
// while the phone stands. Once the phone is gone it does so only after a device that may form the group turned the key on
// the ladder the phone carried: another member's writer, who may not, vouches for nothing.
func TestGkmMovedGroupIsVouchedForOnceItsMoverIsGone(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	theirs := world.admit("their laptop")
	memberId := sidecar.NewId()
	world.members = append(world.members, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	theirs.row.MemberId = memberId.Bytes()
	world.grant(true, theirs)
	phone, laptop, writer, joiner := world.flows[world.a], world.flows[world.b], world.flow(theirs), world.flows[world.x]
	for _, device := range []*gkmFlowDevice{phone, laptop, writer, joiner} {
		device.mls = nil
		device.restart()
	}
	repoId := world.repoId
	carried, _ := stageMovedGkmGroup(t, world, world.stateFor(), phone, false, phone, laptop, writer)
	for _, device := range []*gkmFlowDevice{writer, laptop} {
		if key, err := device.client.EnsureWritable(world.ctx, repoId); err != nil || key.Generation() != 2 {
			t.Fatalf("%s's first key: %v", device.label, err)
		}
	}
	formBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(world.store.repoForms[repoId][0])
	if err != nil {
		t.Fatal(err)
	}
	// a base at the newest state, which every device but the joiner has followed the log to
	base := func() sidecar.GkmAuthView {
		view := world.stateFor()
		world.log.Retain(view.Pin().GetVersion())
		if facts, err := sidecar.GkmVerifyGroupForm(view, repoId, formBytes); err != nil || facts.Moved == nil {
			t.Errorf("a store, which took the form while its signer might, resolves nothing by it: %v", err)
		}
		return view
	}
	join := func() error {
		joiner.secrets = newGkmFakeSecrets()
		joiner.restart()
		key, err := joiner.client.RepoKey(world.ctx, repoId, 1)
		if err == nil && !bytes.Equal(key.Commitment(), carried.key.Commitment()) {
			t.Error("the joiner opened another key")
		}
		return err
	}
	requireOwed := func(device *gkmFlowDevice, view sidecar.GkmAuthView, want bool) {
		t.Helper()
		if owed, err := device.client.MovedFormOwed(world.ctx, view, repoId); err != nil || owed != want {
			t.Errorf("%s is to turn the key: %v, %v", device.label, owed, err)
		}
	}

	view := base()
	requireOwed(laptop, view, false)
	if err := join(); err != nil {
		t.Errorf("a device that joins while the phone stands: %v", err)
	}

	world.revoke(world.a)
	view = base()
	if err := join(); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
		t.Errorf("a device that joins on the word of a phone that is gone: %v", err)
	}
	requireOwed(writer, view, false)
	requireOwed(laptop, view, true)
	if err := laptop.client.VouchMovedForm(world.ctx, repoId); err != nil {
		t.Fatalf("the laptop turns the key: %v", err)
	}
	requireOwed(laptop, view, false)
	if err := join(); err != nil {
		t.Errorf("a device that joins once the laptop turned the key: %v", err)
	}

	world.revoke(world.b)
	base()
	if err := join(); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
		t.Errorf("a device that joins on the word of a laptop that is gone too: %v", err)
	}
}
