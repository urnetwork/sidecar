//go:build !sidecar_http && !ios_extension

package sidecar_test

// Who vouches for a moved repo's group once the device that moved it is gone.

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo that a phone moved in, whose laptop may form its group too, and another member's laptop, which writes and may
// not. A joiner holds nothing of it, and a sleeper only reads.
type gkmMovedVouchWorld struct {
	*gkmFlowWorld
	theirs                                 *gkmWorldDevice
	phone, laptop, writer, sleeper, joiner *gkmFlowDevice
	carried                                *gkmWorldGeneration
	migrationId                            sidecar.Id
}

func newGkmMovedVouchWorld(t *testing.T) *gkmMovedVouchWorld {
	t.Helper()
	world := &gkmMovedVouchWorld{gkmFlowWorld: newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)}
	world.theirs = world.admit("their laptop")
	memberId := sidecar.NewId()
	world.members = append(world.members, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	world.theirs.row.MemberId = memberId.Bytes()
	world.grant(true, world.theirs)
	world.phone, world.laptop, world.writer = world.flows[world.a], world.flows[world.b], world.flow(world.theirs)
	world.sleeper, world.joiner = world.flows[world.c], world.flows[world.x]
	world.carried, world.migrationId = stageMovedGkmGroup(t, world.gkmFlowWorld, world.stateFor(), world.phone, false, world.phone, world.laptop, world.writer, world.sleeper)
	return world
}

// The newest state, which every device has, before which none retains anything where a base passed it.
func (self *gkmMovedVouchWorld) advance(base bool) sidecar.GkmAuthView {
	view := self.stateFor()
	if base {
		self.log.Retain(view.Pin().GetVersion())
	}
	return view
}

// Requires that device is to turn the key, or that voucher vouches for it, nobody where it is nil.
func (self *gkmMovedVouchWorld) requireOwed(device *gkmFlowDevice, view sidecar.GkmAuthView, want bool, voucher *gkmFlowDevice) {
	self.t.Helper()
	wantId := sidecar.Id{}
	if voucher != nil {
		wantId = voucher.id
	}
	voucherId, owed, err := device.client.MovedFormOwed(self.ctx, view, self.repoId)
	if err != nil || owed != want || voucherId != wantId {
		self.t.Errorf("%s is to turn the key: %v, %s vouches: %v", device.label, owed, voucherId, err)
	}
}

// What a device that starts at the newest state and holds nothing of the repo meets.
func (self *gkmMovedVouchWorld) join() error {
	self.t.Helper()
	self.joiner.secrets = newGkmFakeSecrets()
	self.joiner.restart()
	key, err := self.joiner.client.RepoKey(self.ctx, self.repoId, 1)
	if err == nil && !bytes.Equal(key.Commitment(), self.carried.key.Commitment()) {
		self.t.Error("the joiner opened another key")
	}
	return err
}

// A new device joins after a base passed the phone's GroupForm. It opens what was moved in while the phone stands. Once
// the phone is gone it does so only after a device that may form the group turned the key on the ladder the phone carried:
// another member's writer, who may not, vouches for nothing.
func TestGkmMovedGroupIsVouchedForOnceItsMoverIsGone(t *testing.T) {
	world := newGkmMovedVouchWorld(t)
	repoId := world.repoId
	for _, device := range []*gkmFlowDevice{world.writer, world.laptop} {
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
		view := world.advance(true)
		if facts, err := sidecar.GkmVerifyGroupForm(view, repoId, formBytes); err != nil || facts.Moved == nil {
			t.Errorf("a store, which took the form while its signer might, resolves nothing by it: %v", err)
		}
		return view
	}

	view := base()
	world.requireOwed(world.laptop, view, false, world.phone)
	if err := world.join(); err != nil {
		t.Errorf("a device that joins while the phone stands: %v", err)
	}

	world.revoke(world.a)
	view = base()
	if err := world.join(); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
		t.Errorf("a device that joins on the word of a phone that is gone: %v", err)
	}
	world.requireOwed(world.writer, view, false, nil)
	world.requireOwed(world.laptop, view, true, nil)
	if err := world.laptop.client.VouchMovedForm(world.ctx, repoId); err != nil {
		t.Fatalf("the laptop turns the key: %v", err)
	}
	world.requireOwed(world.laptop, view, false, world.laptop)
	if err := world.join(); err != nil {
		t.Errorf("a device that joins once the laptop turned the key: %v", err)
	}

	world.revoke(world.b)
	base()
	if err := world.join(); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
		t.Errorf("a device that joins on the word of a laptop that is gone too: %v", err)
	}
}

// Another member's writer turns the key after the phone is gone and before the laptop does. The laptop takes that turn,
// which vouches for nothing, and turns the key again on top of it.
func TestGkmMovedGroupIsVouchedForPastAnothersTurn(t *testing.T) {
	world := newGkmMovedVouchWorld(t)
	for _, device := range []*gkmFlowDevice{world.writer, world.laptop} {
		if _, err := device.client.EnsureWritable(world.ctx, world.repoId); err != nil {
			t.Fatalf("%s's first key: %v", device.label, err)
		}
	}
	world.revoke(world.a)
	view := world.advance(true)
	if _, err := world.writer.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the writer turns the key: %v", err)
	}
	world.requireOwed(world.laptop, view, true, nil)
	if err := world.laptop.client.VouchMovedForm(world.ctx, world.repoId); err != nil {
		t.Fatalf("the laptop turns the key: %v", err)
	}
	world.requireOwed(world.laptop, view, false, world.laptop)
	if err := world.join(); err != nil {
		t.Errorf("a device that joins once the laptop turned the key: %v", err)
	}
}

// The phone is gone before the laptop took its form, as where the laptop was away for the move: the laptop, which retains
// the form's pin still, takes the form by the store's merge entry and then turns the key on it. Without an entry the form
// may be one that the phone's key signed since, under a pin of before, and is refused (decision 1439).
func TestGkmMovedFormIsTakenBeforeItIsVouchedFor(t *testing.T) {
	unentered := newGkmMovedVouchWorld(t)
	unentered.revoke(unentered.a)
	if _, owed, err := unentered.laptop.client.MovedFormOwed(unentered.ctx, unentered.advance(false), unentered.repoId); owed || !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("the laptop is to turn the key of a form that no entry names: %v, %v", owed, err)
	}
	if err := unentered.laptop.client.VouchMovedForm(unentered.ctx, unentered.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("the laptop turns the key of a form that no entry names: %v", err)
	}

	world := newGkmMovedVouchWorld(t)
	world.enterMovedGkmGroup(world.phone, world.migrationId)
	world.revoke(world.a)
	view := world.advance(false)
	world.requireOwed(world.laptop, view, true, nil)
	if err := world.laptop.client.VouchMovedForm(world.ctx, world.repoId); err != nil {
		t.Fatalf("the laptop turns the key: %v", err)
	}
	view = world.advance(true)
	world.requireOwed(world.laptop, view, false, world.laptop)
	if err := world.join(); err != nil {
		t.Errorf("a device that joins once the laptop turned the key: %v", err)
	}
}

// A base passed the form's pin while the laptop was away, and it hears of the phone's end before it took the form. It
// retains a state in which the phone might sign one, so it takes the form and turns the key: nobody else could. A writer,
// who may not form the group, waits for it. A laptop that retains no such state has no proof, and waits too.
func TestGkmMovedFormIsTakenByADeviceThatSawItsSignerStand(t *testing.T) {
	for _, seen := range []bool{true, false} {
		world := newGkmMovedVouchWorld(t)
		world.advance(true)
		world.revoke(world.a)
		view := world.advance(!seen)
		world.requireOwed(world.laptop, view, true, nil)
		if _, err := world.writer.client.RepoKey(world.ctx, world.repoId, 1); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
			t.Errorf("the phone seen to stand %t: the writer takes a form nobody vouches for: %v", seen, err)
		}
		err := world.laptop.client.VouchMovedForm(world.ctx, world.repoId)
		if !seen {
			if !errors.Is(err, sidecar.ErrGkmWait) {
				t.Errorf("a laptop that never saw the phone stand vouches for its form: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("the laptop turns the key: %v", err)
		}
		view = world.advance(true)
		world.requireOwed(world.laptop, view, false, world.laptop)
		if err := world.join(); err != nil {
			t.Errorf("a device that joins once the laptop turned the key: %v", err)
		}
	}
}

// The source's key turned while the repo moved, so the phone signed two forms more, each over the group before. A device
// that took the first and slept past a base, the phone gone, follows them to the newest, where alone somebody vouches.
func TestGkmMovedFormsAreFollowedToTheOneThatIsVouchedFor(t *testing.T) {
	world := newGkmMovedVouchWorld(t)
	repoId := world.repoId
	for _, device := range []*gkmFlowDevice{world.laptop, world.sleeper} {
		if _, err := device.client.RepoKey(world.ctx, repoId, 1); err != nil {
			t.Fatalf("%s takes the first form: %v", device.label, err)
		}
	}
	newestId := world.groupId
	for range 2 {
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(world.store.repoForms[repoId][0].GetBody(), form); err != nil {
			t.Fatal(err)
		}
		previousId := newestId
		newestId = sidecar.NewId()
		form.GroupId, form.PreviousGroupId = newestId.Bytes(), previousId.Bytes()
		body, err := proto.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := world.phone.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		world.store.groupOwnerRepoIds[newestId] = repoId
		world.store.repoForms[repoId] = append(world.store.repoForms[repoId], signed)
		world.store.groupGenerations[newestId] = []*bridge.Signed{world.carried.signed}
	}
	if adopted, err := world.laptop.client.AdoptReform(world.ctx, repoId); err != nil || !adopted {
		t.Fatalf("the laptop follows the forms while the phone stands: %v, %v", adopted, err)
	}

	world.revoke(world.a)
	world.advance(true)
	if _, err := world.sleeper.client.AdoptReform(world.ctx, repoId); !errors.Is(err, sidecar.ErrGkmMovedFormUnvouched) {
		t.Errorf("the sleeper follows a form nobody vouches for: %v", err)
	}
	if err := world.laptop.client.VouchMovedForm(world.ctx, repoId); err != nil {
		t.Fatalf("the laptop turns the key: %v", err)
	}
	if adopted, err := world.sleeper.client.AdoptReform(world.ctx, repoId); err != nil || !adopted {
		t.Errorf("the sleeper follows the forms: %v, %v", adopted, err)
	}
	if groupId, _, err := world.sleeper.client.TestPins(repoId); err != nil || groupId != newestId {
		t.Errorf("the sleeper holds group %s, not %s: %v", groupId, newestId, err)
	}
}
