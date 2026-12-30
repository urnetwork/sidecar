//go:build !ios_extension && !sidecar_http && !js

// What stands of an enclave after a start of it that came to nothing: the incarnation before it, with its Start, its
// removal and its import's page. The broker is a map in this test (enclave_provision_first_test.go).
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The rooms' own source, with the shipped source's word on the person's own start.
type testStandingSource struct {
	*testFirstSource
	broker *enclaveBrokerSource
}

func (self *testStandingSource) AuthorizeEnclaveStart(ctx context.Context, target EnclaveLifecycleTarget, review EnclaveLaunchReview, mode uint32, key [sha256.Size]byte) error {
	return self.broker.AuthorizeEnclaveStart(ctx, target, review, mode, key)
}

// The controls of the enclave as an installed provisioner has them, over what the shipped source says of the broker's
// rooms.
func (self *testFirstStart) controls() *EnclaveLifecycle {
	self.t.Helper()
	provisioner, device := self.launch.host.(*EnclaveProvisioner), self.launch.device
	line := testEnclaveImagesLine(testEnclaveRoomImageJson("current", strings.Repeat("6b", 32), self.net.timeMs+time.Hour.Milliseconds()))
	broker := &enclaveBrokerSource{
		device: device, clock: device.clock, store: self.launch.store, view: provisioner.client.Get, settings: self.launch.store.Read,
		policy: func() (*ComputePolicy, error) {
			return &ComputePolicy{Version: 1, Enclaves: json.RawMessage(line)}, nil
		},
		offers: func(context.Context) ([]*EnclaveShape, error) {
			return []*EnclaveShape{{Provider: EnclaveProviderCathedral, ShapeId: "cpu-1", HourNanoUsd: self.quote.HourNanoUsd}}, nil
		},
		state: func() (*ConfigState, error) { return self.net.log.State(), nil },
	}
	provisioner.EnclaveProvisionSource = &testStandingSource{testFirstSource: provisioner.EnclaveProvisionSource.(*testFirstSource), broker: broker}
	provisioner.lifecycle = &EnclaveLifecycle{
		Sidecar: device, Store: self.launch.store, Keeper: &EnclaveKeeper{Store: self.launch.store, Clock: device.clock, Observe: broker.observe},
	}
	provisioner.bindLifecycle()
	self.launch.lifecycle = provisioner.lifecycle
	return provisioner.lifecycle
}

// A stopped enclave that the broker did not start again, whatever its answer was, reads as it did before: stopped, with
// its Start and its removal, for its import's page too. The broker may hold that start as failed, as for want of money, and
// then the next one has the number after it. While a start is under way neither is offered.
func TestEnclaveStandsAfterAFailedStart(t *testing.T) {
	for _, test := range []struct {
		does string
		// the number that the start after it has
		next uint64
	}{
		{does: testFirstRefuses, next: 3}, {does: testFirstShowsFailed, next: 3}, {does: testFirstForbids, next: 2}, {does: testFirstGateway, next: 2},
	} {
		room := newTestFirstStart(t)
		room.stopsAt = testFirstStopAsked
		if stopped, err := room.start(testFirstSpec); !stopped {
			t.Fatal(err)
		}
		room.boot()
		// the first incarnation ran, and the person stopped it
		id, store := room.listed().EnclaveId, room.launch.store
		ran, deviceId := room.net.incarnation("the room that ran"), room.net.sponsorDevice.sidecarId
		room.net.mustPost(room.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, room.net.enclaveAdmission(ran, room.net.member, id))
		room.net.mustPost(room.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, room.net.revocation(ran, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		read, err := store.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		read.File.Incarnations[0].Step, read.File.Incarnations[0].SidecarId = EnclaveStepRunning, &ran.sidecarId
		if _, err := store.Write(t.Context(), read, read.File); err != nil {
			t.Fatal(err)
		}
		room.rooms[EvsKeyId(id)].State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
		controls, target := room.controls(), EnclaveLifecycleTarget{EnclaveId: id, SidecarId: ran.sidecarId, Incarnation: 1}
		stands := func(when string) {
			t.Helper()
			card, err := controls.Keeper.Card(t.Context(), id)
			if err != nil {
				t.Fatalf("%s: the card %s: %v", test.does, when, err)
			}
			if card.Target != target || !card.CanStart || !card.CanRemove || card.CanStop || card.Running || card.Stop != (EnclaveStopRecord{}) {
				t.Fatalf("%s: the card %s reads %+v", test.does, when, card)
			}
			facts, err := programImportStanding(t.Context(), controls, id, deviceId, testFirstSpec.Shape)
			if err != nil {
				t.Fatalf("%s: the import %s: %v", test.does, when, err)
			}
			if facts.target != target || facts.view.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPED || !facts.card.CanStart {
				t.Fatalf("%s: the import %s reads %+v, %+v", test.does, when, facts.target, facts.view)
			}
		}
		stands("before the start")

		room.does = test.does
		if started, err := controls.Start(t.Context(), target, SidecarActConfirmed); err == nil {
			t.Fatalf("%s: started %+v", test.does, started)
		}
		if room.asked[len(room.asked)-1] != 2 {
			t.Fatalf("%s: the start was asked for as %v", test.does, room.asked)
		}
		stands("after the start")
		// a removal names the start that failed as well, by the sidecar that ran
		file := room.file(id)
		plan, err := controls.RemovalPlan(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		last := file.Incarnations[len(file.Incarnations)-1].Incarnation
		if removed, err := enclaveRemovalTarget(plan.Bytes); err != nil || removed != (EnclaveLifecycleTarget{EnclaveId: id, SidecarId: ran.sidecarId, Incarnation: last}) {
			t.Fatalf("%s: the removal names %+v, %v", test.does, removed, err)
		}

		// the next start goes on from there, and once the broker has it the enclave offers nothing until it ended
		room.does = testFirstLost
		if started, err := controls.Start(t.Context(), target, SidecarActConfirmed); err == nil {
			t.Fatalf("%s: started %+v with its answer lost", test.does, started)
		}
		if room.asked[len(room.asked)-1] != test.next {
			t.Fatalf("%s: the start after it was asked for as %v, want %d", test.does, room.asked, test.next)
		}
		if held := room.rooms[EvsKeyId(id)]; held.State != protocol.EnclaveState_ENCLAVE_STATE_CREATING {
			t.Fatalf("%s: the broker's room is %s", test.does, held.State)
		}
		if card, err := controls.Keeper.Card(t.Context(), id); err == nil {
			t.Fatalf("%s: a card beside a start under way: %+v", test.does, card)
		}
		if facts, err := programImportStanding(t.Context(), controls, id, deviceId, testFirstSpec.Shape); err == nil {
			t.Fatalf("%s: an import beside a start under way: %+v", test.does, facts.target)
		}
	}
}

// Only the newest start of the settings, held as failed or ended by the broker under its own bootstrap, leaves the
// incarnation before it standing. Anything else the broker says stays as it said it.
func TestEnclaveStandingView(t *testing.T) {
	settings := DefaultEnclaveSettings()
	sidecarId := testConfigId("the room that ran")
	saved := func() *EnclaveSettingsFile {
		file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
		file.Incarnations[0].SidecarId = &sidecarId
		_, fields := testEnclaveBootstrap(t)
		fields.Incarnation = file.Incarnations[0].Incarnation + 1
		bootstrap, err := NewEnclaveBootstrap(fields, settings.Formats)
		if err != nil {
			t.Fatal(err)
		}
		file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: fields.Incarnation, Step: EnclaveStepCreate, Bootstrap: bootstrap})
		return file
	}
	for name, test := range map[string]struct {
		change func(file *EnclaveSettingsFile, target *EnclaveLifecycleTarget, view *protocol.EnclaveView)
		stands bool
	}{
		"held as failed": {stands: true},
		"ended before it was let in": {stands: true, change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
		}},
		"still on its way": {change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.State = protocol.EnclaveState_ENCLAVE_STATE_ATTESTING
		}},
		"it runs": {change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.State = protocol.EnclaveState_ENCLAVE_STATE_RUNNING
		}},
		"another machine under its number": {change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.BootstrapSha256 = make([]byte, sha256.Size)
		}},
		"a later one that was never saved": {change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.Incarnation += 1
		}},
		"another enclave's": {change: func(_ *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, view *protocol.EnclaveView) {
			view.EnclaveId = NewId().Bytes()
		}},
		"asked for another sidecar": {change: func(_ *EnclaveSettingsFile, target *EnclaveLifecycleTarget, _ *protocol.EnclaveView) {
			target.SidecarId = NewId()
		}},
		"admitted, so its own": {change: func(file *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, _ *protocol.EnclaveView) {
			admitted := NewId()
			file.Incarnations[1].Step, file.Incarnations[1].SidecarId = EnclaveStepAdmitted, &admitted
		}},
		"with nothing before it": {change: func(file *EnclaveSettingsFile, _ *EnclaveLifecycleTarget, _ *protocol.EnclaveView) {
			file.Incarnations = file.Incarnations[1:]
		}},
	} {
		file := saved()
		ran, failed := file.Incarnations[0], file.Incarnations[1]
		ranHash, failedHash := EnclaveBootstrapSha256(ran.Bootstrap), EnclaveBootstrapSha256(failed.Bootstrap)
		target := EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: sidecarId, Incarnation: ran.Incarnation}
		view := &protocol.EnclaveView{EnclaveId: file.EnclaveId.Bytes(), Incarnation: failed.Incarnation, State: protocol.EnclaveState_ENCLAVE_STATE_FAILED,
			Provider: file.Provider, Shape: file.Shape, Label: file.Label, PricePerHour: 7, StateMs: 9, BootstrapSha256: failedHash[:]}
		if test.change != nil {
			test.change(file, &target, view)
		}
		got := enclaveStandingView(file, target, view)
		if !test.stands {
			if got != view {
				t.Errorf("%s: %+v", name, got)
			}
			continue
		}
		if got.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPED || got.Incarnation != ran.Incarnation || [sha256.Size]byte(got.BootstrapSha256) != ranHash ||
			got.Shape != file.Shape || got.Provider != file.Provider || got.PricePerHour != 7 || got.StateMs != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A source that lets a keeper start an agents' enclave, which the shipped one keeps for the network's mail indexer.
type testKeptSource struct{ *testStandingSource }

func (self *testKeptSource) AuthorizeEnclaveStart(ctx context.Context, target EnclaveLifecycleTarget, review EnclaveLaunchReview, mode uint32, key [sha256.Size]byte) error {
	if mode != EnclaveStartKeeper || review.Incarnation <= target.Incarnation {
		return ErrSidecarGateDenied
	}
	return nil
}

// A kept enclave that its seller lost: its keeper's start that the broker holds as failed is asked for again by the next
// pass, under the next number and a keeper's own key.
func TestEnclaveKeptStartIsAskedForAgain(t *testing.T) {
	room := newTestFirstStart(t)
	room.stopsAt = testFirstStopAsked
	if stopped, err := room.start(testFirstSpec); !stopped {
		t.Fatal(err)
	}
	room.boot()
	id, store := room.listed().EnclaveId, room.launch.store
	ran, deviceId := room.net.incarnation("the room that was lost"), room.net.sponsorDevice.sidecarId
	room.net.mustPost(room.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, room.net.enclaveAdmission(ran, room.net.member, id))
	room.net.mustPost(room.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, room.net.revocation(ran, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	read, err := store.Read(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Keeper = &deviceId
	read.File.Incarnations[0].Step, read.File.Incarnations[0].SidecarId = EnclaveStepRunning, &ran.sidecarId
	if _, err := store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	held := room.rooms[EvsKeyId(id)]
	held.State, held.Failure = protocol.EnclaveState_ENCLAVE_STATE_FAILED, EnclaveFailureLost
	controls, host := room.controls(), &daemonEnclaveKeeper{}
	provisioner := room.launch.host.(*EnclaveProvisioner)
	provisioner.EnclaveProvisionSource = &testKeptSource{testStandingSource: provisioner.EnclaveProvisionSource.(*testStandingSource)}
	ctx := host.housekeeping(t.Context(), func() bool { return true }, nil)
	room.does = testFirstShowsFailed
	for _, want := range []uint64{2, 3} {
		if err := controls.Housekeep(ctx); err == nil || room.asked[len(room.asked)-1] != want {
			t.Fatalf("the pass that is to ask for %d: asked for %v, %v", want, room.asked, err)
		}
		file := room.file(id)
		if last := file.Incarnations[len(file.Incarnations)-1]; last.Incarnation != want || !enclaveKeeperStarted(last) {
			t.Fatalf("the settings hold %+v after the start of %d", last, want)
		}
	}
}
