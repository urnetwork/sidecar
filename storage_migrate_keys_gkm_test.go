//go:build !ios_extension && !sidecar_http

// The keys carry over a real GkmGroupClient and the fake gkm (storage_migrate_keys.go's adapter, gkm_deliver.go's
// DeliverMigration, gkm_rotate.go's movedFloor): the form and the ladder alone at the destination, a LATE delivery to
// each of its holders judged at the state it is made at, none to a sidecar revoked before its own, one gkm refuses
// waiting while the others are made, a RecoveryWrap written by the member's own device and another member's left to
// the first write's rotation, and the first write there rotating first with the cause the merge planned. Beside
// storage_migrate_keys_test.go because the gkm world is built off the sidecar_http leg alone.
//
// Both stores' states are one log's here, as the gkm world has one: what a merge's two logs change, the ladder's pins
// lying in a log the destination never judges, is the members' checks' (gkm_verify_rotation.go), not this track's.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Gives a synthetic store view its independently anchored genesis.
type migrateKeysAuthView struct {
	sidecar.GkmAuthView
	genesis [sha256.Size]byte
}

// Checks the genesis anchor or an ordinary pin of the fixture's view.
func (self *migrateKeysAuthView) OnChain(pin *bridge.AuthPin) bool {
	if pin != nil && pin.GetVersion() == 0 {
		return bytes.Equal(pin.GetChain(), self.genesis[:])
	}
	return self.GkmAuthView.OnChain(pin)
}

// One repo's keys on their way from a store to another: b moves them, and a may re-form the group at the source.
type storageMigrateKeysCarry struct {
	source      *gkmFlowWorld
	mover       *gkmFlowDevice
	reformer    *gkmFlowDevice
	genesis     [sha256.Size]byte
	destStore   *gkmFakeStore
	destination *gkmWorld
	destClient  *sidecar.GkmGroupClient
	destGenesis [sha256.Size]byte
	keys        *sidecar.StorageMigrateKeys
	migrationId sidecar.Id
	// whether the source's writes are fenced now
	frozen bool
}

// A carry of one repo's keys, to a destination with nothing changed.
func newStorageMigrateKeysCarry(t *testing.T) *storageMigrateKeysCarry {
	t.Helper()
	return newStorageMigrateKeysCarryTo(t, nil)
}

// The carry to the key service destApi gives its mover, nil for the fake.
func newStorageMigrateKeysCarryTo(t *testing.T, destApi func(carry *storageMigrateKeysCarry) sidecar.GkmGroupApi) *storageMigrateKeysCarry {
	t.Helper()
	source := newGkmFenceWorld(t)
	mover, reformer := source.flows[source.b], source.flows[source.a]
	carry := &storageMigrateKeysCarry{source: source, mover: mover, reformer: reformer, migrationId: sidecar.NewId(),
		genesis: sha256.Sum256([]byte("source carry genesis"))}
	destGenesis := sha256.Sum256([]byte("destination carry genesis"))
	sourceView := source.state()
	mover.client.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: sourceView, genesis: carry.genesis})
	initialForm, err := proto.Marshal(&protocol.GroupForm{
		RepoId: source.repoId.Bytes(), GroupId: source.groupId.Bytes(), Generation: 1, Auth: sourceView.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signedInitial, err := reformer.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, initialForm, nil)
	if err != nil {
		t.Fatal(err)
	}
	source.store.repoForms[source.repoId][0] = signedInitial

	destination := newGkmWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	destination.repoId, destination.repo.RepoId = source.repoId, source.repoId.Bytes()
	destination.devices = append(destination.devices, source.b)
	destination.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: mover.id.Bytes(), At: 1}}
	destination.grant(true, source.b)
	carry.destStore = newGkmFakeStore(t, source.clock)
	var groupApi sidecar.GkmGroupApi = carry.destStore.api(mover.label, mover.id)
	if destApi != nil {
		groupApi = destApi(carry)
	}
	destClient, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: mover.id, Api: groupApi, Sign: mover.signer.Sign,
		Secrets: newGkmFakeSecrets(), Clock: source.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	destClient.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: destination.state(), genesis: destGenesis})

	freeze := func(ctx context.Context, moveId sidecar.Id, repoId sidecar.Id) (func(), error) {
		if carry.frozen || moveId != carry.migrationId || repoId != source.repoId {
			t.Fatal("carry froze an unexpected migration")
		}
		carry.frozen = true
		source.store.plantHook(mover.label, "LatestMigrationForm", func() {
			if !carry.frozen {
				t.Fatal("latest form read outside the source fence")
			}
		})
		return func() { carry.frozen = false }, nil
	}
	api, err := sidecar.NewStorageMigrateVerifiedGkmKeys(&sidecar.StorageMigrateGkmCarryArgs{
		Source: mover.client, Destination: destClient, SourceGenesis: carry.genesis,
		DestinationGenesis: destGenesis, FreezeSource: freeze,
	})
	if err != nil {
		t.Fatal(err)
	}
	carry.keys, err = sidecar.NewStorageMigrateKeys(sidecartest.NewFakeStore().Root(), api, nil)
	if err != nil {
		t.Fatal(err)
	}
	carry.destination, carry.destClient, carry.destGenesis = destination, destClient, destGenesis
	return carry
}

// The destination's log at its next entry, as the mover's client reads it.
func (self *storageMigrateKeysCarry) destinationView() *migrateKeysAuthView {
	view := &migrateKeysAuthView{GkmAuthView: self.destination.state(), genesis: self.destGenesis}
	self.destClient.AuthAdvanced(view)
	return view
}

// The newest state a device verified of the source's log, which the signer of a carried ladder is held to; nil for another
// log's Genesis.
func (self *storageMigrateKeysCarry) sourceAuth(genesisSha256 []byte) sidecar.GkmAuthView {
	if !bytes.Equal(genesisSha256, self.genesis[:]) {
		return nil
	}
	return &migrateKeysAuthView{GkmAuthView: self.source.state(), genesis: self.genesis}
}

// The destination's forms of the repo, oldest first, each held to the one before it.
func (self *storageMigrateKeysCarry) destinationForms(t *testing.T) []*protocol.GroupForm {
	t.Helper()
	forms, previous := []*protocol.GroupForm{}, self.source.groupId
	for i, signed := range self.destStore.repoForms[self.source.repoId] {
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(signed.GetBody(), form); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(form.GetPreviousGroupId(), previous.Bytes()) {
			t.Fatalf("form %d re-forms %x, not %s", i+1, form.GetPreviousGroupId(), previous)
		}
		previous = sidecar.Id(form.GetGroupId())
		forms = append(forms, form)
	}
	return forms
}

// The source's key turns, by its other device's hand and by the mover's, after this move formed the destination's group:
// each round forms it again over the longer ladder, byte for byte the source's; one that a stop left half way ends first,
// so what came meanwhile is carried past it; a round with nothing new forms nothing; and the cut-over's check, which
// refuses a form short of the source, passes. A device that still pins the source's group follows the forms to the last.
func TestStorageMigrateKeysFollowASourceThatTurnsItsKey(t *testing.T) {
	carry := newStorageMigrateKeysCarry(t)
	source, keys := carry.source, carry.keys
	sourceView := &migrateKeysAuthView{GkmAuthView: source.state(), genesis: carry.genesis}
	for _, device := range []*gkmFlowDevice{carry.mover, carry.reformer} {
		device.client.AuthAdvanced(sourceView)
	}
	carry.destination.devices = append(carry.destination.devices, source.a)
	carry.destination.grant(true, source.a)
	carry.destinationView()
	if err := keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatal(err)
	}
	turn := func(by *gkmFlowDevice, want uint64) {
		t.Helper()
		if err := by.client.SyncRepo(source.ctx, source.repoId); err != nil {
			t.Fatal(err)
		}
		if key, err := by.client.RotateRepo(source.ctx, source.repoId); err != nil || key.Generation() != want {
			t.Fatalf("the source's turn to gen/%d: %v", want, err)
		}
	}
	follow := func(formCount int, generation uint64) {
		t.Helper()
		if err := keys.TestFollow(source.ctx, carry.migrationId, source.repoId); err != nil || carry.frozen {
			t.Fatalf("a round with the source at gen/%d: %v, fence still held: %t", generation, err, carry.frozen)
		}
		forms := carry.destinationForms(t)
		if len(forms) != formCount || forms[len(forms)-1].GetGeneration() != generation {
			t.Fatalf("the destination holds %d forms, the newest at gen/%d, not %d at gen/%d", len(forms), forms[len(forms)-1].GetGeneration(), formCount, generation)
		}
		ladder := carry.destStore.groupGenerations[sidecar.Id(forms[len(forms)-1].GetGroupId())]
		if uint64(len(ladder)) != generation {
			t.Fatalf("the newest group holds %d generations, not %d", len(ladder), generation)
		}
		for i, signed := range source.store.groupGenerations[source.groupId] {
			if !proto.Equal(ladder[i], signed) {
				t.Fatalf("the newest group's gen/%d is not the source's", i+1)
			}
		}
	}
	follow(1, 1)
	turn(carry.reformer, 2)
	follow(2, 2)
	follow(2, 2)

	turn(carry.mover, 3)
	carry.destStore.refuseOnce("UploadLadder", http.StatusForbidden)
	if err := keys.TestFollow(source.ctx, carry.migrationId, source.repoId); err == nil || carry.frozen {
		t.Fatalf("a round whose ladder was refused: %v, fence still held: %t", err, carry.frozen)
	}
	if phase, _, _, found, err := carry.destClient.TestReformRecord(source.repoId); err != nil || !found || phase != sidecar.TestGkmReformPhaseLadder {
		t.Fatalf("the stopped round left phase %d, %t, %v", phase, found, err)
	}
	turn(carry.reformer, 4)
	follow(4, 4)
	if err := keys.PrepareDeliveries(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatalf("the cut-over's check: %v", err)
	}

	alarms := []*sidecar.GkmAlarm{}
	member, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: carry.reformer.id, Api: carry.destStore.api(carry.reformer.label, carry.reformer.id), Sign: carry.reformer.signer.Sign,
		Secrets: carry.reformer.secrets, Clock: source.clock, Alarm: func(alarm *sidecar.GkmAlarm) { alarms = append(alarms, alarm) },
		SourceAuth: carry.sourceAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	member.AuthAdvanced(carry.destinationView())
	if adopted, err := member.AdoptReform(source.ctx, source.repoId); err != nil || !adopted || len(alarms) != 0 {
		t.Fatalf("a device that pins the source's group: adopted %t, %v, %d alarms", adopted, err, len(alarms))
	}
	forms := carry.destinationForms(t)
	if groupId, generation, err := member.TestPins(source.repoId); err != nil || !bytes.Equal(groupId.Bytes(), forms[3].GetGroupId()) || generation != 4 {
		t.Fatalf("that device pins %s at gen/%d, %v", groupId, generation, err)
	}
}

// A store's log that began at from: a pin below it is of another store's log, as those of a moved repo's own generations.
type migrateKeysLaterLog struct {
	sidecar.GkmAuthView
	from uint64
}

func (self *migrateKeysLaterLog) OnChain(pin *bridge.AuthPin) bool {
	return self.from <= pin.GetVersion() && self.GkmAuthView.OnChain(pin)
}

func (self *migrateKeysLaterLog) At(pin *bridge.AuthPin) (sidecar.GkmAuthView, error) {
	if pin.GetVersion() < self.from {
		return nil, sidecar.ErrGkmAuthOffChain
	}
	return self.GkmAuthView.At(pin)
}

// A device that still pins the source's group writes to the moved repo, and its ask for that group's generations fails
// rather than being refused, as where the way to the store fails for a moment. What its keychain holds covers nothing at the
// destination, so the write follows the repo's form there and does not end at the old generation's pin (HOME-7).
func TestTheFirstWriteAfterAMergeFollowsTheFormPastAFailedAsk(t *testing.T) {
	carry := newStorageMigrateKeysCarry(t)
	source := carry.source
	carry.destination.devices = append(carry.destination.devices, source.a)
	carry.destination.grant(true, source.a)
	sourceVersion := source.state().Pin().GetVersion()
	view := carry.destinationView()
	for view.Pin().GetVersion() <= sourceVersion {
		view = carry.destinationView()
	}
	from := view.Pin().GetVersion()
	if err := carry.keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatal(err)
	}
	member, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: carry.reformer.id, Api: carry.destStore.api(carry.reformer.label, carry.reformer.id), Sign: carry.reformer.signer.Sign,
		Secrets: carry.reformer.secrets, Clock: source.clock, SourceAuth: carry.sourceAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	member.AuthAdvanced(&migrateKeysLaterLog{GkmAuthView: carry.destinationView(), from: from})
	if groupId, _, err := member.TestPins(source.repoId); err != nil || groupId != source.groupId {
		t.Fatalf("before the write the device pins %s, %v", groupId, err)
	}
	carry.destStore.refuseOnce("Generations", http.StatusServiceUnavailable)
	if _, err := member.EnsureWritable(source.ctx, source.repoId); errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		t.Fatalf("the write ended at the source's generation: %v", err)
	}
	forms := carry.destinationForms(t)
	if groupId, _, err := member.TestPins(source.repoId); err != nil || !bytes.Equal(groupId.Bytes(), forms[len(forms)-1].GetGroupId()) {
		t.Fatalf("after the write the device pins %s, %v", groupId, err)
	}
}

// A source holder the destination lets go of after the form, whose first rotation there then has to be a REMOVE: the next
// round says so in a new form over the same ladder, where the cut-over's check would have refused the move for good.
func TestStorageMigrateKeysFollowAHolderTheDestinationLost(t *testing.T) {
	carry := newStorageMigrateKeysCarry(t)
	source, keys := carry.source, carry.keys
	holders := []*gkmWorldDevice{source.a, source.c, source.p, source.x}
	carry.destination.devices = append(carry.destination.devices, holders...)
	carry.destination.grant(true, holders...)
	carry.destinationView()
	if err := keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatal(err)
	}
	causes := func() []sidecar.GkmCause {
		causes := []sidecar.GkmCause{}
		for _, form := range carry.destinationForms(t) {
			moved, err := sidecar.ParseGkmMovedLadder(form)
			if err != nil {
				t.Fatal(err)
			}
			causes = append(causes, moved.Cause)
		}
		return causes
	}
	if got := causes(); !slices.Equal(got, []sidecar.GkmCause{sidecar.GkmCauseRequest}) {
		t.Fatalf("a destination with every source holder formed with causes %v", got)
	}
	carry.destination.drop(source.c)
	carry.destinationView()
	for range 2 {
		if err := keys.TestFollow(source.ctx, carry.migrationId, source.repoId); err != nil {
			t.Fatal(err)
		}
		if got := causes(); !slices.Equal(got, []sidecar.GkmCause{sidecar.GkmCauseRequest, sidecar.GkmCauseRemove}) {
			t.Fatalf("after the holder went the forms' causes are %v", got)
		}
	}
	if err := keys.PrepareDeliveries(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatalf("the cut-over's check: %v", err)
	}
}

// A cut whose repo then failed to activate leaves its plan, and the destination's holders change before the next one: a
// device joins, one goes and its owner takes it back. Nothing was delivered by that plan, so each later cut plans anew
// for the holders as they are and passes, rather than refuse the repo for good; a REMOVE an earlier cut asked for
// stays.
func TestStorageMigrateKeysPlansAnewForALaterCut(t *testing.T) {
	carry := newStorageMigrateKeysCarry(t)
	source, keys := carry.source, carry.keys
	holders := []*gkmWorldDevice{source.a, source.c, source.p, source.x}
	carry.destination.devices = append(carry.destination.devices, holders...)
	carry.destination.grant(true, holders...)
	carry.destinationView()
	if err := keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatal(err)
	}
	joined := carry.destination.admit("joined")
	planned := 0
	for _, step := range []struct {
		name   string
		change func()
		more   int
		remove bool
	}{
		{"the first cut", func() {}, 0, false},
		{"a device joined", func() { carry.destination.grant(true, joined) }, 1, false},
		{"a source holder went", func() { carry.destination.drop(source.c) }, 0, true},
		{"the source holder is back", func() { carry.destination.grant(true, source.c) }, 1, true},
		{"nothing changed", func() {}, 1, true},
	} {
		step.change()
		carry.destinationView()
		if err := keys.TestPrepareActivation(source.ctx, carry.migrationId, source.repoId); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		count, remove, err := keys.TestPlan(carry.migrationId, source.repoId)
		if err != nil {
			t.Fatal(err)
		}
		if planned == 0 {
			planned = count
		}
		if count != planned+step.more || remove != step.remove || carry.frozen {
			t.Fatalf("%s: a plan for %d recipients, REMOVE %t, the source still fenced %t; the first cut's was for %d", step.name, count, remove, carry.frozen, planned)
		}
	}
}

// A key carry whose source group was formed again since this device's pins is refused, writes no form at the
// destination and gives up its fence.
func TestStorageMigrateKeysRejectsAReformedSourceWithStaleLocalPins(t *testing.T) {
	for _, atCutover := range []bool{false, true} {
		func(t *testing.T) {
			carry := newStorageMigrateKeysCarry(t)
			source, mover, reformer, destStore, keys, migrationId := carry.source, carry.mover, carry.reformer, carry.destStore, carry.keys, carry.migrationId
			if atCutover {
				if err := keys.Form(source.ctx, migrationId, source.repoId); err != nil {
					t.Fatalf("form before the source advances: %v", err)
				}
			}
			newGroup, err := reformer.client.ReformGroup(source.ctx, &sidecar.GkmReformArgs{RepoId: source.repoId})
			if err != nil {
				t.Fatal(err)
			}
			if groupId, generation, err := mover.client.TestPins(source.repoId); err != nil || groupId != source.groupId ||
				generation != source.store.newestGeneration(source.groupId) || source.store.newestGeneration(newGroup) <= generation {
				t.Fatalf("fixture needs the retained old ladder and a more recent source group: %s gen/%d, %v", groupId, generation, err)
			}
			if atCutover {
				err = keys.PrepareDeliveries(source.ctx, migrationId, source.repoId)
			} else {
				err = keys.Form(source.ctx, migrationId, source.repoId)
			}
			if !errors.Is(err, sidecar.ErrGkmReformRefused) || carry.frozen {
				t.Fatalf("carrying the old group: %v, fence still held: %t", err, carry.frozen)
			}
			if !atCutover && len(destStore.repoForms[source.repoId]) != 0 {
				t.Fatal("the refused source wrote a destination form")
			}
		}(t)
	}
}

// A move's source client keeps its records apart from the device's own and starts with none, and nothing in a merge's copy
// asks it for a key: the form's carry takes the source's ladder by itself, and what the source gained until the form.
func TestStorageMigrateKeysCarryFromASourceClientWithNoRecords(t *testing.T) {
	source := newGkmFenceWorld(t)
	mover, other := source.flows[source.b], source.flows[source.a]
	sourceGenesis := sha256.Sum256([]byte("source carry genesis"))
	destGenesis := sha256.Sum256([]byte("destination carry genesis"))
	form, err := proto.Marshal(&protocol.GroupForm{
		RepoId: source.repoId.Bytes(), GroupId: source.groupId.Bytes(), Generation: 1, Auth: source.state().Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signedForm, err := other.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, form, nil)
	if err != nil {
		t.Fatal(err)
	}
	source.store.repoForms[source.repoId][0] = signedForm
	rotate := func() {
		t.Helper()
		if _, err := other.client.RotateRepo(source.ctx, source.repoId); err != nil {
			t.Fatal(err)
		}
		if err := mover.client.SyncRepo(source.ctx, source.repoId); err != nil {
			t.Fatal(err)
		}
	}
	rotate()
	scoped, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: mover.id, Api: source.store.api(mover.label, mover.id), Sign: mover.signer.Sign,
		Secrets: newGkmFakeSecrets(), Clock: source.clock,
		HeldKey: func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey {
			key, _, _, err := mover.client.TestHeldGeneration(repoId, generation)
			if err != nil {
				return nil
			}
			return key
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	scoped.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: source.state(), genesis: sourceGenesis})

	destination := newGkmWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	destination.repoId, destination.repo.RepoId = source.repoId, source.repoId.Bytes()
	destination.devices = append(destination.devices, source.b)
	destination.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: mover.id.Bytes(), At: 1}}
	destination.grant(true, source.b)
	destStore := newGkmFakeStore(t, source.clock)
	destClient, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: mover.id, Api: destStore.api(mover.label, mover.id), Sign: mover.signer.Sign,
		Secrets: newGkmFakeSecrets(), Clock: source.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	destClient.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: destination.state(), genesis: destGenesis})
	cut := errors.New("the program ended")
	freezes := 0
	api, err := sidecar.NewStorageMigrateVerifiedGkmKeys(&sidecar.StorageMigrateGkmCarryArgs{
		Source: scoped, Destination: destClient, SourceGenesis: sourceGenesis, DestinationGenesis: destGenesis,
		FreezeSource: func(ctx context.Context, moveId sidecar.Id, repoId sidecar.Id) (func(), error) {
			if freezes += 1; freezes == 1 {
				return nil, cut
			}
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sidecar.NewStorageMigrateKeys(sidecartest.NewFakeStore().Root(), api, nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId := sidecar.NewId()
	if err := keys.Form(source.ctx, migrationId, source.repoId); !errors.Is(err, cut) || len(destStore.repoForms[source.repoId]) != 0 {
		t.Fatalf("a form with the source not frozen: %v", err)
	}
	// the client read the ladder once, and the source rotated before the form was signed
	if _, err := scoped.CurrentRepoKey(source.ctx, source.repoId); err != nil {
		t.Fatal(err)
	}
	rotate()
	for range 2 {
		if err := keys.Form(source.ctx, migrationId, source.repoId); err != nil {
			t.Fatalf("the form: %v", err)
		}
	}
	forms := destStore.repoForms[source.repoId]
	if len(forms) != 1 {
		t.Fatalf("the destination holds %d forms", len(forms))
	}
	formed := &protocol.GroupForm{}
	if err := proto.Unmarshal(forms[0].GetBody(), formed); err != nil {
		t.Fatal(err)
	}
	newest := uint64(source.store.newestGeneration(source.groupId))
	if formed.GetGeneration() != newest || newest < 3 {
		t.Fatalf("the form carries generation %d of %d", formed.GetGeneration(), newest)
	}
	for generation := uint64(1); generation <= newest; generation += 1 {
		if key, _, found, err := destClient.TestHeldGeneration(source.repoId, generation); err != nil || !found || key == nil {
			t.Fatalf("the destination's client can't open generation %d: %v", generation, err)
		}
	}
}

// The person writes to a repo that has just arrived while the move still hands out its keys: the device's own client rotates
// the repo first, and wraps the new key for the others, not for itself. The move's client takes that key from the device's
// keychain and hands it on. It takes none of a generation that somebody else made.
func TestStorageMigrateKeysDeliverPastThisDevicesOwnRotation(t *testing.T) {
	world := newGkmReformWorld(t)
	a, b := world.flows[world.a], world.flows[world.b]
	world.loseSite()
	if _, err := a.client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId, Reseed: true}); err != nil {
		t.Fatal(err)
	}
	asked, hidden := []uint64{}, false
	open := func(own bool) *sidecar.GkmGroupClient {
		t.Helper()
		args := &sidecar.GkmGroupClientArgs{
			SidecarId: a.id, Api: world.store.api(a.label, a.id), Sign: a.signer.Sign, Secrets: newGkmFakeSecrets(), Clock: world.clock,
			ReaderPrivateKey: func(keySha256 []byte) (hpke.PrivateKey, error) {
				if privateKey, ok := a.readerPrivateKeys[string(keySha256)]; ok {
					return privateKey, nil
				}
				return nil, sidecar.ErrGkmKeyMissing
			},
		}
		if own {
			args.OwnKey = func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey {
				asked = append(asked, generation)
				key, _, _, err := a.client.TestHeldGeneration(repoId, generation)
				if err != nil || hidden {
					return nil
				}
				return key
			}
		}
		client, err := sidecar.NewGkmGroupClient(args)
		if err != nil {
			t.Fatal(err)
		}
		client.AuthAdvanced(world.log.Tip())
		return client
	}
	// what b makes comes to this device's other client by its wrap
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if key, err := b.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Fatalf("b's rotation: %v", err)
	}
	mover, blind := open(true), open(false)
	for _, client := range []*sidecar.GkmGroupClient{mover, blind} {
		if err := client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
		if key, _, found, err := client.TestHeldGeneration(world.repoId, 3); err != nil || !found || key == nil {
			t.Fatalf("b's generation is not open: %v", err)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("another device's generation was looked for in the keychain: %v", asked)
	}

	if err := a.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if key, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 4 {
		t.Fatalf("this device's own rotation: %v", err)
	}
	d := world.flow(world.admit("d", sidecar.NewId()))
	world.grant(false, d.gkmWorldDevice)
	tip := world.stateFor()
	recipient := "s:" + hex.EncodeToString(d.id.Bytes())
	for _, c := range []struct {
		client *sidecar.GkmGroupClient
		hidden bool
		want   sidecar.GkmMigrationDelivery
	}{
		{blind, false, sidecar.GkmMigrationWaits},
		// the move's client sees the generation a moment before the device has kept its key
		{mover, true, sidecar.GkmMigrationWaits},
		{mover, false, sidecar.GkmMigrationDelivered}, {mover, false, sidecar.GkmMigrationDelivered},
	} {
		hidden = c.hidden
		c.client.AuthAdvanced(tip)
		if outcome, err := c.client.DeliverMigration(world.ctx, world.repoId, recipient); err != nil || outcome != c.want {
			t.Fatalf("the delivery after this device's rotation: %d, want %d, %v", outcome, c.want, err)
		}
	}
	if len(asked) == 0 || slices.ContainsFunc(asked, func(generation uint64) bool { return generation != 4 }) {
		t.Fatalf("looked for in the keychain: %v", asked)
	}
	if err := d.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if key, _, found, err := d.client.TestHeldGeneration(world.repoId, 4); err != nil || !found || key == nil {
		t.Fatalf("the other device has no key: %v", err)
	}
}

// A device that started again keeps its store's log from the newest base on, and the form of a group made before it is
// pinned earlier than that. The form counts against no one there, so the keys go over as before the restart.
func TestStorageMigrateKeysCarryASourceGroupFormedBeforeTheRetainedLog(t *testing.T) {
	carry := newStorageMigrateKeysCarry(t)
	source := carry.source
	formedAt := source.log.Tip().Pin().GetVersion()
	view := source.state()
	carry.mover.client.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: view, genesis: carry.genesis})
	if view.Pin().GetVersion() <= formedAt {
		t.Fatalf("the fixture's log did not go on past %d", formedAt)
	}
	source.log.Retain(view.Pin().GetVersion())
	if err := carry.keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil || carry.frozen {
		t.Fatalf("carry a group formed before what the source's log retains: %v, fence still held: %t", err, carry.frozen)
	}
	if forms := len(carry.destStore.repoForms[source.repoId]); forms != 1 {
		t.Fatalf("the destination holds %d forms of the repo, not 1", forms)
	}
}

// The device that merged the repo into this store is gone, and a base has passed the form it signed. The device that moves
// the repo on took that form while its signer might sign one, and holds the group it names: the keys go over as before,
// at the first round and at the cut-over. A form of another group that such a device left is no word for the one held.
func TestStorageMigrateKeysCarryARepoWhoseEarlierMoverIsGone(t *testing.T) {
	for _, otherGroup := range []bool{false, true} {
		func(t *testing.T) {
			carry := newStorageMigrateKeysCarry(t)
			source, repoId := carry.source, carry.source.repoId
			generation, err := proto.MarshalOptions{Deterministic: true}.Marshal(source.store.groupGenerations[source.groupId][0])
			if err != nil {
				t.Fatal(err)
			}
			ladder := sidecar.NewGkmMovedLadderFold(repoId)
			if err := ladder.Add(generation); err != nil {
				t.Fatal(err)
			}
			move := &sidecar.GkmMovedLadder{
				MigrationId: sidecar.NewId(), SourceGenesis: sha256.Sum256([]byte("the store it once came from")),
				Digest: ladder.Digest(), Cause: sidecar.GkmCauseRequest,
			}
			groupId := source.groupId
			if otherGroup {
				groupId = sidecar.NewId()
			}
			formedAt := source.log.Tip().Pin()
			body, err := proto.Marshal(&protocol.GroupForm{
				RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: sidecar.NewId().Bytes(),
				Generation: 1, Auth: formedAt, Moved: move.Bytes(),
			})
			if err != nil {
				t.Fatal(err)
			}
			form, err := carry.reformer.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
			if err != nil {
				t.Fatal(err)
			}
			source.store.repoForms[repoId] = []*bridge.Signed{form}

			source.revoke(source.a)
			view := source.state()
			carry.mover.client.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: view, genesis: carry.genesis})
			source.log.Retain(view.Pin().GetVersion())
			if _, err := view.At(formedAt); !errors.Is(err, sidecar.ErrGkmAuthNotRetained) {
				t.Fatalf("the form's pin: %v", err)
			}
			err = carry.keys.Form(source.ctx, carry.migrationId, repoId)
			if otherGroup {
				if !errors.Is(err, sidecar.ErrGkmReformRefused) || carry.frozen || len(carry.destStore.repoForms[repoId]) != 0 {
					t.Fatalf("a form of a group the mover does not hold: %v, fence still held: %t", err, carry.frozen)
				}
				return
			}
			if err != nil || carry.frozen || len(carry.destStore.repoForms[repoId]) != 1 {
				t.Fatalf("a repo whose earlier mover is gone: %v, fence still held: %t", err, carry.frozen)
			}
			if err := carry.keys.PrepareDeliveries(source.ctx, carry.migrationId, repoId); err != nil {
				t.Fatalf("the cut-over's check: %v", err)
			}
		}(t)
	}
}

// The cause of generation at gkm's group.
func storageMigrateKeysCause(t *testing.T, world *gkmReformWorld, groupId sidecar.Id, generation int) sidecar.GkmCause {
	t.Helper()
	statements := world.store.groupGenerations[groupId]
	if len(statements) < generation {
		t.Fatalf("gkm holds %d generations of the group, not %d", len(statements), generation)
	}
	rotate := &protocol.GenRotate{}
	if err := proto.Unmarshal(statements[generation-1].GetBody(), rotate); err != nil {
		t.Fatal(err)
	}
	return sidecar.GkmCause(rotate.GetCause())
}

func TestStorageMigrateKeysDeliverMigrationJudgesEachAtItsState(t *testing.T) {
	world := newGkmReformWorld(t)
	a := world.flows[world.a]
	world.loseSite()
	newGroupId, err := a.client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId, Reseed: true})
	if err != nil {
		t.Fatal(err)
	}
	// two agents the destination admits to the repo; e is revoked before its delivery is made
	d := world.flow(world.admit("d", sidecar.NewId()))
	e := world.flow(world.admit("e", sidecar.NewId()))
	world.grant(false, d.gkmWorldDevice, e.gkmWorldDevice)
	world.stateFor()
	recipient := func(flow *gkmFlowDevice) string { return "s:" + hex.EncodeToString(flow.id.Bytes()) }

	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, recipient(d)); err != nil || outcome != sidecar.GkmMigrationDelivered {
		t.Fatalf("the delivery to a holder: %d %v", outcome, err)
	}
	world.revoke(e.gkmWorldDevice)
	world.stateFor()
	uploads := world.store.callCount("UploadWraps")
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, recipient(e)); err != nil || outcome != sidecar.GkmMigrationNoHolder {
		t.Fatalf("the delivery to a sidecar revoked before it: %d %v", outcome, err)
	}
	if world.store.callCount("UploadWraps") != uploads {
		t.Error("a delivery was sent for a revoked sidecar")
	}
	// a delivery a kill left unrecorded is made again and stands as the one gkm holds
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, recipient(d)); err != nil || outcome != sidecar.GkmMigrationDelivered {
		t.Fatalf("the delivery made again: %d %v", outcome, err)
	}
	if _, err := a.client.DeliverMigration(world.ctx, world.repoId, "s:zz"); !errors.Is(err, sidecar.ErrGkmMalformed) {
		t.Errorf("a recipient that names no one: %v", err)
	}
	if err := d.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("d takes its delivery: %v", err)
	}
	if key, _, found, err := d.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || key == nil {
		t.Fatalf("d holds no key of generation 2: %v", err)
	}
	if groupId, generation, err := d.client.TestPins(world.repoId); err != nil || groupId != newGroupId || generation != 2 {
		t.Errorf("d's pin: generation %d, %v", generation, err)
	}
	if err := e.client.SyncRepo(world.ctx, world.repoId); err == nil {
		if key, _, _, _ := e.client.TestHeldGeneration(world.repoId, 2); key != nil {
			t.Error("a revoked sidecar holds the moved repo's key")
		}
	}
	for _, flow := range []*gkmFlowDevice{a, d} {
		if len(flow.alarms) != 0 {
			t.Errorf("%s alarmed: %+v", flow.label, flow.alarms[0])
		}
	}
}

// gkm refuses one LATE delivery of the carry, as it refuses one pinned below gen/<g>'s own pin, which a ladder
// generation claimed deeper in the source store's log than the destination's has reached leaves it: that delivery
// waits, nothing written and nothing recorded for it, the carry goes on to the repo's other holders, and a later run
// makes the one that waited and nothing else again.
func TestStorageMigrateKeysDeliveryGkmRefusesWaits(t *testing.T) {
	world := newGkmReformWorld(t)
	a := world.flows[world.a]
	world.loseSite()
	keys, err := sidecar.NewStorageMigrateKeys(sidecartest.NewFakeStore().Root(), sidecar.NewStorageMigrateGkmKeys(a.client, a.client), nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId := sidecar.NewId()
	if err := keys.Form(world.ctx, migrationId, world.repoId); err != nil {
		t.Fatalf("the form: %v", err)
	}
	d := world.flow(world.admit("d", sidecar.NewId()))
	world.grant(false, d.gkmWorldDevice)
	world.stateFor()
	recipient := "s:" + hex.EncodeToString(d.id.Bytes())

	// the row itself: gkm's 403 is a wait and no error, and nothing stands for the recipient
	world.store.refuseItemsOnce(a.label, "UploadWraps", http.StatusForbidden)
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, recipient); err != nil || outcome != sidecar.GkmMigrationWaits {
		t.Fatalf("a delivery gkm refuses: %d %v", outcome, err)
	}

	// the carry: the first delivery it sends is refused and waits, the others are made
	world.store.refuseItemsOnce(a.label, "UploadWraps", http.StatusForbidden)
	first, err := keys.Deliver(world.ctx, migrationId, world.repoId)
	if err != nil {
		t.Fatalf("the carry past a delivery gkm refuses: %v", err)
	}
	if first.Delivered == 0 || first.Refused != 0 {
		t.Fatalf("the carry past a delivery gkm refuses: %+v", first)
	}
	uploads := world.store.callCount("UploadWraps")
	second, err := keys.Deliver(world.ctx, migrationId, world.repoId)
	if err != nil {
		t.Fatalf("the carry run again: %v", err)
	}
	if second.Delivered != first.Delivered+1 || second.Waiting != first.Waiting-1 || second.Refused != 0 {
		t.Fatalf("the carry run again: %+v after %+v", second, first)
	}
	if sent := world.store.callCount("UploadWraps") - uploads; sent != 1 {
		t.Errorf("the carry run again sent %d deliveries, not the one that waited", sent)
	}
	if err := d.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("d takes its delivery: %v", err)
	}
	if key, _, found, err := d.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || key == nil {
		t.Fatalf("a destination holder holds no key of the moved repo: %v", err)
	}
	if len(a.alarms) != 0 {
		t.Errorf("the driver alarmed: %+v", a.alarms[0])
	}
}

// The first device to use a moved repo rotates it, often the mover itself by its own clients of the store, before the
// carry's deliveries end (D-KEYS-29): gkm then takes deliveries of that generation alone, whose rotator wraps none to
// itself, so the carry's client waits on every run, until it takes this device's own keys of the repo.
func TestStorageMigrateKeysDeliverAfterTheDevicesOwnRotation(t *testing.T) {
	world := newGkmReformWorld(t)
	a := world.flows[world.a]
	d := world.flow(world.admit("d", sidecar.NewId()))
	world.grant(false, d.gkmWorldDevice)
	view := world.stateFor()
	sourceGenesis, genesis := sha256.Sum256([]byte("source carry genesis")), sha256.Sum256([]byte("destination carry genesis"))
	secrets := newGkmFakeSecrets()
	catchUps := 0
	catchUp := func(ctx context.Context, repoId sidecar.Id) error {
		catchUps++
		names, err := a.secrets.List("")
		if err != nil {
			return err
		}
		for _, name := range names {
			value, err := a.secrets.Get(name)
			if err != nil {
				return err
			}
			if err := secrets.Put(name, value); err != nil {
				return err
			}
		}
		return nil
	}
	// the carry's client holds the generations the form moved
	if err := catchUp(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	carried, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: a.id, Api: world.store.api("carry", a.id), Sign: a.signer.Sign, Secrets: secrets, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	carried.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: view, genesis: genesis})
	if key, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Fatalf("the device's own rotation: %v", err)
	}

	holder := sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: d.id.Bytes()}
	args := &sidecar.StorageMigrateGkmCarryArgs{Destination: carried, SourceGenesis: sourceGenesis, DestinationGenesis: genesis}
	alone, err := sidecar.NewStorageMigrateVerifiedGkmKeys(args)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := alone.Deliver(world.ctx, world.repoId, holder); !errors.Is(err, sidecar.ErrStorageMigrateKeysWaits) {
			t.Fatalf("a delivery of a generation the client holds no key of: %v", err)
		}
	}
	catchUps = 0
	args.CatchUp = catchUp
	caughtUp, err := sidecar.NewStorageMigrateVerifiedGkmKeys(args)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := caughtUp.Deliver(world.ctx, world.repoId, holder); err != nil {
			t.Fatalf("a delivery once the client holds the device's own keys: %v", err)
		}
	}
	if catchUps != 1 {
		t.Fatalf("%d catch-ups for one wait", catchUps)
	}
	if err := d.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("d takes its delivery: %v", err)
	}
	if key, _, found, err := d.client.TestHeldGeneration(world.repoId, 3); err != nil || !found || key == nil {
		t.Fatalf("a holder of the moved repo holds no key of its newest generation: %v", err)
	}
	// a member's recovery wrap that waits has the client catch up in the same way
	catchUps = 0
	recovery := caughtUp.(interface {
		TestRecoveryWrap(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id, memberId sidecar.Id) error
	})
	if err := recovery.TestRecoveryWrap(world.ctx, sidecar.NewId(), world.repoId, world.sharedId); !errors.Is(err, sidecar.ErrStorageMigrateKeysWaits) || catchUps != 1 {
		t.Fatalf("a recovery wrap that waits after %d catch-ups: %v", catchUps, err)
	}
}

func TestStorageMigrateKeysCarryOverGkm(t *testing.T) {
	world := newGkmReformWorld(t)
	a := world.flows[world.a]
	world.loseSite()
	api := sidecar.NewStorageMigrateGkmKeys(a.client, a.client)
	keys, err := sidecar.NewStorageMigrateKeys(sidecartest.NewFakeStore().Root(), api, nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId := sidecar.NewId()
	// the engine's Groups hook, run twice as a rerun would: one form, the ladder byte for byte, nothing else
	for range 2 {
		if err := keys.Form(world.ctx, migrationId, world.repoId); err != nil {
			t.Fatalf("the form: %v", err)
		}
	}
	newGroupId := world.formedGroupId()
	if newGroupId == world.oldGroupId || len(world.store.repoForms[world.repoId]) != 1 || len(world.store.groupGenerations[newGroupId]) != 2 {
		t.Fatalf("the destination holds %d forms and %d generations", len(world.store.repoForms[world.repoId]), len(world.store.groupGenerations[newGroupId]))
	}
	d := world.flow(world.admit("d", sidecar.NewId()))
	world.grant(false, d.gkmWorldDevice)
	world.stateFor()

	// the deliveries are made and the first write's rotation marked; member n's recovery wrap is not the driver's to
	// write, n being another member, so it waits and nothing is written for it
	result, err := keys.Deliver(world.ctx, migrationId, world.repoId)
	if err != nil {
		t.Fatalf("the carry: %v", err)
	}
	if result.Recovered != 0 || result.Waiting == 0 || result.Refused != 0 || result.Cause != sidecar.GkmCauseRequest {
		t.Fatalf("the carry before the first write: %+v", result)
	}
	if world.store.callCount("UploadRecoveryWrap") != 0 || len(world.store.recoveryWrapsOf(world.binding.KeySha256)) != 0 {
		t.Fatal("the driver wrote another member's recovery wrap")
	}
	if err := d.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("d takes its delivery: %v", err)
	}
	if key, _, found, err := d.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || key == nil {
		t.Fatalf("a destination holder holds no key of the moved repo: %v", err)
	}
	// the first write rotates first, at this store's pin, naming the new group: REQUEST, no source holder left behind
	key, err := a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatalf("the first write: %v", err)
	}
	if key.Generation() != 3 || storageMigrateKeysCause(t, world, newGroupId, 3) != sidecar.GkmCauseRequest {
		t.Fatalf("the first write seals to generation %d", key.Generation())
	}
	if again, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil || again.Generation() != 3 {
		t.Fatalf("the second write rotated again: %v", err)
	}
	// that rotation staged n's RecoveryWrap, whose ladder opens the moved generation: the carry owes n nothing more
	result, err = keys.Deliver(world.ctx, migrationId, world.repoId)
	if err != nil {
		t.Fatalf("the carry after the first write: %v", err)
	}
	if result.Recovered != 1 {
		t.Fatalf("the carry after the first write: %+v", result)
	}
	reply, err := a.api.RecoveryWraps(world.ctx, world.sharedId, false)
	if err != nil || len(reply.GetWraps()) != 1 || reply.GetWraps()[0].GetGeneration() != 3 {
		t.Fatalf("n's recovery wraps after the first write: %v %v", reply.GetWraps(), err)
	}
	if world.store.callCount("UploadRecoveryWrap") != 0 {
		t.Error("the driver re-wrapped another member's binding")
	}
	if key, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 4 {
		t.Fatalf("the ordinary group's second rotation: %v %v", key, err)
	}
	if result, err := keys.Deliver(world.ctx, migrationId, world.repoId); err != nil || result.Recovered != 1 {
		t.Fatalf("the second rotation's exact recovery proof was not retained: %+v %v", result, err)
	}

	// An ordinary reform's real staged wrap covered its own binding. It proves nothing for a later binding.
	member := world.members[len(world.members)-1]
	_, rebound := bindGkmMovedRecoveryMember(t, world.gkmFlowWorld, world.flows[world.x], member, "after ordinary reform")
	world.recoveryKeys[world.sharedId] = rebound
	world.stateFor()
	result, err = keys.Deliver(world.ctx, migrationId, world.repoId)
	if err != nil || result.Recovered != 0 || result.Waiting == 0 {
		t.Fatalf("the ordinary rotation cannot cover the rebound member: %+v %v", result, err)
	}
	if paths := world.store.recoveryWrapsOf(rebound.BindingKeySha256); len(paths) != 0 {
		t.Fatalf("the driver wrote an unproven ordinary recovery wrap: %v", paths)
	}
}

func TestStorageMigrateKeysRecoveryJournalRechecksBindingAfterRestart(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, recovering := world.flows[world.a], world.flows[world.x]
	memberId := sidecar.NewId()
	member := &bridge.MemberRow{MemberId: memberId.Bytes()}
	world.members = append(world.members, member)
	recovering.row.MemberId = memberId.Bytes()
	binding, public := bindGkmMovedRecoveryMember(t, world, recovering, member, "journal initial binding")
	world.recoveryKeys[memberId] = public
	carried, migrationId := stageMovedGkmGroup(t, world, world.stateFor(), driver, false, driver)
	if err := driver.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}

	// A pre-upgrade journal recorded the member alone. The migrated driver must establish a current wrap.
	store := sidecartest.NewFakeStore().Root()
	holder := sidecar.GkmHolder{Kind: sidecar.GkmHolderRecovery, Id: memberId.Bytes()}
	name := hex.EncodeToString(holder.Identity())
	journal, err := store.Create("migrate/" + migrationId.String() + "-" + world.repoId.String() + ".keys")
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if err := json.NewEncoder(journal).Encode(map[string]any{
		"migration_id": migrationId, "repo_id": world.repoId, "formed": true, "planned": true,
		"marked": true, "cause": sidecar.GkmCauseRemove, "recovery": []string{name}, "recovered": []string{name},
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Commit(); err != nil {
		t.Fatal(err)
	}
	keys := func() *sidecar.StorageMigrateKeys {
		t.Helper()
		keys, err := sidecar.NewStorageMigrateKeys(store, sidecar.NewStorageMigrateGkmKeys(driver.client, driver.client), nil)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	world.store.plant("UploadRecoveryWraps", false)
	if _, err := keys().Deliver(world.ctx, migrationId, world.repoId); !errors.Is(err, errGkmFakeFault) {
		t.Fatalf("the lost answer to the first delivery: %v", err)
	}
	paths := world.store.recoveryWrapsOf(binding.KeySha256)
	if len(paths) != 1 {
		t.Fatalf("the first wrap did not land: %v", paths)
	}
	firstPath := paths[0]
	first := bytes.Clone(world.store.pathRecoveryWraps[firstPath])

	driver.restart()
	resumed, err := keys().Resume(world.ctx, migrationId)
	if err != nil || len(resumed) != 1 || resumed[0].Recovered != 1 || resumed[0].Waiting != 0 ||
		!bytes.Equal(first, world.store.pathRecoveryWraps[firstPath]) {
		t.Fatalf("the restart did not prove the original delivery: %+v %v", resumed, err)
	}
	uploads := world.store.callCount("UploadMovedRecoveryWraps")
	if result, err := keys().Deliver(world.ctx, migrationId, world.repoId); err != nil || result.Recovered != 1 ||
		world.store.callCount("UploadMovedRecoveryWraps") != uploads {
		t.Fatalf("the completed binding was uploaded again: %+v %v", result, err)
	}

	rebound, reboundPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, "journal rebound")
	world.recoveryKeys[memberId] = reboundPublic
	world.stateFor()
	// A different binding can retire the original path between migration runs. The same key can then be bound again.
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("the intermediate binding did not get its wrap: %v %v", result, err)
	}
	if err := recovering.api.DeleteRecoveryWraps(world.ctx, memberId, binding.KeySha256[:8]); err != nil {
		t.Fatal(err)
	}
	reused, reusedPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, "journal initial binding")
	if !bytes.Equal(reused.KeySha256, binding.KeySha256) {
		t.Fatal("the recreated binding must reuse the original key")
	}
	world.recoveryKeys[memberId] = reusedPublic
	world.stateFor()
	driver.restart()
	uploads = world.store.callCount("UploadMovedRecoveryWraps")
	if result, err := keys().Deliver(world.ctx, migrationId, world.repoId); err != nil || result.Recovered != 1 ||
		world.store.callCount("UploadMovedRecoveryWraps") != uploads+1 || !bytes.Equal(first, world.store.pathRecoveryWraps[firstPath]) {
		t.Fatalf("the reactivated binding was not wrapped again: %+v %v", result, err)
	}

	rebound, reboundPublic = bindGkmMovedRecoveryMember(t, world, recovering, member, "journal rebound")
	world.recoveryKeys[memberId] = reboundPublic
	world.stateFor()
	driver.restart()
	uploads = world.store.callCount("UploadMovedRecoveryWraps")
	result, err := keys().Deliver(world.ctx, migrationId, world.repoId)
	if err != nil || result.Recovered != 1 || result.Waiting != 0 || world.store.callCount("UploadMovedRecoveryWraps") != uploads+1 {
		t.Fatalf("the journal skipped the rebound binding: %+v %v", result, err)
	}
	paths = world.store.recoveryWrapsOf(rebound.KeySha256)
	if len(paths) != 1 {
		t.Fatalf("the rebound wrap did not land: %v", paths)
	}
	reboundCiphertext := bytes.Clone(world.store.pathRecoveryWraps[paths[0]])
	if _, err := sidecar.OpenGkmRecoveryWrap(reboundCiphertext, carried.generation, &sidecar.GkmRecoveryArgs{
		MemberId: memberId, GroupId: carried.key.GroupId(), BindingKeySha256: rebound.KeySha256,
	}, rebound.PrivateKey); err != nil {
		t.Fatalf("the rebound wrap could not be opened: %v", err)
	}

	// A different immutable ciphertext at a currently authorized path provides no proof.
	conflict, conflictPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, "journal conflicting winner")
	conflictPath := strings.TrimSuffix(firstPath, hex.EncodeToString(binding.KeySha256[:8])) + hex.EncodeToString(conflict.KeySha256[:8])
	world.store.pathRecoveryWraps[conflictPath] = bytes.Clone(first)
	world.recoveryKeys[memberId] = conflictPublic
	world.stateFor()
	driver.restart()
	uploads = world.store.callCount("UploadMovedRecoveryWraps")
	result, err = keys().Deliver(world.ctx, migrationId, world.repoId)
	if err != nil || result.Recovered != 0 || result.Waiting != 1 ||
		world.store.callCount("UploadMovedRecoveryWraps") != uploads+1 ||
		!bytes.Equal(first, world.store.pathRecoveryWraps[conflictPath]) {
		t.Fatalf("a different winner was counted or replaced: %+v %v", result, err)
	}
}

// A moved repo's RecoveryWrap before the first write: the member's own device writes it at its binding's own path, as
// a rebind's re-wrap does, and it opens RK_g; another member's device writes none; and a member that reads by no
// recovery binding gets none.
func TestStorageMigrateKeysRecoveryWrapIsTheMembersOwn(t *testing.T) {
	world := newGkmReformWorld(t)
	a, x := world.flows[world.a], world.flows[world.x]
	world.loseSite()
	newGroupId, err := a.client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId, Reseed: true})
	if err != nil {
		t.Fatal(err)
	}
	// a is no device of member n
	if outcome, err := a.client.RecoveryWrapMigration(world.ctx, world.repoId, world.sharedId); err != nil || outcome != sidecar.GkmMigrationWaits {
		t.Fatalf("another member's recovery wrap by the driver: %d %v", outcome, err)
	}
	// x is n's device: it follows the form and wraps the moved generation to n's binding
	if err := x.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("x follows the form: %v", err)
	}
	for range 2 {
		if outcome, err := x.client.RecoveryWrapMigration(world.ctx, world.repoId, world.sharedId); err != nil || outcome != sidecar.GkmMigrationDelivered {
			t.Fatalf("the member's own recovery wrap: %d %v", outcome, err)
		}
	}
	paths := world.store.recoveryWrapsOf(world.binding.KeySha256)
	if len(paths) != 1 || !strings.Contains(paths[0], hex.EncodeToString(newGroupId.Bytes())) {
		t.Fatalf("n's recovery wraps: %v", paths)
	}
	reply, err := x.api.RecoveryWraps(world.ctx, world.sharedId, false)
	if err != nil || len(reply.GetWraps()) != 1 || reply.GetWraps()[0].GetGeneration() != 2 {
		t.Fatalf("n's recovery wraps as gkm serves them: %v %v", reply.GetWraps(), err)
	}
	// it opens the moved repo's key: generation 2 as the ladder carried it, which names the group it was claimed in
	statements := world.store.groupGenerations[newGroupId]
	parsed2, err := sidecar.ParseGenRotate(mustGkmSignedBytes(t, statements[1]), world.oldGroupId, 2, sidecar.GkmIdentityKeys(world.log.Tip()))
	if err != nil {
		t.Fatal(err)
	}
	key2, err := sidecar.OpenGkmRecoveryWrap(reply.GetWraps()[0].GetCiphertext(), parsed2, &sidecar.GkmRecoveryArgs{
		MemberId: world.sharedId, GroupId: world.oldGroupId, BindingKeySha256: world.binding.KeySha256,
	}, world.binding.PrivateKey)
	if err != nil || !bytes.Equal(key2.Commitment(), world.storedCommitment(a, 2)) {
		t.Fatalf("n's recovery wrap of the moved generation does not open: %v", err)
	}
	// the repo's owner reads by no recovery binding in this world: no holder, nothing written
	uploads := world.store.callCount("UploadRecoveryWrap")
	if outcome, err := a.client.RecoveryWrapMigration(world.ctx, world.repoId, world.memberId); err != nil || outcome != sidecar.GkmMigrationNoHolder {
		t.Fatalf("a member with no recovery binding: %d %v", outcome, err)
	}
	if world.store.callCount("UploadRecoveryWrap") != uploads {
		t.Error("a recovery wrap was written for a member with no binding")
	}
}

// The first rotation of a moved repo takes the cause its merge planned: REMOVE where a source holder is no holder
// here, which no state of this store's log shows, since the source's holders were never in it.
func TestStorageMigrateKeysFirstRotationTakesThePlannedCause(t *testing.T) {
	world := newGkmReformWorld(t)
	a := world.flows[world.a]
	world.loseSite()
	newGroupId, err := a.client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId, Reseed: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.client.MarkMigrationRotation(world.repoId, sidecar.GkmCauseSchedule); !errors.Is(err, sidecar.ErrGkmMalformed) {
		t.Errorf("a mark with a cause no merge plans: %v", err)
	}
	if err := a.client.MarkMigrationRotation(world.repoId, sidecar.GkmCauseRemove); err != nil {
		t.Fatal(err)
	}
	key, err := a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatalf("the first write: %v", err)
	}
	if key.Generation() != 3 || storageMigrateKeysCause(t, world, newGroupId, 3) != sidecar.GkmCauseRemove {
		t.Fatalf("the first rotation: generation %d, cause %d", key.Generation(), storageMigrateKeysCause(t, world, newGroupId, 3))
	}
	// the mark is spent: a later rotation is judged at its parent's pin as any is, and REMOVE is not due there
	if _, err := a.client.Rotate(world.ctx, world.repoId, sidecar.GkmCauseRemove); err != nil {
		t.Fatalf("a later rotation: %v", err)
	}
	if cause := storageMigrateKeysCause(t, world, newGroupId, 4); cause != sidecar.GkmCauseRequest {
		t.Errorf("a later rotation's cause %d", cause)
	}
	// a member takes the form, the ladder and the rotation with no alarm
	b := world.flows[world.b]
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("b's sync: %v", err)
	}
	if _, generation, err := b.client.TestPins(world.repoId); err != nil || generation != 4 {
		t.Errorf("b's pin: generation %d, %v", generation, err)
	}
	if len(b.alarms) != 0 {
		t.Errorf("b alarmed: %+v", b.alarms[0])
	}
}

// The first rotation of a moved repo takes §10.9's REMOVE test from the form's pin, the ladder's own lying in the source
// store's log: a holder of this store revoked before the form, which no delivery of the moved generation here ever
// reached, leaves the merge's REQUEST, and one revoked after it makes the rotation REMOVE.
func TestStorageMigrateKeysFirstRotationRemovesPastTheForm(t *testing.T) {
	for _, revokedAfterForm := range []bool{false, true} {
		world := newGkmReformWorld(t)
		a := world.flows[world.a]
		world.loseSite()
		e := world.flow(world.admit("e", sidecar.NewId()))
		world.grant(false, e.gkmWorldDevice)
		world.stateFor()
		if !revokedAfterForm {
			world.revoke(e.gkmWorldDevice)
			world.stateFor()
		}
		newGroupId, err := a.client.ReformGroup(world.ctx, &sidecar.GkmReformArgs{RepoId: world.repoId, Reseed: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.client.MarkMigrationRotation(world.repoId, sidecar.GkmCauseRequest); err != nil {
			t.Fatal(err)
		}
		want := sidecar.GkmCauseRequest
		if revokedAfterForm {
			world.revoke(e.gkmWorldDevice)
			world.stateFor()
			want = sidecar.GkmCauseRemove
		}
		key, err := a.client.EnsureWritable(world.ctx, world.repoId)
		if err != nil {
			t.Fatalf("the first write, revoked after the form %t: %v", revokedAfterForm, err)
		}
		if cause := storageMigrateKeysCause(t, world, newGroupId, 3); key.Generation() != 3 || cause != want {
			t.Errorf("revoked after the form %t: generation %d, cause %d, want %d", revokedAfterForm, key.Generation(), cause, want)
		}
	}
}
