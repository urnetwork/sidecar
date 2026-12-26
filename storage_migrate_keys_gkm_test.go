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

func TestStorageMigrateKeysRejectsAReformedSourceWithStaleLocalPins(t *testing.T) {
	for _, atCutover := range []bool{false, true} {
		func(t *testing.T) {
			source := newGkmFenceWorld(t)
			mover, reformer := source.flows[source.b], source.flows[source.a]
			sourceGenesis := sha256.Sum256([]byte("source carry genesis"))
			destGenesis := sha256.Sum256([]byte("destination carry genesis"))
			sourceView := source.state()
			mover.client.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: sourceView, genesis: sourceGenesis})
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
			destStore := newGkmFakeStore(t, source.clock)
			destClient, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
				SidecarId: mover.id, Api: destStore.api(mover.label, mover.id), Sign: mover.signer.Sign,
				Secrets: newGkmFakeSecrets(), Clock: source.clock,
			})
			if err != nil {
				t.Fatal(err)
			}
			destClient.AuthAdvanced(&migrateKeysAuthView{GkmAuthView: destination.state(), genesis: destGenesis})

			migrationId := sidecar.NewId()
			frozen := false
			freeze := func(ctx context.Context, moveId sidecar.Id, repoId sidecar.Id) (func(), error) {
				if frozen || moveId != migrationId || repoId != source.repoId {
					t.Fatal("carry froze an unexpected migration")
				}
				frozen = true
				source.store.plantHook(mover.label, "LatestMigrationForm", func() {
					if !frozen {
						t.Fatal("latest form read outside the source fence")
					}
				})
				return func() { frozen = false }, nil
			}
			api, err := sidecar.NewStorageMigrateVerifiedGkmKeys(&sidecar.StorageMigrateGkmCarryArgs{
				Source: mover.client, Destination: destClient, SourceGenesis: sourceGenesis,
				DestinationGenesis: destGenesis, FreezeSource: freeze,
			})
			if err != nil {
				t.Fatal(err)
			}
			keys, err := sidecar.NewStorageMigrateKeys(sidecartest.NewFakeStore().Root(), api, nil)
			if err != nil {
				t.Fatal(err)
			}
			if atCutover {
				if err := keys.Form(source.ctx, migrationId, source.repoId); err != nil {
					t.Fatalf("form before the source advances: %v", err)
				}
			}
			newGroup, err := reformer.client.ReformGroup(source.ctx, &sidecar.GkmReformArgs{RepoId: source.repoId})
			if err != nil {
				t.Fatal(err)
			}
			if groupId, _, generation, err := mover.client.TestPins(source.repoId); err != nil || groupId != source.groupId ||
				generation != source.store.newestGeneration(source.groupId) || source.store.newestGeneration(newGroup) <= generation {
				t.Fatalf("fixture needs the retained old ladder and a more recent source group: %s gen/%d, %v", groupId, generation, err)
			}
			if atCutover {
				err = keys.PrepareDeliveries(source.ctx, migrationId, source.repoId)
			} else {
				err = keys.Form(source.ctx, migrationId, source.repoId)
			}
			if !errors.Is(err, sidecar.ErrGkmReformRefused) || frozen {
				t.Fatalf("carrying the old group: %v, fence still held: %t", err, frozen)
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
	if groupId, _, generation, err := d.client.TestPins(world.repoId); err != nil || groupId != newGroupId || generation != 2 {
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
	if _, _, generation, err := b.client.TestPins(world.repoId); err != nil || generation != 4 {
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
