//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestGkmMovedLadderRequiresDestinationOwnerAndExactSourceBytes(t *testing.T) {
	source := newGkmCommitWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(source.gen1.generation.Signed)
	if err != nil {
		t.Fatal(err)
	}
	fold := sidecar.NewGkmMovedLadderFold(source.repoId)
	if err := fold.Add(raw); err != nil {
		t.Fatal(err)
	}
	destination := newGkmWorld(t, protocol.RepoKind_REPO_KIND_VAULT)
	destination.repoId = source.repoId
	destination.repo.RepoId = source.repoId.Bytes()
	destination.repo.OwnerMemberId = destination.memberId.Bytes()
	owner, other := destination.admit("destination owner"), destination.admit("different member")
	otherMemberId := sidecar.NewId()
	destination.members = append(destination.members, &bridge.MemberRow{MemberId: otherMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_ADMIN})
	other.row.MemberId = otherMemberId.Bytes()
	destination.repo.ConsentedSidecarIds = [][]byte{owner.id.Bytes()}
	destination.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: other.id.Bytes(), At: 1}}
	view := destination.state()
	move := &sidecar.GkmMovedLadder{
		MigrationId: sidecar.NewId(), SourceGenesis: sha256.Sum256([]byte("source log")),
		Digest: fold.Digest(), Cause: sidecar.GkmCauseRemove,
	}
	newGroup := sidecar.NewId()
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: source.repoId.Bytes(), GroupId: newGroup.Bytes(), PreviousGroupId: source.groupId.Bytes(),
		Generation: 1, Auth: view.Pin(), Moved: move.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(device *gkmWorldDevice) []byte {
		t.Helper()
		witness, err := device.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(witness)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	if _, _, err := sidecar.GkmVerifyMovedGroupForm(view, source.repoId, sign(other)); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a moved vault form by another member's admin: %v", err)
	}
	form, carried, err := sidecar.GkmVerifyMovedGroupForm(view, source.repoId, sign(owner))
	if err != nil || carried.Digest != move.Digest || form.GetGeneration() != 1 {
		t.Fatalf("the destination owner's moved form: %v", err)
	}
	// a device that joined at a later base retains no state at the form's pin: the signer's right of today is asked
	joined := &gkmPrunedView{GkmAuthView: destination.state(), before: view.Pin().GetVersion()}
	if _, _, err := sidecar.GkmVerifyMovedGroupForm(joined, source.repoId, sign(owner)); err != nil {
		t.Fatalf("the owner's moved form past what is retained: %v", err)
	}
	if _, _, err := sidecar.GkmVerifyMovedGroupForm(joined, source.repoId, sign(other)); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a moved form by another member's admin past what is retained: %v", err)
	}
	facts := &sidecar.GkmGroupFormFacts{GroupId: newGroup, PreviousGroupId: source.groupId, Generation: 1, Moved: carried}
	if _, err := sidecar.GkmVerifyMovedGeneration(source.repoId, facts, 1, func(uint64) ([]byte, error) { return raw, nil }); err != nil {
		t.Fatalf("the source-only signer's exact carried generation: %v", err)
	}
	tampered := proto.Clone(source.gen1.generation.Signed).(*bridge.Signed)
	tampered.Signature[0] ^= 1
	otherBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.GkmVerifyMovedGeneration(source.repoId, facts, 1, func(uint64) ([]byte, error) { return otherBytes, nil }); !errors.Is(err, sidecar.ErrGkmAuthentication) {
		t.Fatalf("a carried generation with different signed bytes: %v", err)
	}
}

// A state that retains none at or before a position.
type gkmPrunedView struct {
	sidecar.GkmAuthView
	before uint64
}

func (self *gkmPrunedView) At(pin *bridge.AuthPin) (sidecar.GkmAuthView, error) {
	if pin.GetVersion() <= self.before {
		return nil, sidecar.ErrGkmAuthNotRetained
	}
	return self.GkmAuthView.At(pin)
}

// An independent destination writer takes its first carried key over an authenticated LATE delivery and
// rotates at the destination pin without a migration mark in its keychain.
func TestGkmMovedFirstWriterRotatesWithTheDriverOffline(t *testing.T) {
	destination := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer := destination.flows[destination.a], destination.flows[destination.b]
	writer.mls = nil
	writer.restart()
	destView := destination.stateFor()
	repoId, groupId := destination.repoId, destination.groupId

	carried, _ := stageMovedGkmGroup(t, destination, destView, driver, false, writer)
	driver.stateless = true

	key, err := writer.client.EnsureWritable(destination.ctx, repoId)
	if err != nil || key == nil || key.Generation() != 2 || key.GroupId() != groupId {
		t.Fatalf("the destination writer's first key: %v %v", key, err)
	}
	rotation := destination.storedGeneration(destView, 2)
	if rotation.SignerId != writer.id || sidecar.GkmCause(rotation.Rotate.GetCause()) != sidecar.GkmCauseRemove ||
		!proto.Equal(rotation.Rotate.GetAuth(), destView.Pin()) ||
		!bytes.Equal(rotation.Rotate.GetParentCommitment(), carried.key.Commitment()) {
		t.Fatalf("the first destination rotation: %v", rotation.Rotate)
	}
	if len(writer.alarms) != 0 || destination.store.callCount("MovedLadderPage") < 3 || destination.store.callCount("Generations") != 0 {
		t.Fatalf("the independent writer did not verify the carried ladder: %v", writer.alarms)
	}
	key, err = writer.client.EnsureWritable(destination.ctx, repoId)
	if err != nil || key == nil || key.Generation() != 2 || destination.store.callCount("ClaimGeneration") != 1 {
		t.Fatalf("a second write changed the first rotation: %v %v", key, err)
	}
}

// A device that joins after a move, before anybody wrote to the repo, gets its keys from any writer that is there: the carried
// generation covers no holder of this log, so the writer's next pass rotates past it, and the new device opens both.
func TestGkmMovedKeysReachADeviceThatJoinsAfterTheMove(t *testing.T) {
	destination := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer := destination.flows[destination.a], destination.flows[destination.b]
	writer.mls = nil
	writer.restart()
	destView := destination.stateFor()
	repoId := destination.repoId
	carried, _ := stageMovedGkmGroup(t, destination, destView, driver, false, writer)
	driver.stateless = true
	if err := writer.client.SyncRepo(destination.ctx, repoId); err != nil {
		t.Fatalf("the writer's sync: %v", err)
	}

	joined := destination.flow(destination.admit("joined"))
	joined.mls = nil
	joined.restart()
	destination.grant(false, joined.gkmWorldDevice)
	destination.stateFor()
	pending, _, err := writer.client.KeyDeliveryPending(destination.ctx, repoId)
	if err != nil || !pending {
		t.Fatalf("nothing is pending for the new device: %t %v", pending, err)
	}
	if err := writer.client.RunPending(destination.ctx, repoId); err != nil {
		t.Fatalf("the writer's pass: %v", err)
	}
	if err := joined.client.SyncRepo(destination.ctx, repoId); err != nil {
		t.Fatalf("the new device's sync: %v", err)
	}
	for generation := uint64(1); generation <= 2; generation += 1 {
		key, err := joined.client.RepoKey(destination.ctx, repoId, generation)
		if err != nil || key == nil || key.Generation() != generation {
			t.Fatalf("the new device's key of generation %d: %v", generation, err)
		}
		if generation == 1 && !bytes.Equal(key.Commitment(), carried.key.Commitment()) {
			t.Fatal("the new device opened another key than the one that was carried")
		}
	}
	if len(joined.alarms) != 0 || len(writer.alarms) != 0 {
		t.Fatalf("alarms: %v %v", joined.alarms, writer.alarms)
	}
}

// Names what stageMovedGkmGroup carried in the destination's merge entry, as the move's device filed it, and appends it.
func (self *gkmFlowWorld) enterMovedGkmGroup(driver *gkmFlowDevice, migrationId sidecar.Id) *sidecar.ConfigHostedMerge {
	self.t.Helper()
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(self.store.repoForms[self.repoId][0])
	if err != nil {
		self.t.Fatal(err)
	}
	self.merges = []sidecar.ConfigHostedMerge{{
		SourceGenesisSha256: sha256.Sum256([]byte(gkmMovedSourceGenesis)), SidecarId: driver.id, MigrationId: migrationId, At: self.nextPosition(),
		Repos: []sidecar.ConfigHostedMergeRepo{{RepoId: self.repoId, GroupFormSha256: sha256.Sum256(signed)}},
	}}
	self.stateFor()
	return &self.merges[0]
}

// The keys that a device brought in outlive it: once it was removed and the log dropped every pin of its move, a writer that
// was offline the whole time takes them, rotates past them, and gives them to a device that joins a year later (decision
// 1439).
func TestGkmMovedKeysOutliveTheDeviceThatBroughtThem(t *testing.T) {
	destination := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer := destination.flows[destination.a], destination.flows[destination.b]
	writer.mls = nil
	writer.restart()
	destView := destination.stateFor()
	repoId := destination.repoId
	carried, migrationId := stageMovedGkmGroup(t, destination, destView, driver, false, writer)
	destination.enterMovedGkmGroup(driver, migrationId)
	driver.stateless = true
	destination.revoke(driver.gkmWorldDevice)
	destination.log.Retain(destination.stateFor().Pin().GetVersion())

	writer.restart()
	if key, err := writer.client.EnsureWritable(destination.ctx, repoId); err != nil || key == nil || key.Generation() != 2 {
		t.Fatalf("the writer that was offline: %v %v", key, err)
	}
	joined := destination.flow(destination.admit("joined"))
	joined.mls = nil
	joined.restart()
	destination.grant(false, joined.gkmWorldDevice)
	destination.log.Retain(destination.stateFor().Pin().GetVersion())
	// the pass that the hint about the new device starts: generation 2 stands since before it joined, so there is nothing to
	// rotate, and the sync before the pending work hands it on
	if pending, _, err := writer.client.KeyDeliveryPending(destination.ctx, repoId); err != nil || !pending {
		t.Fatalf("nothing is pending for the new device: %t %v", pending, err)
	}
	if err := writer.client.SyncRepo(destination.ctx, repoId); err != nil {
		t.Fatalf("the writer's sync: %v", err)
	}
	if err := writer.client.RunPending(destination.ctx, repoId); err != nil {
		t.Fatalf("the writer's pending work: %v", err)
	}
	if err := joined.client.SyncRepo(destination.ctx, repoId); err != nil {
		t.Fatalf("the new device's sync: %v", err)
	}
	for _, device := range []*gkmFlowDevice{writer, joined} {
		for generation := uint64(1); generation <= 2; generation += 1 {
			key, err := device.client.RepoKey(destination.ctx, repoId, generation)
			if err != nil || key == nil || key.Generation() != generation || generation == 1 && !bytes.Equal(key.Commitment(), carried.key.Commitment()) {
				t.Fatalf("%s's key of generation %d: %v", device.label, generation, err)
			}
		}
		if len(device.alarms) != 0 {
			t.Fatalf("%s's alarms: %v", device.label, device.alarms)
		}
	}
}

// A person who has nothing left but the 12 words opens what a device brought in that is gone since.
func TestGkmMovedRecoveryOutlivesTheDeviceThatBroughtTheKeys(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer, recovering := world.flows[world.a], world.flows[world.b], world.flows[world.x]
	driver.recoveryKeyAt = func(state sidecar.GkmAuthView, memberId sidecar.Id) (*sidecar.GkmRecoveryKey, error) {
		return world.recoveryKeys[memberId], nil
	}
	for _, device := range []*gkmFlowDevice{driver, writer, recovering} {
		device.mls = nil
		device.restart()
	}
	memberId := sidecar.NewId()
	member := &bridge.MemberRow{MemberId: memberId.Bytes()}
	world.members = append(world.members, member)
	recovering.row.MemberId = memberId.Bytes()
	binding, public := bindGkmMovedRecoveryMember(t, world, recovering, member, "the 12 words")
	world.recoveryKeys[memberId] = public
	destView := world.stateFor()
	source := newGkmMovedSource(t, world)
	source.admitAlso(driver.gkmWorldDevice)
	carried, migrationId := stageMovedGkmGroupFrom(t, source, world, destView, driver, true, driver, writer)
	if err := driver.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the driver takes its carried generation: %v", err)
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("the moved recovery wrap: %v %v", result, err)
	}
	entry := world.enterMovedGkmGroup(driver, migrationId)
	world.revoke(driver.gkmWorldDevice)
	world.log.Retain(world.stateFor().Pin().GetVersion())
	recover := func() error {
		recovering.secrets = newGkmFakeSecrets()
		recovering.restart()
		args := &sidecar.GkmRecoverArgs{Binding: binding, ConfigRepoId: world.repoId, Anchor: func(ctx context.Context, key *sidecar.EvsRepoKey) error {
			if key.Generation() != 1 || !bytes.Equal(key.Commitment(), carried.key.Commitment()) {
				t.Errorf("recovery opened generation %d", key.Generation())
			}
			return nil
		}}
		if err := recovering.client.AnchorRecovery(world.ctx, args); err != nil {
			return err
		}
		progress, err := recovering.client.RunRecovery(world.ctx, args)
		if err == nil && (len(progress) != 1 || progress[0].Generation != 1) {
			t.Errorf("recovery's progress: %+v", progress)
		}
		return err
	}
	if err := recover(); err != nil {
		t.Fatalf("recovery after the device is gone: %v", err)
	}
	entry.Repos = nil
	world.log.Retain(world.stateFor().Pin().GetVersion())
	if err := recover(); err == nil {
		t.Fatal("recovery took keys that no entry names")
	}
}

func TestGkmMovedRecoveryOpensAcrossTheFirstRotationAndRebind(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	driver, writer, recovering := world.flows[world.a], world.flows[world.b], world.flows[world.x]
	var lookupErr error
	driver.recoveryKeyAt = func(state sidecar.GkmAuthView, memberId sidecar.Id) (*sidecar.GkmRecoveryKey, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		key := world.recoveryKeys[memberId]
		if key == nil || !bytes.Equal(key.BindingKeySha256, state.Member(memberId).GetRecoveryKeySha256()) {
			return nil, fmt.Errorf("%w: no verified statement of the current recovery binding", sidecar.ErrGkmKeyMissing)
		}
		return key, nil
	}
	for _, device := range []*gkmFlowDevice{driver, writer, recovering} {
		device.mls = nil
		device.restart()
	}
	memberId := sidecar.NewId()
	member := &bridge.MemberRow{MemberId: memberId.Bytes()}
	world.members = append(world.members, member)
	recovering.row.MemberId = memberId.Bytes()
	binding, public := bindGkmMovedRecoveryMember(t, world, recovering, member, "before rotation")
	world.recoveryKeys[memberId] = public
	destView := world.stateFor()
	source := newGkmMovedSource(t, world)
	source.admitAlso(driver.gkmWorldDevice)
	carried, _ := stageMovedGkmGroupFrom(t, source, world, destView, driver, true, driver, writer)
	if err := driver.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the driver takes its carried generation: %v", err)
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("the destination's first moved recovery wrap: %v %v", result, err)
	}
	floorSecrets := newGkmFakeSecrets()
	for name, value := range driver.secrets.nameValues {
		floorSecrets.nameValues[name] = bytes.Clone(value)
	}
	recover := func(binding *sidecar.GkmRecoveryBinding, want *sidecar.EvsRepoKey, pinned *gkmWorldGeneration) {
		t.Helper()
		recovering.secrets = newGkmFakeSecrets()
		recovering.restart()
		recovering.sourceAuth = nil
		if pinned != nil {
			// it was in the source's log too, and holds a key of the ladder that the driver carried from there
			recovering.sourceAuth = func([]byte) sidecar.GkmAuthView { return source.log.Tip() }
			if err := recovering.client.TestHoldGeneration(world.repoId, world.groupId, pinned.generation, pinned.key); err != nil {
				t.Fatal(err)
			}
		}
		args := &sidecar.GkmRecoverArgs{
			Binding: binding, ConfigRepoId: world.repoId,
			Anchor: func(ctx context.Context, key *sidecar.EvsRepoKey) error {
				if key.Generation() != want.Generation() || !bytes.Equal(key.Commitment(), want.Commitment()) {
					t.Fatalf("recovery opened gen/%d instead of gen/%d", key.Generation(), want.Generation())
				}
				return nil
			},
		}
		if err := recovering.client.AnchorRecovery(world.ctx, args); err != nil {
			t.Fatalf("a fresh device could not anchor on gen/%d: %v", want.Generation(), err)
		}
		progress, err := recovering.client.RunRecovery(world.ctx, args)
		if err != nil || len(progress) != 1 || progress[0].Generation < want.Generation() {
			t.Fatalf("fresh recovery of gen/%d: %+v %v", want.Generation(), progress, err)
		}
	}
	recover(binding, carried.key, nil)
	recover(binding, carried.key, carried)

	refuse := func(label string) {
		t.Helper()
		recovering.secrets = newGkmFakeSecrets()
		recovering.restart()
		err := recovering.client.AnchorRecovery(world.ctx, &sidecar.GkmRecoverArgs{
			Binding: binding, ConfigRepoId: world.repoId,
			Anchor: func(context.Context, *sidecar.EvsRepoKey) error {
				t.Fatalf("%s reached the anchor", label)
				return nil
			},
		})
		if !errors.Is(err, sidecar.ErrGkmAuthentication) {
			t.Fatalf("%s: %v", label, err)
		}
	}
	forms := world.store.repoForms[world.repoId]
	originalForm := forms[0]
	forms[0] = proto.Clone(originalForm).(*bridge.Signed)
	forms[0].Signature[0] ^= 1
	refuse("a form with a different signature")
	forms[0] = originalForm
	generations := world.store.groupGenerations[world.groupId]
	originalGeneration := generations[0]
	generations[0] = proto.Clone(originalGeneration).(*bridge.Signed)
	generations[0].Signature[0] ^= 1
	refuse("a carried generation with different bytes")
	generations[0] = originalGeneration

	driver.stateless = true
	rotated, err := writer.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil || rotated == nil || rotated.Generation() != 2 {
		t.Fatalf("an independent first rotation: %v %v", rotated, err)
	}
	recover(binding, rotated, nil)
	driver.stateless = false
	if err := driver.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the driver catches up past the carried generation: %v", err)
	}
	if _, _, generation, err := driver.client.TestPins(world.repoId); err != nil || generation != rotated.Generation() {
		t.Fatalf("the driver's held tip should include the rotation: %d %v", generation, err)
	}

	newBinding, newPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, "after rotation")
	delete(world.recoveryKeys, memberId)
	world.stateFor()
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
		t.Fatalf("the first rotation covered a retired binding: %v %v", result, err)
	}
	world.recoveryKeys[memberId] = newPublic
	lookupErr = fmt.Errorf("%w: the sealed binding's generation", sidecar.ErrConfigSealGenerationMissing)
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
		t.Fatalf("the current binding's sealed body cannot open yet: %v %v", result, err)
	}
	lookupErr = fmt.Errorf("%w: the current binding's sealed body", sidecar.ErrConfigSealInvalid)
	if _, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); !errors.Is(err, sidecar.ErrConfigSealInvalid) {
		t.Fatalf("binding corruption was not surfaced: %v", err)
	}
	lookupErr = nil
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("the destination's rebound member: %v %v", result, err)
	}
	recover(newBinding, carried.key, nil)

	// Leave only the prior binding's later rotation wrap at its wire prefix. A new floor wrap at that prefix
	// would be hidden behind it by the recovery read API.
	for _, path := range world.store.recoveryWrapsOf(binding.KeySha256) {
		if strings.Contains(path, "/00000000000000000001/") {
			delete(world.store.pathRecoveryWraps, path)
		}
	}
	oldPaths := world.store.recoveryWrapsOf(binding.KeySha256)
	if len(oldPaths) != 1 || !strings.Contains(oldPaths[0], "/00000000000000000002/") {
		t.Fatalf("the previous binding must have only its newer wrap: %v", oldPaths)
	}
	higherCiphertext := bytes.Clone(world.store.pathRecoveryWraps[oldPaths[0]])
	driver.secrets = floorSecrets
	driver.restart()
	for _, test := range []struct {
		label     string
		sameBytes int
	}{
		{label: "same digest, different X-Wing key", sameBytes: sha256.Size},
		{label: "different digest, same prefix", sameBytes: 8},
	} {
		shadowed, shadowedPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, test.label)
		copy(shadowed.KeySha256[:test.sameBytes], binding.KeySha256[:test.sameBytes])
		world.recoveryKeys[memberId] = shadowedPublic
		state := world.stateFor()
		newest := world.storedGeneration(state, 2)
		if _, err := sidecar.OpenGkmRecoveryWrap(higherCiphertext, newest, &sidecar.GkmRecoveryArgs{
			MemberId: memberId, GroupId: world.groupId, BindingKeySha256: shadowed.KeySha256,
		}, shadowed.PrivateKey); !errors.Is(err, sidecar.ErrGkmAuthentication) {
			t.Fatalf("%s: the higher wrap must be unusable: %v", test.label, err)
		}
		uploads := world.store.callCount("UploadMovedRecoveryWraps")
		if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits ||
			world.store.callCount("UploadMovedRecoveryWraps") != uploads {
			t.Fatalf("%s: a higher wrap shadows the carried floor: %v %v", test.label, result, err)
		}
	}

	// The binding filed again, as by a recovery with the words it was made of, shadows the floor only until the group
	// turns: that generation's wrap is sealed to it, and its ladder opens the floor.
	member.Bindings = member.Bindings[1:]
	again, againPublic := bindGkmMovedRecoveryMember(t, world, recovering, member, "filed again")
	copy(again.KeySha256, binding.KeySha256)
	world.recoveryKeys[memberId] = againPublic
	world.stateFor()
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
		t.Fatalf("a binding filed again after the rotation: %v %v", result, err)
	}
	turned, err := writer.client.RotateRepo(world.ctx, world.repoId)
	if err != nil || turned == nil || turned.Generation() != 3 {
		t.Fatalf("a rotation at the binding: %v %v", turned, err)
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
		t.Fatalf("before the driver has the rotation: %v %v", result, err)
	}
	if err := driver.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("after a rotation at the binding: %v %v", result, err)
	}
	recover(again, turned, nil)

	// The driver has each key by a wrap of its own, so it opens a rotation whose link, or the link of one before it, leads
	// nowhere. A recovery has the links alone, and doesn't.
	for _, generation := range []uint64{3, 2} {
		restore, err := driver.client.TestBreakGenLink(world.repoId, generation)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
			t.Fatalf("generation %d with a link that opens nothing: %v %v", generation, result, err)
		}
		if err := restore(); err != nil {
			t.Fatal(err)
		}
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationDelivered {
		t.Fatalf("with its links whole again: %v %v", result, err)
	}

	// one that the driver found not to chain on the floor opens nothing for a recovery either
	if err := driver.client.TestPoisonGeneration(world.repoId, turned.Generation()); err != nil {
		t.Fatal(err)
	}
	if result, err := driver.client.RecoveryWrapMigration(world.ctx, world.repoId, memberId); err != nil || result != sidecar.GkmMigrationWaits {
		t.Fatalf("a poisoned rotation at the binding: %v %v", result, err)
	}
}

func bindGkmMovedRecoveryMember(t *testing.T, world *gkmFlowWorld, device *gkmFlowDevice, member *bridge.MemberRow, label string) (*sidecar.GkmRecoveryBinding, *sidecar.GkmRecoveryKey) {
	t.Helper()
	privateKey, digest := gkmTestRecoveryKey(t, label)
	member.RecoveryKeySha256 = digest
	member.Bindings = append([]*bridge.RecoveryBindingRow{{KeySha256: digest, Signer: device.id.Bytes(), At: world.nextPosition()}}, member.Bindings...)
	device.row.AdmissionSigners = [][]byte{digest}
	return &sidecar.GkmRecoveryBinding{MemberId: sidecar.Id(member.GetMemberId()), PrivateKey: privateKey, KeySha256: digest},
		&sidecar.GkmRecoveryKey{XwingPublicKey: privateKey.PublicKey().Bytes(), BindingKeySha256: digest}
}

// Installs a cross-log carry from a signer and auth pin unknown to the destination.
func stageMovedGkmGroup(t *testing.T, destination *gkmFlowWorld, destView sidecar.GkmAuthView, driver *gkmFlowDevice, destinationNamed bool, recipients ...*gkmFlowDevice) (*gkmWorldGeneration, sidecar.Id) {
	t.Helper()
	return stageMovedGkmGroupFrom(t, newGkmMovedSource(t, destination), destination, destView, driver, destinationNamed, recipients...)
}

// A world of another log that holds destination's repo, at no state yet.
func newGkmMovedSource(t *testing.T, destination *gkmFlowWorld) *gkmWorld {
	t.Helper()
	source := newGkmWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	source.log = sidecartest.NewFakeGkmAuthLogOf(gkmMovedSourceGenesis)
	source.repoId, source.repo.RepoId = destination.repoId, destination.repoId.Bytes()
	return source
}

const gkmMovedSourceGenesis = "first writer's source Genesis"

// stageMovedGkmGroup from a source the test made.
func stageMovedGkmGroupFrom(t *testing.T, source *gkmWorld, destination *gkmFlowWorld, destView sidecar.GkmAuthView, driver *gkmFlowDevice, destinationNamed bool, recipients ...*gkmFlowDevice) (*gkmWorldGeneration, sidecar.Id) {
	t.Helper()
	repoId, groupId := destination.repoId, destination.groupId
	previousGroupId := source.groupId
	if destinationNamed {
		// The source can itself have carried earlier groups. Give one earlier source generation the destination id.
		source.groupId = groupId
	}
	sourceWriter := source.admit("source-only writer")
	source.grant(true, sourceWriter)
	sourceView := source.state()
	for sourceView.Pin().GetVersion() <= destView.Pin().GetVersion() {
		sourceView = source.state()
	}
	if len(destView.IdentityKey(sourceWriter.id)) != 0 {
		t.Fatal("the carried generation's signer belongs to the destination")
	}
	carried := source.generation(sourceView, sourceWriter, nil, sidecar.GkmCauseRequest, nil)
	signedGeneration, err := proto.MarshalOptions{Deterministic: true}.Marshal(carried.signed)
	if err != nil {
		t.Fatal(err)
	}
	fold := sidecar.NewGkmMovedLadderFold(repoId)
	if err := fold.Add(signedGeneration); err != nil {
		t.Fatal(err)
	}
	move := &sidecar.GkmMovedLadder{
		MigrationId: sidecar.NewId(), SourceGenesis: sha256.Sum256([]byte(gkmMovedSourceGenesis)),
		Digest: fold.Digest(), Cause: sidecar.GkmCauseRemove,
	}
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: previousGroupId.Bytes(),
		Generation: 1, Auth: destView.Pin(), Moved: move.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	form, err := driver.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	destination.store.groupOwnerRepoIds[groupId] = repoId
	destination.store.repoForms[repoId] = []*bridge.Signed{form}
	destination.store.groupGenerations[groupId] = []*bridge.Signed{carried.signed}

	for _, recipient := range recipients {
		recipientKey := recipient.readerPrivateKeys[string(recipient.readerKeySha256)].PublicKey()
		delivery, err := sidecar.SealGkmDelivery(carried.key, &sidecar.GkmDeliveryArgs{
			GroupId: groupId, Type: sidecar.GkmWrapTypeReader, Recipient: recipient.id.Bytes(),
			RecipientPublicKey: recipientKey.Bytes(), Kind: sidecar.GkmDeliveryLate, Auth: destView.Pin(), Time: destination.now,
		})
		if err != nil {
			t.Fatal(err)
		}
		wrap, err := sidecar.SignGkmDelivery(delivery, sidecar.GkmWrapTypeReader, driver.signer.Sign)
		if err != nil {
			t.Fatal(err)
		}
		signedWrap, err := proto.Marshal(wrap)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := driver.api.UploadWraps(destination.ctx, repoId, groupId, 1, carried.key.Commitment(),
			&protocol.GkmWrapBatch{Deliveries: [][]byte{signedWrap}})
		if err != nil || len(reply.GetResults()) != 1 || reply.GetResults()[0].GetStatus() != http.StatusCreated {
			t.Fatalf("stage the destination LATE delivery: %v %v", reply, err)
		}
	}
	return carried, move.MigrationId
}
