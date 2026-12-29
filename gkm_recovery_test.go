//go:build !sidecar_http

// Recovery on the fake gkm (KEYS-M2-24; §22.7's recovery rows): a code-only device reading only its wraps before
// admission, a forged recovery wrap stopping at the anchor with head_alarm, the newest generation and its ladder opened
// with no other device online, the first generation after a recovery leaving the lost device out, and a rebind killed
// between its steps. FS-20 and FS-22 run in KEYS-M2-27 and KEYS-M2-28.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ sidecar.GkmRecoveryApi = (*gkmFakeApi)(nil)

// The member's recovery wraps of generations gkm holds, under their claims' commitments.
func (self *gkmFakeApi) RecoveryWraps(ctx context.Context, memberId sidecar.Id, recoveryScope bool) (*protocol.GkmRecoveryWrapsReply, error) {
	reply := &protocol.GkmRecoveryWrapsReply{}
	route := "RecoveryWraps"
	if recoveryScope {
		route = "RecoveryWraps:recovery"
	}
	err := self.call(route, func() error {
		store := self.store
		prefix := "gkm/recovery/" + hex.EncodeToString(memberId.Bytes()) + "/"
		paths := []string{}
		for path := range store.pathRecoveryWraps {
			if strings.HasPrefix(path, prefix) {
				paths = append(paths, path)
			}
		}
		slices.Sort(paths)
		for _, path := range paths {
			parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
			if len(parts) != 4 {
				continue
			}
			groupIdBytes, _ := hex.DecodeString(parts[0])
			generation, _ := strconv.ParseUint(parts[1], 10, 64)
			commitmentPrefix, _ := hex.DecodeString(parts[2])
			bindingPrefix, _ := hex.DecodeString(parts[3])
			generations := store.groupGenerations[sidecar.Id(groupIdBytes)]
			if generation == 0 || uint64(len(generations)) < generation {
				continue
			}
			rotate := &protocol.GenRotate{}
			if err := proto.Unmarshal(generations[generation-1].GetBody(), rotate); err != nil || !bytes.HasPrefix(rotate.GetCommitment(), commitmentPrefix) {
				// a staged wrap of a lost claim is passed over
				continue
			}
			reply.Wraps = append(reply.Wraps, &protocol.GkmRecoveryWrap{
				GroupId: groupIdBytes, Generation: generation, CommitmentPrefix: commitmentPrefix, BindingPrefix: bindingPrefix,
				Ciphertext: bytes.Clone(store.pathRecoveryWraps[path]),
			})
		}
		return nil
	})
	return reply, err
}

// One re-wrap after a rebind: of the group's newest generation only, If-None-Match.
func (self *gkmFakeApi) UploadRecoveryWrap(ctx context.Context, repoId sidecar.Id, memberId sidecar.Id, wrap *protocol.GkmRecoveryWrap) error {
	return self.call("UploadRecoveryWrap", func() error {
		store := self.store
		groupId := sidecar.Id(wrap.GetGroupId())
		if uint64(len(store.groupGenerations[groupId])) != wrap.GetGeneration() {
			return gkmFakeRefusal(http.StatusConflict, nil)
		}
		path := fmt.Sprintf("gkm/recovery/%s/%s/%020d/%s/%s", hex.EncodeToString(memberId.Bytes()), hex.EncodeToString(groupId.Bytes()),
			wrap.GetGeneration(), hex.EncodeToString(wrap.GetCommitmentPrefix()), hex.EncodeToString(wrap.GetBindingPrefix()))
		if held, ok := store.pathRecoveryWraps[path]; ok && !bytes.Equal(held, wrap.GetCiphertext()) {
			return gkmFakeRefusal(http.StatusPreconditionFailed, nil)
		}
		store.pathRecoveryWraps[path] = bytes.Clone(wrap.GetCiphertext())
		return nil
	})
}

// Deletes every wrap of the member whose b8 names the binding.
func (self *gkmFakeApi) DeleteRecoveryWraps(ctx context.Context, memberId sidecar.Id, bindingPrefix []byte) error {
	return self.call("DeleteRecoveryWraps", func() error {
		store := self.store
		prefix := "gkm/recovery/" + hex.EncodeToString(memberId.Bytes()) + "/"
		for path := range store.pathRecoveryWraps {
			if strings.HasPrefix(path, prefix) && strings.HasSuffix(path, "/"+hex.EncodeToString(bindingPrefix)) {
				delete(store.pathRecoveryWraps, path)
			}
		}
		return nil
	})
}

// The recovery wrap paths the store holds whose b8 names a binding, sorted.
func (self *gkmFakeStore) recoveryWrapsOf(bindingKeySha256 []byte) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []string{}
	for path := range self.pathRecoveryWraps {
		if strings.HasSuffix(path, "/"+hex.EncodeToString(bindingKeySha256[:8])) {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return paths
}

// The routes one device called, in order.
func (self *gkmFakeStore) callsOf(label string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	routes := []string{}
	for _, call := range self.calls {
		if route, ok := strings.CutPrefix(call, label+":"); ok {
			routes = append(routes, route)
		}
	}
	return routes
}

// A recovery key for a test, with its binding's digest.
func gkmTestRecoveryKey(t *testing.T, label string) (hpke.PrivateKey, []byte) {
	t.Helper()
	seed := sha256.Sum256([]byte("seed of " + label))
	privateKey, err := sidecar.LoadGkmDelegationKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	keySha256 := sha256.Sum256([]byte("the Ed25519 key of " + label))
	return privateKey, keySha256[:]
}

// The flow world with a second member, n, who lost its only device, x, and holds a recovery binding: generation 2,
// which a rotated to, carries n's RecoveryWrap. r is the device n's recovery key admits, a writer of the repo, not yet
// in any state.
type gkmRecoveryWorld struct {
	*gkmFlowWorld
	lostMemberId sidecar.Id
	binding      *sidecar.GkmRecoveryBinding
	r            *gkmFlowDevice
	// what the anchor check was given, in order
	anchored []*sidecar.EvsRepoKey
	// the anchor check's answer; nil passes a key whose commitment is the stored generation's
	anchorErr error
}

func newGkmRecoveryWorld(t *testing.T, kind protocol.RepoKind) *gkmRecoveryWorld {
	world := &gkmRecoveryWorld{gkmFlowWorld: newGkmEngineWorld(t, kind), lostMemberId: sidecar.NewId()}
	privateKey, keySha256 := gkmTestRecoveryKey(t, "n")
	world.binding = &sidecar.GkmRecoveryBinding{MemberId: world.lostMemberId, PrivateKey: privateKey, KeySha256: keySha256}
	member := &bridge.MemberRow{
		MemberId: world.lostMemberId.Bytes(), RecoveryKeySha256: keySha256,
		Bindings: []*bridge.RecoveryBindingRow{{KeySha256: keySha256, Signer: world.x.id.Bytes(), At: 1}},
	}
	world.recoveryKeys[world.lostMemberId] = &sidecar.GkmRecoveryKey{XwingPublicKey: privateKey.PublicKey().Bytes(), BindingKeySha256: keySha256}
	world.members = append(world.members, member)
	world.x.row.MemberId = world.lostMemberId.Bytes()
	world.stateFor()
	if key, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the rotation that wraps to n's recovery key: %v", err)
	}
	r := world.admit("r")
	r.row.MemberId = world.lostMemberId.Bytes()
	r.row.AdmissionSigners = [][]byte{keySha256}
	world.grant(true, r)
	world.r = world.flow(r)
	return world
}

// What CORE-M2-06's anchor check stands in for here: the key must be the one gkm's stored generation commits to.
func (self *gkmRecoveryWorld) args() *sidecar.GkmRecoverArgs {
	return &sidecar.GkmRecoverArgs{
		Binding: self.binding, ConfigRepoId: self.repoId,
		Anchor: func(ctx context.Context, key *sidecar.EvsRepoKey) error {
			self.anchored = append(self.anchored, key)
			return self.anchorErr
		},
	}
}

// The progress RunRecovery reports for the world's repo.
func (self *gkmRecoveryWorld) run() *sidecar.GkmRecoveryRepo {
	self.t.Helper()
	progress, err := self.r.client.RunRecovery(self.ctx, self.args())
	if err != nil {
		self.t.Fatalf("a recovery pass: %v", err)
	}
	for _, repo := range progress {
		if repo.RepoId == self.repoId {
			return repo
		}
	}
	self.t.Fatalf("a recovery pass reports nothing of the repo")
	return nil
}

// §22.7: until it is admitted a code-only device reads only its member's recovery wraps, under
// recovery:<member_id>, keeps the newest of its binding per group, and runs nothing else: no anchor and no pass.
func TestACodeOnlyDeviceReadsOnlyItsWrapsBeforeAdmission(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	r := world.r
	// a wrap of another binding of the member is not kept
	_, otherKeySha256 := gkmTestRecoveryKey(t, "another binding")
	for _, path := range world.store.recoveryWrapsOf(world.binding.KeySha256) {
		otherPath := strings.TrimSuffix(path, hex.EncodeToString(world.binding.KeySha256[:8])) + hex.EncodeToString(otherKeySha256[:8])
		world.store.pathRecoveryWraps[otherPath] = world.store.pathRecoveryWraps[path]
	}
	kept, err := r.client.FetchRecoveryWraps(world.ctx, world.binding, false)
	if err != nil || kept != 1 {
		t.Fatalf("the fetch before admission kept %d wraps: %v", kept, err)
	}
	if err := r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("an anchor before admission: %v", err)
	}
	if _, err := r.client.RunRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmRecoveryNotAnchored) {
		t.Errorf("a recovery pass before the anchor: %v", err)
	}
	if calls := world.store.callsOf("r"); !slices.Equal(calls, []string{"RecoveryWraps:recovery"}) {
		t.Errorf("an unadmitted device called %v", calls)
	}
	if len(world.anchored) != 0 {
		t.Errorf("the anchor check ran before admission")
	}
	if _, _, found, _ := r.client.TestHeldGeneration(world.repoId, 2); found {
		t.Errorf("an unadmitted device holds a generation")
	}
}

func TestGkmRecoveryCreationFormChecksItsOwnSignerAndPin(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	// This device may write now, but it was read-only at generation 1's pin.
	world.p.row.Capabilities = 0
	world.grant(true, world.p)
	view := world.stateFor()
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: world.repoId.Bytes(), GroupId: world.groupId.Bytes(), Generation: 1, Auth: view.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fileForm := func(signer *gkmWorldDevice) {
		t.Helper()
		form, err := signer.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		world.store.repoForms[world.repoId][0] = form
	}
	fileForm(world.x)
	if err := world.r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmReformRefused) || len(world.anchored) != 0 {
		t.Fatalf("a signer without creation authority selected the recovery group: %v", err)
	}
	if proto.Equal(view.Pin(), world.gen1.rotate.GetAuth()) || world.b.id == world.gen1.generation.SignerId {
		t.Fatal("the creation form and first generation need distinct signers and authorization pins")
	}
	fileForm(world.b)
	reply, err := world.r.api.RecoveryWraps(world.ctx, world.lostMemberId, false)
	if err != nil || len(reply.GetWraps()) != 1 || reply.GetWraps()[0].GetGeneration() != 2 {
		t.Fatalf("the fixture needs a valid later generation's wrap: %v %v", reply, err)
	}
	ineligible, err := sidecar.SignGenRotate(world.gen1.rotate, world.p.signer.Sign)
	if err != nil {
		t.Fatal(err)
	}
	generations := world.store.groupGenerations[world.groupId]
	first := generations[0]
	generations[0] = ineligible
	if err := world.r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmAuthentication) || len(world.anchored) != 0 {
		t.Fatalf("a later valid wrap hid the ineligible first-generation signer: %v", err)
	}
	generations[0] = first
	if err := world.r.client.AnchorRecovery(world.ctx, world.args()); err != nil || len(world.anchored) != 1 {
		t.Fatalf("the authorized form and independently signed first generation: %v", err)
	}
}

// The log names a code's binding before its first wrap is written. A device that comes back from a copy of the store taken
// between the two is admitted by the code, and the code opens nothing for it: the copy holds no wrap of the config group.
func TestACopyTakenBeforeTheCodesWrapsDoesNotOpenWithTheCode(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	clear(world.store.pathRecoveryWraps)
	world.stateFor()
	if err := world.r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmKeyMissing) || len(world.anchored) != 0 {
		t.Errorf("the anchor over a store with no wrap: %v", err)
	}
}

// A device that recovers by code and that another device admitted meanwhile: the anchor runs on its member's own wrap as
// for one a recovery key admitted, and from there on it is a device as any other. A recovery pass does nothing for it,
// and the next rotation is wrapped to it as to every reader. Another member's device anchors on no code of this
// member's.
func TestARecoveringDeviceAnotherAdmittedAnchorsAndIsDeliveredTo(t *testing.T) {
	other := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	other.r.row.AdmissionSigners = [][]byte{other.a.id.Bytes()}
	other.r.row.MemberId = other.memberId.Bytes()
	other.stateFor()
	if err := other.r.client.AnchorRecovery(other.ctx, other.args()); !errors.Is(err, sidecar.ErrGkmWait) || len(other.anchored) != 0 {
		t.Fatalf("another member's device: %v", err)
	}

	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	r := world.r
	r.row.AdmissionSigners = [][]byte{world.a.id.Bytes()}
	view := world.stateFor()
	if err := r.client.AnchorRecovery(world.ctx, world.args()); err != nil {
		t.Fatalf("the anchor of a device another admitted: %v", err)
	}
	if len(world.anchored) != 1 || !bytes.Equal(world.anchored[0].Commitment(), world.storedGeneration(view, 2).Rotate.GetCommitment()) {
		t.Fatal("the anchor was not given the config group's newest key")
	}
	progress, err := r.client.RunRecovery(world.ctx, world.args())
	if err != nil || len(progress) != 0 || slices.Contains(world.store.callsOf("r"), "ClaimGeneration") {
		t.Fatalf("the pass: %v %v, calls %v", progress, err, world.store.callsOf("r"))
	}
	if key, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
		t.Fatalf("a's rotation: %v", err)
	}
	if err := r.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the recovered device's sync: %v", err)
	}
	world.requireHeld(view, 3, r.gkmWorldDevice)
}

// A recovered device opens its member's newest wrap once the anchor passed, and the ladder below it, with no other
// device online and nothing written at gkm; it then seals to that generation as any writer does.
func TestARecoveredDeviceHoldsTheNewestGenerationAndItsLadder(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	r := world.r
	if _, err := r.client.FetchRecoveryWraps(world.ctx, world.binding, false); err != nil {
		t.Fatal(err)
	}
	view := world.stateFor()
	if err := r.client.AnchorRecovery(world.ctx, world.args()); err != nil {
		t.Fatalf("the anchor: %v", err)
	}
	gen2 := world.storedGeneration(view, 2)
	if len(world.anchored) != 1 || !bytes.Equal(world.anchored[0].Commitment(), gen2.Rotate.GetCommitment()) || world.anchored[0].Generation() != 2 {
		t.Fatalf("the anchor was not given the config group's RK_2")
	}
	if anchored, err := r.client.RecoveryAnchored(); err != nil || !anchored {
		t.Errorf("the anchor's phase was not kept: %v", err)
	}
	// the anchor passes once: a second call asks nothing
	if err := r.client.AnchorRecovery(world.ctx, world.args()); err != nil || len(world.anchored) != 1 {
		t.Errorf("the anchor ran again: %v", err)
	}
	for range 2 {
		if progress := world.run(); progress.Generation != 2 || progress.Waiting != nil {
			t.Fatalf("the recovery pass: %+v", progress)
		}
	}
	world.requireHeld(view, 2, r.gkmWorldDevice)
	// the ladder opened down to generation 1
	if key, _, found, err := r.client.TestHeldGeneration(world.repoId, 1); err != nil || !found || key == nil {
		t.Errorf("the recovered device holds no generation 1: %v", err)
	}
	if key, err := r.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("the recovered device's write: %v", err)
	}
	for _, route := range []string{"UploadWraps", "UploadRecoveryWraps", "UploadRecoveryWrap", "ClaimGeneration"} {
		if slices.Contains(world.store.callsOf("r"), route) {
			t.Errorf("the recovered device called %s", route)
		}
	}
	for _, device := range world.devices {
		if alarms := world.flows[device].alarms; len(alarms) != 0 {
			t.Errorf("%s alarmed: %+v", device.label, alarms[0])
		}
	}
}

// With the lost device revoked, the recovered device opens the newest generation all the same, and its own pending pass
// then rotates with cause REMOVE, no other device online: the first new generation reaches the lost device by no
// delivery, every other reader by one, and the member's recovery identity by its RecoveryWrap.
func TestTheFirstGenerationAfterARecoveryLeavesTheLostDeviceOut(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	r := world.r
	world.revoke(world.x)
	view := world.stateFor()
	if err := r.client.AnchorRecovery(world.ctx, world.args()); err != nil {
		t.Fatalf("the anchor: %v", err)
	}
	if progress := world.run(); progress.Generation != 2 || progress.Waiting != nil {
		t.Fatalf("the recovery pass over a lost device: %+v", progress)
	}
	if newest := world.store.newestGeneration(world.groupId); newest != 2 {
		t.Fatalf("the recovery pass made generation %d", newest)
	}
	if err := r.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatalf("the recovered device's pending pass: %v", err)
	}
	if newest := world.store.newestGeneration(world.groupId); newest != 3 {
		t.Fatalf("the newest generation is %d", newest)
	}
	gen3 := world.storedGeneration(view, 3)
	if sidecar.GkmCause(gen3.Rotate.GetCause()) != sidecar.GkmCauseRemove || gen3.SignerId != r.id {
		t.Errorf("the rotation past the lost device: cause %d", gen3.Rotate.GetCause())
	}
	if recipients := world.deliveryRecipients(3); !maps.Equal(recipients, map[string]sidecar.GkmDeliveryKind{
		"s:a": sidecar.GkmDeliveryStaged, "s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged,
	}) {
		t.Errorf("generation 3's deliveries: %v", recipients)
	}
	// the lost device, fetching everything, opens nothing of it
	x := world.flows[world.x]
	if err := x.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Logf("the lost device's sync: %v", err)
	}
	if key, _, found, _ := x.client.TestHeldGeneration(world.repoId, 3); found && key != nil {
		t.Errorf("the lost device opened generation 3")
	}
	readers := []*gkmWorldDevice{world.a, world.b, world.c, world.p}
	for _, device := range readers {
		if err := world.flows[device].client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatalf("%s takes the rotation: %v", device.label, err)
		}
	}
	world.requireHeld(view, 3, readers...)
	// the member's recovery identity is kept: generation 3 carries its RecoveryWrap
	if paths := world.store.recoveryWrapPaths(world.groupId, 3); len(paths) != 1 {
		t.Errorf("generation 3 carries %d recovery wraps", len(paths))
	}
}

// §22.7: a forged RecoveryWrap, one a server sealed to the member's public recovery key under a generation a forged
// log admits, fails §7.9's anchor: the device raises head_alarm (fork), keeps nothing of it, and acts no further,
// now or after a restart. An anchor check that could not run stops nothing.
func TestAForgedRecoveryWrapRaisesHeadAlarmAndStops(t *testing.T) {
	world := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	r := world.r
	world.stateFor()
	// a wrap whose bytes do not open stops nothing and anchors nothing
	genuine := map[string][]byte{}
	for path, ciphertext := range world.store.pathRecoveryWraps {
		genuine[path] = ciphertext
		world.store.pathRecoveryWraps[path] = bytes.Repeat([]byte{1}, len(ciphertext))
	}
	if err := r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmAuthentication) || len(world.anchored) != 0 {
		t.Fatalf("a wrap that does not open: %v", err)
	}
	for path, ciphertext := range genuine {
		world.store.pathRecoveryWraps[path] = ciphertext
	}
	// the check could not run: nothing is decided
	world.anchorErr = errors.New("the config head could not be fetched")
	if err := r.client.AnchorRecovery(world.ctx, world.args()); err == nil || errors.Is(err, sidecar.ErrGkmRecoveryStopped) {
		t.Fatalf("an anchor that could not run: %v", err)
	}
	if len(r.alarms) != 0 {
		t.Fatalf("an anchor that could not run alarmed")
	}
	// the head the wrap's key opens does not chain to a genesis this binding signed
	world.anchorErr = fmt.Errorf("%w: the head's genesis is not the one this binding signed", sidecar.ErrGkmRecoveryAnchor)
	if err := r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmRecoveryStopped) || !errors.Is(err, sidecar.ErrGkmRecoveryAnchor) {
		t.Fatalf("a failed anchor: %v", err)
	}
	if len(r.alarms) != 1 || r.alarms[0].Kind != sidecar.GkmAlarmHead || r.alarms[0].Reason != sidecar.GkmRefusalFork || r.alarms[0].Generation != 2 {
		t.Fatalf("a failed anchor's alarm: %+v", r.alarms)
	}
	if _, _, found, _ := r.client.TestHeldGeneration(world.repoId, 2); found {
		t.Errorf("a failed anchor left its generation in the keychain")
	}
	// it acts no further, with a passing check too, and after a restart
	world.anchorErr = nil
	r.restart()
	if err := r.client.AnchorRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmRecoveryStopped) {
		t.Errorf("an anchor after a stop: %v", err)
	}
	if _, err := r.client.RunRecovery(world.ctx, world.args()); !errors.Is(err, sidecar.ErrGkmRecoveryStopped) {
		t.Errorf("a recovery pass after a stop: %v", err)
	}
	if world.store.callCount("ClaimGeneration") != 1 || slices.Contains(world.store.callsOf("r"), "ClaimGeneration") {
		t.Errorf("a stopped recovery rotated")
	}
	// a host with no anchor check recovers nothing
	other := newGkmRecoveryWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	other.stateFor()
	args := other.args()
	args.Anchor = nil
	if err := other.r.client.AnchorRecovery(other.ctx, args); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("an anchor with no check installed: %v", err)
	}
}

// §22.7's kill between rebind steps: a rebind wraps the group's newest generation to the new binding at its own b8,
// deletes the retired binding's wraps only once every new one stands, and then rotates; a kill after a wrap, before
// the delete, or before the claim leaves both bindings' wraps or the new one's alone, never neither, and the resumed
// rebind finishes. A compromise rebind's rotation is cause REMOVE.
func TestARebindSurvivesAKillBetweenItsSteps(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	oldKey, oldKeySha256 := gkmTestRecoveryKey(t, "the first binding")
	newKey, newKeySha256 := gkmTestRecoveryKey(t, "the second binding")
	bind := func(privateKey hpke.PrivateKey, keySha256 []byte) *sidecar.GkmRecoveryKey {
		world.members[0].RecoveryKeySha256 = keySha256
		world.members[0].Bindings = append([]*bridge.RecoveryBindingRow{{KeySha256: keySha256, Signer: world.a.id.Bytes(), At: world.nextPosition()}}, world.members[0].Bindings...)
		recoveryKey := &sidecar.GkmRecoveryKey{XwingPublicKey: privateKey.PublicKey().Bytes(), BindingKeySha256: keySha256}
		world.recoveryKeys[world.memberId] = recoveryKey
		world.stateFor()
		return recoveryKey
	}
	bind(oldKey, oldKeySha256)
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if len(world.store.recoveryWrapsOf(oldKeySha256)) != 1 {
		t.Fatalf("generation 2 carries no wrap to the first binding")
	}
	rebind := &sidecar.GkmRecoveryRebindArgs{MemberId: world.memberId, RetiredKeySha256: oldKeySha256}

	// the new binding has not landed: nothing is written
	rebind.New = &sidecar.GkmRecoveryKey{XwingPublicKey: newKey.PublicKey().Bytes(), BindingKeySha256: newKeySha256}
	if err := a.client.RebindRecovery(world.ctx, rebind); !errors.Is(err, sidecar.ErrGkmWait) || world.store.callCount("UploadRecoveryWrap") != 0 {
		t.Fatalf("a rebind before its statement landed: %v", err)
	}
	bind(newKey, newKeySha256)
	// whether the new code opens what the member's groups hold in the store
	opens := func(step string, want bool) {
		t.Helper()
		if a.client.RecoveryCodeOpens(newKeySha256) != want || a.client.RecoveryCodeOpens(oldKeySha256) {
			t.Errorf("%s the new code opens the groups: %t, the retired one %t", step, a.client.RecoveryCodeOpens(newKeySha256), a.client.RecoveryCodeOpens(oldKeySha256))
		}
	}
	opens("before its wraps", false)

	// a kill just after the new wrap's write: both bindings' wraps stand
	world.store.plant("UploadRecoveryWrap", false)
	if err := a.client.RebindRecovery(world.ctx, rebind); err == nil {
		t.Fatalf("the killed rebind answered")
	}
	if len(world.store.recoveryWrapsOf(oldKeySha256)) != 1 || len(world.store.recoveryWrapsOf(newKeySha256)) != 1 || world.store.callCount("DeleteRecoveryWraps") != 0 {
		t.Fatalf("after a kill past the wrap: %d old, %d new", len(world.store.recoveryWrapsOf(oldKeySha256)), len(world.store.recoveryWrapsOf(newKeySha256)))
	}
	// a kill before the delete: still both
	a.restart()
	world.store.plant("DeleteRecoveryWraps", true)
	if resumed, err := a.client.ResumeRecoveryRebind(world.ctx); !resumed || err == nil {
		t.Fatalf("the rebind killed at its delete: %v", err)
	}
	opens("before the rebind saw every wrap stand", false)
	if len(world.store.recoveryWrapsOf(oldKeySha256)) != 1 || len(world.store.recoveryWrapsOf(newKeySha256)) != 1 {
		t.Fatalf("after a kill at the delete: %d old, %d new", len(world.store.recoveryWrapsOf(oldKeySha256)), len(world.store.recoveryWrapsOf(newKeySha256)))
	}
	// a kill before the rotation's claim: the retired wraps are gone, the new one stands
	a.restart()
	world.store.plantCount("ClaimGeneration", true, 3)
	told := a.recoveryOpensCount
	if resumed, err := a.client.ResumeRecoveryRebind(world.ctx); !resumed || err == nil {
		t.Fatalf("the rebind killed at its claim: %v", err)
	}
	opens("with its wraps, before the rotation,", true)
	if a.recoveryOpensCount == told {
		t.Error("nobody was told that the new code opens the groups now")
	}
	if len(world.store.recoveryWrapsOf(oldKeySha256)) != 0 || len(world.store.recoveryWrapsOf(newKeySha256)) < 1 || world.store.newestGeneration(world.groupId) != 2 {
		t.Fatalf("after a kill at the claim: %d old, %d new, generation %d", len(world.store.recoveryWrapsOf(oldKeySha256)), len(world.store.recoveryWrapsOf(newKeySha256)), world.store.newestGeneration(world.groupId))
	}
	a.restart()
	if resumed, err := a.client.ResumeRecoveryRebind(world.ctx); !resumed || err != nil {
		t.Fatalf("the resumed rebind: %v", err)
	}
	if resumed, err := a.client.ResumeRecoveryRebind(world.ctx); resumed || err != nil {
		t.Errorf("a finished rebind left its record: %v", err)
	}
	opens("after the rebind", true)
	// the delete came after every wrap of the new binding
	calls := world.store.callsOf("a")
	if slices.Index(calls, "DeleteRecoveryWraps") < slices.Index(calls, "UploadRecoveryWrap") {
		t.Errorf("the retired binding's wraps were deleted before the new one's stood: %v", calls)
	}
	tip := world.log.Tip()
	gen3 := world.storedGeneration(tip, 3)
	if sidecar.GkmCause(gen3.Rotate.GetCause()) != sidecar.GkmCauseRequest {
		t.Errorf("a routine rebind's rotation: cause %d", gen3.Rotate.GetCause())
	}
	if paths := world.store.recoveryWrapPaths(world.groupId, 3); len(paths) != 1 || !strings.HasSuffix(paths[0], hex.EncodeToString(newKeySha256[:8])) {
		t.Errorf("generation 3's recovery wraps: %v", paths)
	}
	// the new binding's wrap of generation 2 opens to RK_2 under the new key
	reply, err := a.api.RecoveryWraps(world.ctx, world.memberId, false)
	if err != nil {
		t.Fatal(err)
	}
	opened := false
	for _, wrap := range reply.GetWraps() {
		if wrap.GetGeneration() != 2 {
			continue
		}
		key, err := sidecar.OpenGkmRecoveryWrap(wrap.GetCiphertext(), world.storedGeneration(tip, 2), &sidecar.GkmRecoveryArgs{
			MemberId: world.memberId, GroupId: world.groupId, BindingKeySha256: newKeySha256,
		}, newKey)
		opened = err == nil && key.Generation() == 2
	}
	if !opened {
		t.Errorf("the re-wrap of generation 2 does not open under the new binding")
	}

	// a compromise rebind, which shrinks every repo the member reads (§7.9): the rotation is cause REMOVE
	thirdKey, thirdKeySha256 := gkmTestRecoveryKey(t, "the third binding")
	world.repo.HoldersShrunkAt = world.nextPosition()
	compromise := &sidecar.GkmRecoveryRebindArgs{MemberId: world.memberId, New: bind(thirdKey, thirdKeySha256), RetiredKeySha256: newKeySha256, Compromise: true}
	if err := a.client.RebindRecovery(world.ctx, compromise); err != nil {
		t.Fatalf("a compromise rebind: %v", err)
	}
	gen4 := world.storedGeneration(world.log.Tip(), 4)
	if sidecar.GkmCause(gen4.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Errorf("a compromise rebind's rotation: cause %d", gen4.Rotate.GetCause())
	}
	if len(world.store.recoveryWrapsOf(newKeySha256)) != 0 || len(world.store.recoveryWrapsOf(thirdKeySha256)) == 0 {
		t.Errorf("after a compromise rebind: %d of the retired binding's wraps stand", len(world.store.recoveryWrapsOf(newKeySha256)))
	}
}

// A gkm that some of the member's groups have yet to move to, which checks the coverage of those it holds.
type gkmMovingApi struct {
	*gkmUnplacedApi
	checkCount int
}

func (self *gkmMovingApi) CheckRecoveryCoverage(ctx context.Context, memberId sidecar.Id, bindingKeySha256 []byte) error {
	self.checkCount += 1
	if self.placed.Load() && len(self.store.recoveryWrapsOf(bindingKeySha256)) == 0 {
		return &sidecar.GkmError{Status: http.StatusConflict}
	}
	return nil
}

// A repo that is still moving to this gkm keeps a rebind from none of the member's other groups: the rebind goes on to the
// check of those, stays unfinished, and rotates the repo once it came.
func TestARebindGoesOnPastARepoThatIsStillMoving(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	privateKey, keySha256 := gkmTestRecoveryKey(t, "the binding")
	world.members[0].RecoveryKeySha256 = keySha256
	world.members[0].Bindings = []*bridge.RecoveryBindingRow{{KeySha256: keySha256, Signer: world.a.id.Bytes(), At: world.nextPosition()}}
	recoveryKey := &sidecar.GkmRecoveryKey{XwingPublicKey: privateKey.PublicKey().Bytes(), BindingKeySha256: keySha256}
	world.recoveryKeys[world.memberId] = recoveryKey
	moving := &gkmMovingApi{gkmUnplacedApi: &gkmUnplacedApi{
		gkmFakeApi: a.api, refusal: &sidecar.EvsHolderOfflineError{Holder: "Laptop", Moving: true}, refusedRoute: "Generations",
	}}
	a.groupApi = moving
	a.recoveryKeyAt = func(sidecar.GkmAuthView, sidecar.Id) (*sidecar.GkmRecoveryKey, error) { return recoveryKey, nil }
	a.restart()
	world.stateFor()

	err := a.client.RebindRecovery(world.ctx, &sidecar.GkmRecoveryRebindArgs{MemberId: world.memberId, New: recoveryKey})
	if offline, ok := sidecar.EvsHolderOfflineOf(err); !errors.Is(err, sidecar.ErrGkmWait) || !ok || !offline.Moving {
		t.Fatalf("a rebind with a repo still moving: %v", err)
	}
	if moving.checkCount == 0 || len(world.store.recoveryWrapsOf(keySha256)) != 0 {
		t.Fatalf("a rebind with a repo still moving checked its other groups %d times and wrote %v", moving.checkCount, world.store.recoveryWrapsOf(keySha256))
	}

	moving.placed.Store(true)
	if resumed, err := a.client.ResumeRecoveryRebind(world.ctx); !resumed || err != nil {
		t.Fatalf("the rebind once the repo came: resumed %t, %v", resumed, err)
	}
	if len(world.store.recoveryWrapsOf(keySha256)) == 0 || world.store.newestGeneration(world.groupId) != 2 {
		t.Fatalf("after the repo came: wraps %v, generation %d", world.store.recoveryWrapsOf(keySha256), world.store.newestGeneration(world.groupId))
	}
}
