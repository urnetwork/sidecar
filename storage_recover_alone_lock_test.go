//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The lock-down of a store restored by a person's new device with no other left (storage_recover_alone.go): whom it
// serves, what its ticks let in, when it ends, and what refuses the restore before anything is written. Synthetic
// values only.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device the test dials or files with.
type storageRecoverLockTestDevice struct {
	sidecarId   sidecar.Id
	identityKey ed25519.PrivateKey
}

func newStorageRecoverLockTestDevice(name string) *storageRecoverLockTestDevice {
	seed := sha256.Sum256([]byte(name))
	return &storageRecoverLockTestDevice{sidecarId: sidecar.NewId(), identityKey: ed25519.NewKeyFromSeed(seed[:])}
}

// The owner's admission of the device, before the export.
func (self *storageRecoverLockTestDevice) admit(alone *storageRecoverAloneTest) []byte {
	world := alone.store.world
	return world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.Header(), NetworkId: alone.store.networkId.Bytes(), SidecarId: self.sidecarId.Bytes(),
		IdentityPublicKey: sidecartest.IdentityPublicKeyOf(self.identityKey), IdentityAlg: "mldsa65-ed25519",
		MemberId: world.OwnerMemberId().Bytes(),
	})
}

// A statement at the tip, signed by the device.
func (self *storageRecoverLockTestDevice) sign(t *testing.T, signedType bridge.SignedType, message proto.Message) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	purpose, ok := sidecar.ConfigStatementPurpose(signedType)
	if !ok {
		t.Fatalf("%v has no purpose", signedType)
	}
	key := sidecartest.SigningKeyOf(self.identityKey)
	signed := &bridge.Signed{
		Body: body, SignerId: self.sidecarId.Bytes(), Signature: key.Sign(purpose, signedType, body), Type: uint32(signedType),
	}
	if sidecar.SignedCarriesSignerKey(signedType) {
		signed.PublicKey = key.PublicKey()
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes
}

// The export of a network of two devices, with a proposal by the code that still stood open, restored on a third.
type storageRecoverLockTest struct {
	alone *storageRecoverAloneTest
	// stands in the export. The person removed it later, or never did: the export says the same of both
	second *storageRecoverLockTestDevice
	// whom the export's open proposal would admit
	stranger   *storageRecoverLockTestDevice
	strangerId []byte

	disk    *sidecartest.FakeFs
	clock   *sidecartest.FakeClock
	engines *storageServiceTestEngines
	service *sidecar.StorageService
	// how the store read each time it said that its lock-down ended
	ended []*sidecar.StorageAloneStatus
}

func newStorageRecoverLockTest(t *testing.T) *storageRecoverLockTest {
	t.Helper()
	test := &storageRecoverLockTest{
		second:   newStorageRecoverLockTestDevice("storage recovery's second device"),
		stranger: newStorageRecoverLockTestDevice("storage recovery's stranger"),
		disk:     sidecartest.NewFakeFs(nil, nil), engines: &storageServiceTestEngines{},
	}
	test.alone = newStorageRecoverAloneTest(t, test.second.admit, func(alone *storageRecoverAloneTest) []byte {
		signed, proposalId := alone.proposalOf(t, test.stranger.sidecarId, test.stranger.identityKey)
		test.strangerId = proposalId[:]
		return signed
	})
	test.clock = test.alone.store.world.Clock()
	return test
}

// The restore's args into the service's own directory, and the directory's close.
func (self *storageRecoverLockTest) args(t *testing.T) (*sidecar.StorageRecoverRestoreArgs, func()) {
	t.Helper()
	backend, err := sidecar.OpenStorageBackend(self.disk, self.alone.store.networkId.String(), self.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &sidecar.StorageRecoverRestoreArgs{
		Backend: backend, Offer: self.alone.offer, RecoveryId: sidecar.NewId(), Origin: sidecar.SidecarActConfirmed,
		Alone: self.alone.who(),
	}, func() {
		if err := backend.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Who restores: the new device, its member and the code in effect.
func (self *storageRecoverAloneTest) who() *sidecar.StorageRecoverAlone {
	return &sidecar.StorageRecoverAlone{
		SidecarId: self.sidecarId, MemberId: self.store.world.OwnerMemberId(), KeySha256: self.keys.KeySha256(),
	}
}

func (self *storageRecoverLockTest) restore(t *testing.T) {
	t.Helper()
	args, closeBackend := self.args(t)
	defer closeBackend()
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), args); err != nil {
		t.Fatal(err)
	}
}

func (self *storageRecoverLockTest) openService() (*sidecar.StorageService, error) {
	return sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: self.alone.store.networkId, Fs: self.disk, Engines: self.engines.build, Clock: self.clock,
		OsClock: newStorageTestOsClock(self.clock), HolderId: func() sidecar.Id { return self.alone.sidecarId },
		// on the goroutine of the statement that ended it
		AloneEnded: func() {
			status, err := self.service.AloneStatus(context.Background())
			if err != nil {
				status = nil
			}
			self.ended = append(self.ended, status)
		},
	})
}

// The new device's process opens the store, again when one had it open.
func (self *storageRecoverLockTest) open(t *testing.T) {
	t.Helper()
	if self.service != nil {
		if err := self.service.Close(); err != nil {
			t.Fatal(err)
		}
	}
	service, err := self.openService()
	if err != nil {
		t.Fatal(err)
	}
	self.service = service
	t.Cleanup(func() { service.Close() })
}

// The new device in its own process.
func (self *storageRecoverLockTest) own() *sidecar.StoragePeer {
	return &sidecar.StoragePeer{
		NetworkId: self.alone.store.networkId, ClientId: sidecar.NewId(), SidecarId: self.alone.sidecarId, InProcess: true,
	}
}

// Every other caller, each by its real key.
func (self *storageRecoverLockTest) others() map[string]*sidecar.StoragePeer {
	networkId, memberId := self.alone.store.networkId, self.alone.store.world.OwnerMemberId()
	remote := func(device *storageRecoverLockTestDevice) *sidecar.StoragePeer {
		return &sidecar.StoragePeer{
			NetworkId: networkId, ClientId: sidecar.NewId(), SidecarId: device.sidecarId, MemberId: memberId,
			IdentityPublicKey: sidecartest.IdentityPublicKeyOf(device.identityKey),
		}
	}
	lost := remote(self.second)
	lost.SidecarId = self.alone.store.world.OwnerSidecarId()
	lost.IdentityPublicKey = storageExportTestOwnerKey().PublicKey()
	named := self.own()
	named.SidecarId = self.alone.store.world.OwnerSidecarId()
	outside := self.own()
	outside.InProcess, outside.MemberId = false, memberId
	outside.IdentityPublicKey = sidecartest.IdentityPublicKeyOf(self.alone.identityKey)
	return map[string]*sidecar.StoragePeer{
		"the export's first device": lost, "the export's second device": remote(self.second),
		"the open proposal's device": remote(self.stranger), "a device the log never knew": remote(newStorageRecoverLockTestDevice("another")),
		"another device's name in this process": named, "this device's name from outside": outside,
	}
}

// Nobody but the new device is served anything: no engine, no log, no hints, no listener's yes.
func (self *storageRecoverLockTest) servesAlone(t *testing.T, when string) {
	t.Helper()
	paths := []string{"/evs/v1/x", "/gkm/x", "/network/config/projection", sidecar.StorageStatusRoute, sidecar.StorageStoreObjectsRoute}
	for name, peer := range self.others() {
		client := storageServiceTestClient(self.service, peer)
		for _, path := range paths {
			if code, reply := storageServiceTestDo(t, client, http.MethodGet, path, nil, nil); code != http.StatusForbidden {
				t.Errorf("%s: %s read %s: %d %s", when, name, path, code, reply)
			}
		}
		if _, err := self.service.ClassifyCaller(peer); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
			t.Errorf("%s: %s at the listener: %v", when, name, err)
		}
		if err := self.hints(t, peer); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
			t.Errorf("%s: %s's hints: %v", when, name, err)
		}
	}
	client := storageServiceTestClient(self.service, self.own())
	if code, reply := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/x", nil, nil); code != http.StatusOK {
		t.Errorf("%s: the new device: %d %s", when, code, reply)
	}
}

// How a hints stream of peer's ends that the dialer closes at once after its header.
func (self *storageRecoverLockTest) hints(t *testing.T, peer *sidecar.StoragePeer) error {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- self.service.ServeStream(t.Context(), server, peer) }()
	header := sidecar.StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HINTS)
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	client.Close()
	return <-done
}

// A header at the log's tip.
func (self *storageRecoverLockTest) header(t *testing.T) *bridge.StatementHeader {
	t.Helper()
	tip, err := self.service.ConfigSequencer().Tip(t.Context(), self.alone.store.networkId)
	if err != nil {
		t.Fatal(err)
	}
	self.alone.tip = tip
	self.alone.store.world.SetTip(tip)
	return self.alone.store.world.Header()
}

// Lands a statement of the new device's, made at the tip, through the service's own routes.
func (self *storageRecoverLockTest) post(t *testing.T, statement func(header *bridge.StatementHeader) []byte) {
	t.Helper()
	signed := statement(self.header(t))
	client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, self.service.Transport(self.own()), nil)
	if _, err := client.PostConfigDelta(t.Context(), signed); err != nil {
		t.Fatal(err)
	}
}

// The new device's removal of a lost one.
func (self *storageRecoverLockTest) removal(t *testing.T, sidecarId sidecar.Id) func(header *bridge.StatementHeader) []byte {
	return func(header *bridge.StatementHeader) []byte {
		return self.device().sign(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			Header: header, SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
		})
	}
}

// The person's new recovery code, made on the new device.
func (self *storageRecoverLockTest) newCode(t *testing.T) func(header *bridge.StatementHeader) []byte {
	keySha256 := sha256.Sum256([]byte("storage recovery's new code"))
	return func(header *bridge.StatementHeader) []byte {
		return self.device().sign(t, bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
			Header: header, MemberId: self.alone.store.world.OwnerMemberId().Bytes(), PrevSha256: self.alone.keys.KeySha256(),
			SigningKeySha256: keySha256[:], Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE,
			SealedBody: []byte("fixture recovery binding"),
		})
	}
}

func (self *storageRecoverLockTest) device() *storageRecoverLockTestDevice {
	return &storageRecoverLockTestDevice{sidecarId: self.alone.sidecarId, identityKey: self.alone.identityKey}
}

func (self *storageRecoverLockTest) admitted(t *testing.T, sidecarId sidecar.Id) bool {
	t.Helper()
	admitted, err := self.service.ConfigSequencer().Admitted(t.Context(), self.alone.store.networkId, sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	return admitted
}

// Waits until the service's own queue admitted the new device.
func (self *storageRecoverLockTest) waitAdmitted(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	tasks := self.engines.hosts[len(self.engines.hosts)-1].Tasks.(*sidecar.StorageTasks)
	for {
		_, changed := tasks.EndedRunCount()
		if self.admitted(t, self.alone.sidecarId) {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("the service did not admit the new device at its window's end")
		}
	}
}

func (self *storageRecoverLockTest) status(t *testing.T) *sidecar.StorageAloneStatus {
	t.Helper()
	status, err := self.service.AloneStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// From the restore over the wait and the admission to the last removal and the new code, a restart in each part: the
// devices the export holds get nothing, and the proposal it held open admits nobody, though its window has run. The new
// code closes that one.
func TestStorageRecoverAloneServesItsDeviceUntilNobodyElseStands(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	window := sidecar.DefaultConfigRecoverySettings().Window
	// nothing the export holds can know it: the person objected to the open proposal after the export was made
	oldCluster, err := test.alone.store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	old := sidecar.NewConfigSequencer(oldCluster, &sidecar.ConfigSequencerSettings{Clock: test.clock}, nil)
	if _, err := old.AppendStatement(t.Context(), test.alone.store.networkId, test.alone.store.world.SignAsOwner(
		bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: test.alone.store.world.Header(), ProposalId: test.strangerId})); err != nil {
		t.Fatal(err)
	}
	test.restore(t)
	test.open(t)
	test.servesAlone(t, "before the statement")
	if status := test.status(t); !status.Locked || status.Admitted || status.AdmitsAt != nil {
		t.Fatalf("before the statement: %+v", status)
	}

	test.post(t, func(*bridge.StatementHeader) []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	// each tip the world is told moves its clock, and none is after the statement
	filed := test.clock.Now()
	status := test.status(t)
	if !status.Locked || status.Admitted || status.AdmitsAt == nil || !status.AdmitsAt.Equal(filed.Add(window)) ||
		status.LapsesAt == nil || !status.LapsesAt.Equal(filed.Add(storageRecoverAloneTestLifetime)) {
		t.Fatalf("during the wait: %+v", status)
	}
	test.servesAlone(t, "during the wait")
	test.open(t)
	test.servesAlone(t, "during the wait, after a restart")

	test.clock.Advance(window)
	test.waitAdmitted(t)
	if test.admitted(t, test.stranger.sidecarId) {
		t.Fatal("the proposal the export held open let its device in")
	}
	if status := test.status(t); !status.Locked || !status.Admitted {
		t.Fatalf("after the wait: %+v", status)
	}
	test.servesAlone(t, "after the wait")
	test.open(t)
	test.servesAlone(t, "after the wait and a restart")

	steps := []func(header *bridge.StatementHeader) []byte{
		test.removal(t, test.alone.store.world.OwnerSidecarId()), test.removal(t, test.second.sidecarId), test.newCode(t),
	}
	for i, step := range steps {
		// the new code is asked for once it is all that is left
		if status := test.status(t); !status.Locked || status.NeedsNewCode != (i == len(steps)-1) {
			t.Fatalf("with %d of %d steps to come: %+v", len(steps)-i, len(steps), status)
		}
		test.servesAlone(t, "between the steps")
		if len(test.ended) != 0 {
			t.Fatalf("the lock-down's end was told with %d of %d steps to come", len(steps)-i, len(steps))
		}
		test.post(t, step)
	}
	if status := test.status(t); status.Locked {
		t.Fatalf("nobody else stands: %+v", status)
	}
	if len(test.ended) != 1 || test.ended[0] == nil || test.ended[0].Locked {
		t.Fatalf("the lock-down's end was told %d times: %+v", len(test.ended), test.ended)
	}
	test.open(t)
	if status := test.status(t); status.Locked {
		t.Fatalf("nobody else stands, after a restart: %+v", status)
	}
	// the store judges a caller by its log again
	if _, err := test.service.ClassifyCaller(test.others()["a device the log never knew"]); errors.Is(err, sidecar.ErrStoragePeerRefused) {
		t.Fatalf("a new device's first call: %v", err)
	}
}

// A code let the new device in, so it can't stop a recovery that the export held open by the same code: its veto is refused,
// also with every other device removed, and the store stays locked and asks for a new code.
func TestStorageRecoverAloneDeviceCantVetoARecoveryByTheSameCode(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	test.restore(t)
	test.open(t)
	test.post(t, func(*bridge.StatementHeader) []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.clock.Advance(sidecar.DefaultConfigRecoverySettings().Window)
	test.waitAdmitted(t)
	refused := func(when string) {
		t.Helper()
		veto := test.device().sign(t, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: test.header(t), ProposalId: test.strangerId})
		_, err := test.service.ConfigSequencer().AppendStatement(t.Context(), test.alone.store.networkId, veto)
		if !errors.Is(err, sidecar.ErrConfigNeedsOwner) {
			t.Fatalf("%s: a veto by the device that the same code let in: %v", when, err)
		}
	}
	refused("beside the export's devices")
	test.post(t, test.removal(t, test.alone.store.world.OwnerSidecarId()))
	test.post(t, test.removal(t, test.second.sidecarId))
	refused("alone")
	for range 2 {
		if status := test.status(t); !status.Locked || !status.Admitted || !status.NeedsNewCode {
			t.Fatalf("after the refused veto: %+v", status)
		}
		test.servesAlone(t, "after the refused veto")
		test.open(t)
	}
	if test.admitted(t, test.stranger.sidecarId) {
		t.Fatal("the proposal the export held open let its device in")
	}
}

// The recovery that the export held open lapsed before this device was let in, so the log holds nothing of it any more. Who
// began it still knows the words, so the store stays locked and asks for a new code all the same, also after a restart, and
// opens with it (decision 1421).
func TestStorageRecoverAloneAsksForANewCodeAfterTheOtherRecoveryLapsed(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	test.restore(t)
	test.open(t)
	test.clock.Advance(storageRecoverAloneTestLifetime + time.Millisecond)
	test.post(t, func(*bridge.StatementHeader) []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.clock.Advance(sidecar.DefaultConfigRecoverySettings().Window)
	test.waitAdmitted(t)
	test.post(t, test.removal(t, test.alone.store.world.OwnerSidecarId()))
	if status := test.status(t); !status.Locked || !status.Admitted || status.NeedsNewCode {
		t.Fatalf("beside the export's second device: %+v", status)
	}
	test.post(t, test.removal(t, test.second.sidecarId))
	for range 2 {
		if status := test.status(t); !status.Locked || !status.Admitted || !status.NeedsNewCode {
			t.Fatalf("after the last removal: %+v", status)
		}
		test.servesAlone(t, "after the last removal")
		test.open(t)
	}
	if len(test.ended) != 0 || test.admitted(t, test.stranger.sidecarId) {
		t.Fatalf("before the new code: told %d times, the other device let in %t", len(test.ended), test.admitted(t, test.stranger.sidecarId))
	}
	test.post(t, test.newCode(t))
	if status := test.status(t); status.Locked || len(test.ended) != 1 {
		t.Fatalf("after the new code: %+v, told %d times", status, len(test.ended))
	}
	test.open(t)
	if status := test.status(t); status.Locked {
		t.Fatalf("after the new code and a restart: %+v", status)
	}
}

// A store nobody opened in the days its statement stood says that it lapsed, over a restart too, and stays locked. The words
// file another one, which waits its own 72 hours and admits the device.
func TestStorageRecoverAloneStatementThatLapsedIsFiledAgain(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	window := sidecar.DefaultConfigRecoverySettings().Window
	test.restore(t)
	test.open(t)
	file := func() {
		t.Helper()
		test.post(t, func(*bridge.StatementHeader) []byte {
			signed, _ := test.alone.proposal(t)
			return signed
		})
		filed := test.clock.Now()
		if status := test.status(t); status.Lapsed || status.AdmitsAt == nil || !status.AdmitsAt.Equal(filed.Add(window)) {
			t.Fatalf("filed: %+v", status)
		}
	}
	file()
	test.service.SetAppOpen(false)
	test.clock.Advance(storageRecoverAloneTestLifetime + time.Millisecond)
	test.service.SetAppOpen(true)
	for range 2 {
		if status := test.status(t); !status.Locked || status.Admitted || !status.Lapsed || status.AdmitsAt != nil {
			t.Fatalf("after its days: %+v", status)
		}
		test.servesAlone(t, "after the statement lapsed")
		test.open(t)
	}
	file()
	test.clock.Advance(window)
	test.waitAdmitted(t)
	if status := test.status(t); !status.Locked || !status.Admitted || status.Lapsed {
		t.Fatalf("after the second wait: %+v", status)
	}
}

// The export says which devices it knows and when it was made.
func TestStorageRecoverAloneSummary(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	summary := test.alone.offer.AloneSummary()
	sidecarIds := []sidecar.Id{}
	for _, device := range summary.Devices {
		sidecarIds = append(sidecarIds, device.SidecarId)
	}
	for _, sidecarId := range []sidecar.Id{test.alone.store.world.OwnerSidecarId(), test.second.sidecarId} {
		if !slices.Contains(sidecarIds, sidecarId) {
			t.Errorf("the summary leaves out %s: %v", sidecarId, sidecarIds)
		}
	}
	if len(sidecarIds) != 2 || summary.MemberCount != 1 || !summary.HasCode || !summary.Time.Equal(test.alone.offer.Reader.Time()) {
		t.Fatalf("the summary: %+v", summary)
	}
	// the network's first device is in its log without a time of its own, and came with the network's start
	for _, device := range summary.Devices {
		if device.AdmittedTime.UnixMilli() <= 0 || summary.Time.Before(device.AdmittedTime) {
			t.Errorf("%s was let in at %s", device.SidecarId, device.AdmittedTime)
		}
	}
}

// What refuses the restore, each before the first write: the store opens as an empty one afterwards.
func TestStorageRecoverAloneRefusesBeforeItWrites(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	args, closeBackend := test.args(t)
	other := sha256.Sum256([]byte("another code's key"))
	refusals := []struct {
		alone sidecar.StorageRecoverAlone
		err   error
	}{
		{alone: sidecar.StorageRecoverAlone{SidecarId: args.Alone.SidecarId, MemberId: args.Alone.MemberId, KeySha256: other[:]}, err: sidecar.ErrStorageRecoverCodeUnknown},
		{alone: sidecar.StorageRecoverAlone{SidecarId: args.Alone.SidecarId, MemberId: sidecar.NewId(), KeySha256: args.Alone.KeySha256}, err: sidecar.ErrStorageRecoverCodeUnknown},
		{alone: sidecar.StorageRecoverAlone{SidecarId: test.second.sidecarId, MemberId: args.Alone.MemberId, KeySha256: args.Alone.KeySha256}, err: sidecar.ErrStorageRecoverKnown},
	}
	for _, refusal := range refusals {
		refused := *args
		refused.Alone = &refusal.alone
		if _, err := sidecar.RestoreStorageRecovery(t.Context(), &refused); !errors.Is(err, refusal.err) {
			t.Errorf("%+v: %v, not %v", refusal.alone, err, refusal.err)
		}
	}
	closeBackend()
	test.open(t)
	if status := test.status(t); status.Locked {
		t.Fatal("a refused restore locked the store")
	}
	if tip, err := test.service.ConfigSequencer().Tip(t.Context(), test.alone.store.networkId); err != nil || tip != nil {
		t.Fatalf("a refused restore left a log: %v, %v", tip, err)
	}
}

// A code the person replaced before the export is told apart from one the export does not know.
func TestStorageRecoverAloneNamesAReplacedCode(t *testing.T) {
	entropy := sha256.Sum256([]byte("storage recovery's next code"))
	next, err := sidecar.NewRecoveryCode(bytes.NewReader(entropy[:]))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := next.Keys()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Erase)
	alone := newStorageRecoverAloneTest(t, func(alone *storageRecoverAloneTest) []byte {
		world := alone.store.world
		return world.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
			Header: world.Header(), MemberId: world.OwnerMemberId().Bytes(), PrevSha256: alone.keys.KeySha256(),
			SigningKeySha256: keys.KeySha256(), Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE,
			SealedBody: []byte("fixture recovery binding"),
		})
	})
	if err := alone.offer.CheckAlone(alone.who()); !errors.Is(err, sidecar.ErrStorageRecoverCodeReplaced) {
		t.Errorf("the replaced code: %v", err)
	}
	who := alone.who()
	who.KeySha256 = keys.KeySha256()
	if err := alone.offer.CheckAlone(who); err != nil {
		t.Errorf("the code in effect: %v", err)
	}
}

// The log of a storage that came home, or went from one of the person's devices to another, names the device that had it,
// which is lost like the rest: the first device as well as a later one.
func TestStorageRecoverAloneTakesAnExportOfThePersonsOwnDevice(t *testing.T) {
	second := newStorageRecoverLockTestDevice("storage recovery's second device")
	name := func(alone *storageRecoverAloneTest, holderId []byte) []byte {
		world := alone.store.world
		return world.SignAsOwner(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
			Header: world.Header(), SidecarId: holderId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true,
		})
	}
	for holder, before := range map[string][]func(alone *storageRecoverAloneTest) []byte{
		"the first device": {func(alone *storageRecoverAloneTest) []byte {
			return name(alone, alone.store.world.OwnerSidecarId().Bytes())
		}},
		"a later device": {second.admit, func(alone *storageRecoverAloneTest) []byte { return name(alone, second.sidecarId.Bytes()) }},
	} {
		alone := newStorageRecoverAloneTest(t, before...)
		if err := alone.offer.CheckAlone(alone.who()); err != nil {
			t.Errorf("an export that names %s: %v", holder, err)
		}
	}
}

// Another member's device may be left, which carries the log.
func TestStorageRecoverAloneRefusesANetworkOfMore(t *testing.T) {
	alone := newStorageRecoverAloneTest(t, func(alone *storageRecoverAloneTest) []byte {
		world := alone.store.world
		return world.SignAsOwner(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
			Header: world.Header(), MemberId: sidecar.NewId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
		})
	})
	if err := alone.offer.CheckAlone(alone.who()); !errors.Is(err, sidecar.ErrStorageRecoverMembers) {
		t.Fatalf("a network of two members: %v", err)
	}
}

// A store in use, by its network's first record alone, stays as it is and is not locked.
func TestStorageRecoverAloneLeavesAStoreInUse(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	test.open(t)
	cluster, err := sidecartest.NewFakeBlobs(test.clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	// the same network's, down to its Genesis
	world := sidecartest.NewConfigLogReplayWorld(t.Context(), cluster)
	if err := world.Start(sidecartest.ConfigSequencerAdmission{Core: test.service.ConfigSequencer()}); err != nil {
		t.Fatal(err)
	}
	if err := test.service.Close(); err != nil {
		t.Fatal(err)
	}
	test.service = nil
	args, closeBackend := test.args(t)
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), args); !errors.Is(err, sidecar.ErrStorageRecoverInUse) {
		t.Fatalf("a restore over a network's first record: %v", err)
	}
	closeBackend()
	test.open(t)
	if status := test.status(t); status.Locked {
		t.Fatal("the store in use was locked")
	}
}

// A restore cut short serves nobody, is finished by the same device, and stands locked for that one then.
func TestStorageRecoverAloneGoesOnAfterAKill(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	args, closeBackend := test.args(t)
	killed := errors.New("killed")
	for _, at := range []sidecar.StorageRecoverBarrier{sidecar.StorageRecoverBarrierRecord, sidecar.StorageRecoverBarrierRestore} {
		args.Barrier = func(barrier sidecar.StorageRecoverBarrier, recoveryId sidecar.Id) error {
			if barrier == at {
				return killed
			}
			return nil
		}
		if _, err := sidecar.RestoreStorageRecovery(t.Context(), args); !errors.Is(err, killed) {
			t.Fatalf("the kill at %v: %v", at, err)
		}
		closeBackend()
		if service, err := test.openService(); !errors.Is(err, sidecar.ErrStorageRecoveryUnfinished) {
			if service != nil {
				service.Close()
			}
			t.Fatalf("a half restored store opened: %v", err)
		}
		recoveryId := args.RecoveryId
		args, closeBackend = test.args(t)
		args.RecoveryId = recoveryId
	}
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	other := *args
	other.Alone = &sidecar.StorageRecoverAlone{SidecarId: sidecar.NewId(), MemberId: args.Alone.MemberId, KeySha256: args.Alone.KeySha256}
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), &other); !errors.Is(err, sidecar.ErrStorageRecoveryOther) {
		t.Errorf("another device's go at the restored store: %v", err)
	}
	closeBackend()
	test.open(t)
	test.servesAlone(t, "after the finished restore")
}

// The person signed in anew after the restore stopped, so this device has another id: the same export and words go on with
// it, and the store is this device's then. Another export doesn't.
func TestStorageRecoverAloneGoesOnAfterANewSignIn(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	args, closeBackend := test.args(t)
	killed := errors.New("killed")
	before := *args
	before.Alone = &sidecar.StorageRecoverAlone{SidecarId: sidecar.NewId(), MemberId: args.Alone.MemberId, KeySha256: args.Alone.KeySha256}
	before.Barrier = func(barrier sidecar.StorageRecoverBarrier, recoveryId sidecar.Id) error { return killed }
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), &before); !errors.Is(err, killed) {
		t.Fatalf("the kill: %v", err)
	}
	another := *args
	another.RecoveryId = sidecar.NewId()
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), &another); !errors.Is(err, sidecar.ErrStorageRecoveryOther) {
		t.Errorf("another recovery's go at it: %v", err)
	}
	record, err := sidecar.RestoreStorageRecovery(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if record.Alone.SidecarId != args.Alone.SidecarId || record.Phase != sidecar.StorageRecoveryRestored {
		t.Fatalf("the record is %+v of %+v", record, record.Alone)
	}
	closeBackend()
	test.open(t)
	test.servesAlone(t, "after the restore that a new sign-in finished")
}

// The list is held to the manifest on each reading: one that lost a line after the whole check restores no store.
func TestStorageRecoverAloneRefusesAListChangedAfterTheCheck(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	name := filepath.Join(test.alone.root, test.alone.offer.Reader.Directory(), sidecar.StorageExportListName)
	list, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	lastLine := bytes.LastIndexByte(bytes.TrimSuffix(list, []byte("\n")), '\n') + 1
	if lastLine == 0 {
		t.Fatal("the export lists one object alone")
	}
	if err := os.WriteFile(name, list[:lastLine], 0o600); err != nil {
		t.Fatal(err)
	}
	args, closeBackend := test.args(t)
	if _, err := sidecar.RestoreStorageRecovery(t.Context(), args); !errors.Is(err, sidecar.ErrStorageExportInvalid) {
		t.Errorf("a list with a line less: %v", err)
	}
	closeBackend()
	service, err := test.openService()
	if service != nil {
		service.Close()
	}
	if !errors.Is(err, sidecar.ErrStorageRecoveryUnfinished) {
		t.Fatalf("the store it left: %v", err)
	}
}

// A record that does not read is no unlocked store.
func TestStorageRecoverAloneDamagedRecordKeepsTheStoreShut(t *testing.T) {
	test := newStorageRecoverLockTest(t)
	test.restore(t)
	args, closeBackend := test.args(t)
	name := "migrate/recover-" + test.alone.store.networkId.String()
	if err := args.Backend.WriteControl(t.Context(), name, []byte("{")); err != nil {
		t.Fatal(err)
	}
	closeBackend()
	service, err := test.openService()
	if service != nil {
		service.Close()
	}
	if !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Fatalf("a damaged record: %v", err)
	}
}
