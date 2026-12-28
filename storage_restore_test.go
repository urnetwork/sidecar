//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// An export read back beside a device's island (storage_restore.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person whose only device is gone: the log its island held, which binds their 12 words, one repo's objects, and the
// export of it all on a disk.
type storageRestoreTestLoss struct {
	net     *testConfigNet
	words   string
	folder  StorageFolder
	export  *StorageExportResult
	objects map[string][]byte
	// the lost phone, its island closed, and the disk of that
	lost *storageJoinTestDevice
	disk StorageFs
}

// What a test reads of one store: an object, false for none.
func storageRestoreTestObject(t *testing.T, service *StorageService, key string) ([]byte, bool) {
	t.Helper()
	cluster, err := service.Backend().BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	object, err := cluster.Get(t.Context(), key)
	if errors.Is(err, ErrBlobNotFound) {
		return nil, false
	}
	if err != nil {
		t.Fatal(err)
	}
	defer object.Body.Close()
	content, err := io.ReadAll(object.Body)
	if err != nil {
		t.Fatal(err)
	}
	return content, true
}

// labels name the owner's other devices the lost log admits.
func newStorageRestoreTestLoss(t *testing.T, labels ...string) *storageRestoreTestLoss {
	t.Helper()
	return newStorageRestoreTestLossWith(t, func(net *testConfigNet) {}, labels...)
}

// The same, with what file posts to the lost log after its admissions.
func newStorageRestoreTestLossWith(t *testing.T, file func(net *testConfigNet), labels ...string) *storageRestoreTestLoss {
	t.Helper()
	net := newStorageJoinTestNet(t, "restored network", "lost phone")
	words := recoverTestWords(t, 0x40)
	keys := recoverTestKeys(t, words)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: net.header(), MemberId: net.ownerMemberId.Bytes(), SigningKeySha256: keys.KeySha256(),
		SealedBody: []byte("sealed body: opened only by a reader holding RK_g"),
	})
	keys.Erase()
	for _, label := range labels {
		net.admitDevice(net.owner, net.device(label, net.ownerMemberId), 0)
	}
	file(net)

	lost := newStorageJoinTestDevice(t, net.networkId, net.owner)
	lost.sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	setTestStorageMode(t, lost.sidecar, StorageModeIsland, net.owner.sidecarId)
	component := newTestStorageComponent(t, lost.sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: lost.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the lost phone's island did not open")
	}
	rows := map[[sha256.Size]byte][]byte{}
	for digest, content := range net.source.rows {
		rows[digest] = content
	}
	run, err := verifyConfigAdoptRun(service.ConfigSequencer().settings.Verifier, net.signedGenesis, net.entries, rows)
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	if err := service.ConfigSequencer().WriteRun(t.Context(), net.networkId, run); err != nil {
		t.Fatal(err)
	}
	repoId, refId := NewId(), NewId()
	repoObject, err := MarshalEvsRepoObject(&protocol.EvsRepoObject{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_ACTIVE,
		Format: EvsRepoFormat2, NetworkId: net.networkId.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	head, err := proto.Marshal(&protocol.EvsHead{Version: 3, Chain: bytes.Repeat([]byte{3}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	loss := &storageRestoreTestLoss{net: net, words: words, lost: lost, disk: component.fs, objects: map[string][]byte{
		EvsRepoObjectKey(repoId):                            repoObject,
		"head/" + EvsKeyId(repoId) + "/" + EvsKeyId(refId):  head,
		"seg/" + EvsKeyId(repoId) + "/00000000000000000001": bytes.Repeat([]byte("sealed "), 700),
	}}
	cluster, err := service.Backend().BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	for key, content := range loss.objects {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, content, nil); err != nil {
			t.Fatal(err)
		}
	}
	loss.export = loss.exportOf(t, service, t.TempDir())
	component.Close()
	return loss
}

// Exports service to a folder of its own, signed by the lost phone, and reads that folder from now on.
func (self *storageRestoreTestLoss) exportOf(t *testing.T, service *StorageService, directory string) *StorageExportResult {
	t.Helper()
	folder, err := NewStorageDirFolder(directory)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.ExportSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Release()
	export, err := ExportStorage(t.Context(), &StorageExportArgs{
		Source: snapshot, Folder: folder, Settings: service.ExportSettings(),
		Sign: func(body []byte) (*bridge.Signed, error) {
			return &bridge.Signed{
				Body: body, SignerId: self.net.owner.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST),
				Signature: self.net.owner.signingKey().Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	self.folder = folder
	return export
}

// The person's new phone: signed in as the same member, its own island founded and open, no other device of theirs
// listed.
type storageRestoreTestPhone struct {
	*storageJoinTestDevice
	component *storageComponent
	clock     *identityTestClock
	own       *testConfigNet
	disk      StorageFs
	memberId  Id
	// the device whose store it uses, nil for its own island
	storeHolderId *Id
}

// That phone, with the loss that its restore is for.
func newStorageRestoreTestPhone(t *testing.T, loss *storageRestoreTestLoss) *storageRestoreTestPhone {
	t.Helper()
	return newStorageRestoreTestPhoneAt(t, loss, nil)
}

// The new phone on the store of storeHolderId, own then being that store's log, the zero id for its own network store;
// nil for an island of its own.
func newStorageRestoreTestPhoneAt(t *testing.T, loss *storageRestoreTestLoss, storeHolderId *Id) *storageRestoreTestPhone {
	t.Helper()
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	phone := &storageRestoreTestPhone{
		storageJoinTestDevice: newStorageJoinTestDevice(t, loss.net.networkId, loss.net.device("new phone", loss.net.ownerMemberId)),
		clock:                 &identityTestClock{current: time.UnixMilli(loss.net.timeMs)},
		own:                   newStorageJoinTestNet(t, "restored network", "new phone"),
		disk:                  disk,
		memberId:              loss.net.ownerMemberId,
		storeHolderId:         storeHolderId,
	}
	if storeHolderId != nil && *storeHolderId == (Id{}) {
		*storeHolderId = phone.device.sidecarId
	}
	if storeHolderId == nil {
		setTestStorageMode(t, phone.sidecar, StorageModeIsland, phone.device.sidecarId)
	} else {
		setTestStorageMode(t, phone.sidecar, StorageModeNetwork, *storeHolderId)
		if err := phone.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: storeHolderId, GenesisSha256: storageJoinTestGenesis(phone.own)}
		}); err != nil {
			t.Fatal(err)
		}
	}
	phone.start()
	return phone
}

// Opens the phone's Sidecar as its app start does: its keys, its island's log and its stores.
func (self *storageRestoreTestPhone) start() {
	self.t.Helper()
	secrets := self.instance.secrets(self.networkId, sidecarCoreSecretsNamespace)
	byJwt := testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, self.networkId, NewId(), self.memberId))
	if err := persistSidecarByJwt(secrets, byJwt); err != nil {
		self.t.Fatal(err)
	}
	self.sidecar.clock = self.clock
	if self.storeHolderId != nil {
		func() {
			device := &self.sidecar.storage
			device.stateLock.Lock()
			defer device.stateLock.Unlock()
			device.limits.holderSource = func() (*Id, string, bool) { return self.storeHolderId, "", true }
		}()
	}
	self.sidecar.setIdentity(secrets, &SidecarIdentity{
		NetworkId: self.networkId, SidecarId: self.device.sidecarId, IdentityPublicKey: self.device.publicKey(),
	})
	self.component = newTestStorageComponent(self.t, self.sidecar, false)
	self.component.fs = self.disk
	self.sidecar.leg = &sidecarConnectLeg{sidecar: self.sidecar, components: []SidecarComponent{self.component}}
	self.ownIsland(self.own)
	self.component.Opened(&SidecarStoreEnv{NetworkId: self.networkId, Log: self.sidecar.log})
	// an app opens the store an export brought back before it has read who the device is
	identity := self.sidecar.currentIdentity()
	self.component.closeRestored()
	self.sidecar.setIdentity(secrets, nil)
	self.component.syncRestored()
	self.sidecar.setIdentity(secrets, identity)
	if (self.component.Service() == nil) != (self.storeHolderId != nil && *self.storeHolderId != self.device.sidecarId) {
		self.t.Fatalf("a store is open on the phone: %t", self.component.Service() != nil)
	}
}

// The app killed and opened again.
func (self *storageRestoreTestPhone) reopen() {
	self.t.Helper()
	self.component.Close()
	self.restart()
	self.start()
}

// The import, as the daemon and the sdk run it: the check, then the restore.
func (self *storageRestoreTestPhone) importExport(ctx context.Context, folder StorageFolder) error {
	offer, err := self.sidecar.StorageImport(ctx, folder, SidecarActConfirmed)
	if err != nil {
		return err
	}
	defer offer.Reader.Close()
	return self.sidecar.storageRestoreExport(ctx, offer, SidecarActConfirmed)
}

// Requires the status to say that want was restored, "" for nothing.
func (self *storageRestoreTestPhone) expectRestored(step string, want string) {
	self.t.Helper()
	state := self.sidecar.StorageStatus()
	if state.Restored != want || (want == "") != state.RestoredExport.IsZero() {
		self.t.Fatalf("%s: restored %q of %s, want %q", step, state.Restored, state.RestoredExport, want)
	}
}

// The restored store's directories on the phone's disk, by the names in them.
func (self *storageRestoreTestPhone) restoredNames(loss *storageRestoreTestLoss) []StorageDirectoryEntry {
	self.t.Helper()
	root, err := self.disk.OpenStorageRoot(StorageStoreDirectoryName(self.networkId, storageJoinTestGenesis(loss.net)))
	if err != nil {
		self.t.Fatal(err)
	}
	defer root.Close()
	names, err := storageDirectoryNames(root, ".")
	if err != nil {
		self.t.Fatal(err)
	}
	return names
}

// An export says at its end where it wrote, and a person brings that very directory back, whatever they called it since:
// it is held to the same checks as one found in the folder that holds it.
func TestAnExportComesBackFromItsOwnDirectory(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	renamed := filepath.Join(t.TempDir(), "old phone")
	if err := os.Rename(filepath.Join(loss.folder.(*storageDirFolder).path, loss.export.Directory), renamed); err != nil {
		t.Fatal(err)
	}
	folder, err := NewStorageDirFolder(renamed)
	if err != nil {
		t.Fatal(err)
	}
	added := filepath.Join(renamed, "seg", "added")
	if err := os.WriteFile(added, []byte("no object of the export's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := phone.importExport(t.Context(), folder); !errors.Is(err, ErrStorageExportInvalid) {
		t.Fatalf("an export with an object added: %v", err)
	}
	phone.expectRestored("after a refused import", "")
	if err := os.Remove(added); err != nil {
		t.Fatal(err)
	}
	offer, err := phone.sidecar.StorageImport(t.Context(), folder, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	defer offer.Reader.Close()
	if !offer.Reader.IsItsFolder() || offer.Reader.Directory() != loss.export.Directory {
		t.Fatalf("read as %s, its own folder %t", offer.Reader.Directory(), offer.Reader.IsItsFolder())
	}
	if err := phone.sidecar.storageRestoreExport(t.Context(), offer, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("after the import", StorageRestoredWords)
	beside, _ := phone.component.restoredService()
	if beside == nil {
		t.Fatal("the store brought back is not open")
	}
	for key, content := range loss.objects {
		if got, ok := storageRestoreTestObject(t, beside, key); !ok || !bytes.Equal(got, content) {
			t.Fatalf("%s came back as %d bytes", key, len(got))
		}
	}
}

// A disk that tells of each store it opens.
type testStorageOpenRoot struct {
	StorageFs
	opening func()
}

// See StorageFs.
func (self *testStorageOpenRoot) OpenStorageRoot(directory string) (StorageRoot, error) {
	self.opening()
	return self.StorageFs.OpenStorageRoot(directory)
}

// §11.13.1's export read back on a device that keeps a store of its own, step by step: beside the island and never over
// it, one export at a time, a stopped restore going on at the next import, and giving it up deleting that copy alone.
func TestAnExportComesBackBesideTheIsland(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	island := phone.component.Service()

	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRestoreAbsent) {
		t.Fatalf("giving up nothing: %v", err)
	}
	offer, err := phone.sidecar.StorageImport(t.Context(), loss.folder, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	defer offer.Reader.Close()
	if !offer.AnotherLog {
		t.Fatal("the lost store's export passes for the phone's own")
	}
	if err := phone.sidecar.storageRestoreExport(t.Context(), offer, SidecarActUnconfirmed); !errors.Is(err, ErrStorageRefused) {
		t.Fatalf("an unconfirmed restore: %v", err)
	}
	phone.expectRestored("before the import", "")

	// stopped before it wrote anything
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if err := phone.sidecar.storageRestoreExport(stopped, offer, SidecarActConfirmed); err == nil {
		t.Fatal("a stopped restore said it was done")
	}
	phone.expectRestored("stopped before the import", "")

	// stopped once storage.state names it: the island stays in use, the restore goes on at the next import
	stopped, stop = context.WithCancel(t.Context())
	defer stop()
	phone.component.fs = &testStorageOpenRoot{StorageFs: phone.disk, opening: func() {
		if phone.sidecar.StorageStatus().Restored == StorageRestoredUnfinished {
			stop()
		}
	}}
	if err := phone.sidecar.storageRestoreExport(stopped, offer, SidecarActConfirmed); err == nil {
		t.Fatal("a stopped restore said it was done")
	}
	phone.component.fs = phone.disk
	phone.expectRestored("stopped", StorageRestoredUnfinished)
	phone.reopen()
	phone.expectRestored("opened again", StorageRestoredUnfinished)
	if service, _ := phone.component.restoredService(); service != nil {
		t.Fatal("half a store opened")
	}

	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("restored", StorageRestoredWords)
	restored, recovery := phone.component.restoredService()
	if restored == nil || recovery == nil || restored.Directory() == island.Directory() {
		t.Fatalf("the restored store: %v, its recovery %v", restored, recovery)
	}
	for key, content := range loss.objects {
		if read, ok := storageRestoreTestObject(t, restored, key); !ok || !bytes.Equal(read, content) {
			t.Fatalf("%s did not come back as it was", key)
		}
		if _, ok := storageRestoreTestObject(t, phone.component.Service(), key); ok {
			t.Fatalf("%s is in the phone's own island", key)
		}
	}
	if inUse := phone.inUse(); inUse.Mode != StorageModeIsland || *inUse.HolderId != phone.device.sidecarId ||
		bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(loss.net)) {
		t.Fatalf("the restored store is in use before any word was typed: %+v", inUse)
	}

	// again changes nothing, and another store's export waits for this one
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	if again, _ := phone.component.restoredService(); again != restored {
		t.Fatal("a repeat opened the store again")
	}
	other := newStorageRestoreTestLoss(t)
	if err := phone.importExport(t.Context(), other.folder); !errors.Is(err, ErrStorageRestoreOther) {
		t.Fatalf("a second export: %v", err)
	}

	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActUnconfirmed); !errors.Is(err, ErrStorageRefused) {
		t.Fatalf("giving up unconfirmed: %v", err)
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("given up", "")
	for _, entry := range phone.restoredNames(loss) {
		if entry.Name != storageLockName {
			t.Errorf("%s stayed behind", entry.Name)
		}
	}
	if phone.component.Service() == nil {
		t.Fatal("the island closed with it")
	}
	// and the export, untouched, comes back again
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("a second import", StorageRestoredWords)
}

// §11.13.1's lost holder and §10.8's Recovery with every device gone: the words go to the restored store and to no
// other, which waits Recovery's window out by its own ticks and then is the store in use at the same directory, across
// restarts; the phone's own island stays and its repos are proposed to move there.
func TestTheWordsTakeTheRestoredStoreIntoUse(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	restored, _ := phone.component.restoredService()
	lostGenesis := storageJoinTestGenesis(loss.net)
	recover := func() *SidecarRecovery {
		t.Helper()
		result, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, loss.words), SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	// words of someone else's bring nothing back
	if result, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, recoverTestWords(t, 0x41)), SidecarActConfirmed); err == nil {
		t.Fatalf("another person's words: %+v", result)
	}
	phone.expectRestored("after wrong words", StorageRestoredWords)

	filed := recover()
	if filed.Entry == nil {
		// the post's own error, which a recovery keeps to its log since the statement goes again
		record, err := loadSidecarRecoveryRecord(phone.sidecar.currentCoreSecrets())
		if err != nil {
			t.Fatal(err)
		}
		store, err := phone.sidecar.storageRestoredRecovery(t.Context())
		if err != nil || store == nil {
			t.Fatalf("the restored store: %v, %v", store, err)
		}
		_, err = store.postRecovery(t.Context(), record.StoreSigned)
		t.Fatalf("the words' statement did not reach the restored store: %v", err)
	}
	if filed.Phase != SidecarRecoveryPending || filed.MemberId != loss.net.ownerMemberId ||
		filed.ActivatesAfter.Before(phone.clock.Now().Add(DefaultConfigRecoverySettings().Window)) {
		t.Fatalf("filed: %+v", filed)
	}
	phone.expectRestored("filed", StorageRestoredWindow)
	phone.pass()
	if inUse := phone.inUse(); bytes.Equal(inUse.GenesisSha256, lostGenesis) {
		t.Fatal("the restored store is in use inside the window")
	}

	// the window outlasts a restart
	phone.reopen()
	phone.expectRestored("opened again inside the window", StorageRestoredWindow)
	if again := recover(); again.Phase != SidecarRecoveryPending || !again.ActivatesAfter.Equal(filed.ActivatesAfter) {
		t.Fatalf("read again: %+v, want %+v", again, filed)
	}
	phone.clock.advance(DefaultConfigRecoverySettings().Window + time.Minute)
	restored, _ = phone.component.restoredService()
	if err := restored.logTicks.activate(t.Context(), filed.StatementId); err != nil {
		t.Fatal(err)
	}
	// the host's follower, which this fixture drives, reads the log the phone then holds itself
	settings, device := phone.sidecar.storageJoinSettings()
	record, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := phone.sidecar.storageJoinRead(t.Context(), phone.networkId, storageRestoredEntry(phone.device.sidecarId, record.StoreRestored), settings, device)
	if err != nil {
		t.Fatal(err)
	}
	phone.holders.stateLock.Lock()
	phone.holders.stores[phone.device.sidecarId] = &storageJoinTestStore{log: verified.log}
	phone.holders.stateLock.Unlock()
	// opened again, the phone has not read its own island's log yet: that island stays in use, or what it holds would be
	// left there with nothing to say so
	if err := persistSidecarAnchor(phone.sidecar.currentCoreSecrets(), &SidecarAnchor{
		GenesisSha256: storageJoinTestGenesis(phone.own), Source: SidecarAnchorFirstUse,
	}); err != nil {
		t.Fatal(err)
	}
	own := phone.sidecar.authority()
	phone.sidecar.setAuthority(nil)
	phone.pass()
	if inUse := phone.inUse(); bytes.Equal(inUse.GenesisSha256, lostGenesis) {
		t.Fatal("the restored store is in use before the phone read its own island's log")
	}
	phone.sidecar.setAuthority(own)
	phone.pass()

	inUse := phone.inUse()
	if inUse.Mode != StorageModeIsland || *inUse.HolderId != phone.device.sidecarId || !bytes.Equal(inUse.GenesisSha256, lostGenesis) {
		t.Fatalf("once admitted InUse is %+v, the join %+v", inUse, phone.sidecar.StoreJoinStatus())
	}
	phone.expectRestored("in use", "")
	// the words again are for this store's own log now, which admitted the phone. Its follower cannot stand before the
	// words give it the store's keys, so the log is the joining one: on to the anchor, which this fixture's reading of
	// the log cannot serve, and no longer an answer that the statement waits
	phone.sidecar.setAuthority(nil)
	defer phone.sidecar.InstallRecovery(&SidecarRecoveryArgs{
		Groups: struct{ SidecarRecoveryGroups }{}, Heads: struct{ SidecarRecoveryHeads }{},
		JoiningAuthority: func() SidecarAuthority {
			return &storageJoinRecoveryStore{sidecar: phone.sidecar, log: verified.log}
		},
	})()
	if again, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, loss.words), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryUnavailable) {
		t.Fatalf("the words in the store in use: %+v, %v", again, err)
	}
	directory := StorageStoreDirectoryName(phone.networkId, lostGenesis)
	current := phone.component.Service()
	if beside, _ := phone.component.restoredService(); beside != nil || current == nil || current.Directory() != directory {
		t.Fatalf("the store in use is %v, one beside it %v", current, beside)
	}
	for key, content := range loss.objects {
		if read, ok := storageRestoreTestObject(t, current, key); !ok || !bytes.Equal(read, content) {
			t.Fatalf("%s is not in the store in use", key)
		}
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRestoreInUse) {
		t.Fatalf("giving up the store in use: %v", err)
	}

	// a restart opens that store and no other
	phone.reopen()
	if current := phone.component.Service(); current == nil || current.Directory() != directory {
		t.Fatalf("after a restart the store in use is %v", current)
	}
}
