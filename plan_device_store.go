//go:build !ios_extension && !sidecar_http

// Where a plan's logins are kept (DESIGN-COMPUTE §30.6): in the sealed state of the device that signed in, and nowhere
// else. The companies let an app keep a person's tokens on that person's device alone, so each device signs in for
// itself, and there is no copy to share, to recover or to replace.
//
//	file      plan-logins/<id>.json: the member and the device it belongs to, a version and the login, a connection of
//	          kind plan (plan_login.go) as the connection store writes it
//	sealed    twice: the file by the device's own state (state_store.go), and each token inside it to a key that stays
//	          in this device's keychain and is no ReaderKey, so nobody else can seal to it or be sealed to beside it
//	who       the person's own approval-capable device, or their enrolled page of ur.io: never a tagged device, a rented
//	          or cloud computer, a read-only or temporary device, or another member. A file of another member or another
//	          device, as after a restored backup, is not read
//	shared    no plan's login reaches a repo: deviceSealSidecarStore.write refuses one (planDeviceOnly), and the keeper
//	          seals none for another device
//
// It serves the connection store its two ports (connectionRepos and deviceSealHost), so a plan's login takes that
// store's format, checks, conflict rules and secret matcher. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The directory and file class of this device's plan logins, the keychain's namespace and name of their seal's key, the
// file's ending and its format: identifiers.
const (
	planDeviceDirectory          = "plan-logins"
	planDeviceClass              = "plan-logins"
	planDeviceSealKeyName        = "seal-key"
	planDeviceFileSuffix         = ".json"
	planDeviceFormat      uint32 = 1
	// hpke.MLKEM768X25519's seed
	planDeviceSeedByteCount = 32
)

// The seal's key never lapses: past any clock, within what the entry's JSON holds.
var planDeviceSealKeyEnd = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)

// A plan's login on its way to a place that other devices or our servers can reach.
var ErrPlanDeviceOnly = errors.New("plans: a plan's login stays on the device that signed in")

// Whether write would put a plan's login where another device could read it.
func planDeviceOnly(write *deviceSealWrite) bool {
	if write == nil || write.Remove || write.Path != connectionFileName {
		return false
	}
	record := struct {
		Kind ConnectionKind  `json:"kind"`
		Plan json.RawMessage `json:"plan"`
	}{}
	return json.Unmarshal(write.Content, &record) != nil || record.Kind == ConnectionKindPlan || len(record.Plan) != 0
}

// One login's file.
type planDeviceFile struct {
	Format    uint32          `json:"format"`
	MemberId  Id              `json:"member_id"`
	SidecarId Id              `json:"sidecar_id"`
	Version   uint64          `json:"version"`
	Login     json.RawMessage `json:"login"`
}

// This device's plan logins as the connection store's repos: see the file header.
type planDeviceRepos struct {
	// This device; an error where it may hold no plan's login.
	self  func() (*deviceSealSelf, error)
	store func() (SidecarStore, error)
	// told after a login was written or deleted here
	changed func()
	// the longest file read
	maxByteCount int

	stateLock sync.Mutex
	// made and not yet written, by the member that made them
	made map[Id]Id
}

// err of this device's own store, for the person as ErrPlanDeviceStore.
func planDeviceStoreError(err error) error {
	return fmt.Errorf("%w: %w", ErrPlanDeviceStore, err)
}

// The file of repoId, nil for none or for one of another member or device. Call it with stateLock held.
func (self *planDeviceRepos) readWithLock(repoId Id) (*planDeviceFile, error) {
	me, err := self.self()
	if err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, planDeviceStoreError(err)
	}
	reader, err := store.Open(repoId.String() + planDeviceFileSuffix)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, planDeviceStoreError(err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, int64(self.maxByteCount)+1))
	if err != nil {
		return nil, planDeviceStoreError(err)
	}
	file := &planDeviceFile{}
	if self.maxByteCount < len(content) || json.Unmarshal(content, file) != nil || file.Format != planDeviceFormat || file.Version == 0 {
		return nil, fmt.Errorf("%w: a plan's login on this device", errDeviceSealFormat)
	}
	if me.MemberId == nil || file.MemberId != *me.MemberId || file.SidecarId != me.SidecarId {
		return nil, nil
	}
	return file, nil
}

// See deviceSealStore: the ids of memberId's logins on this device.
func (self *planDeviceRepos) secretRepos(memberId Id) ([]Id, error) {
	store, err := self.store()
	if err != nil {
		return nil, planDeviceStoreError(err)
	}
	entries, err := store.List("")
	if err != nil {
		return nil, planDeviceStoreError(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoIds := []Id{}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name, planDeviceFileSuffix)
		repoId, err := ParseId(name)
		if !ok || err != nil {
			continue
		}
		file, err := self.readWithLock(repoId)
		if errors.Is(err, errDeviceSealFormat) {
			// one that doesn't read is no login, and signing in again makes a new one
			continue
		}
		if err != nil {
			return nil, err
		}
		if file != nil && file.MemberId == memberId {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds, nil
}

// See deviceSealStore: connection.json, the one path a login has.
func (self *planDeviceRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	if path != connectionFileName {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock(repoId)
	if err != nil || file == nil {
		return nil, err
	}
	if maxByteCount < len(file.Login) {
		return nil, fmt.Errorf("%w: a plan's login is longer than %d bytes", errDeviceSealFormat, maxByteCount)
	}
	return &deviceSealFile{Content: file.Login, Version: file.Version, SignerSidecarId: file.SidecarId}, nil
}

// See deviceSealStore: a login has no second file, so no device asks for it here.
func (self *planDeviceRepos) listFiles(ctx context.Context, repoId Id, directory string) ([]string, error) {
	return []string{}, nil
}

// See deviceSealStore: held to the version read, as a repo's write is.
func (self *planDeviceRepos) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) (err error) {
	if len(writes) != 1 || writes[0] == nil || writes[0].Remove || writes[0].Path != connectionFileName {
		return ErrPlanDeviceOnly
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	connection, err := parseConnectionRecord(writes[0].Content)
	if err != nil {
		return err
	}
	if connection.Kind != ConnectionKindPlan {
		return ErrConnectionRefused
	}
	me, err := self.self()
	if err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return planDeviceStoreError(err)
	}
	// after stateLock is let go
	defer func() {
		if err == nil {
			self.changed()
		}
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	standing, err := self.readWithLock(repoId)
	if err != nil {
		return err
	}
	version := uint64(0)
	if standing != nil {
		version = standing.Version
	} else if owner, ok := self.made[repoId]; !ok || me.MemberId == nil || owner != *me.MemberId {
		return fmt.Errorf("%w: the login was ended", errDeviceSealConflict)
	}
	if version != writes[0].IfVersion {
		return fmt.Errorf("%w: the login moved", errDeviceSealConflict)
	}
	content, err := json.Marshal(&planDeviceFile{
		Format: planDeviceFormat, MemberId: *me.MemberId, SidecarId: me.SidecarId, Version: version + 1, Login: writes[0].Content,
	})
	if err != nil {
		return err
	}
	writer, err := store.Create(repoId.String() + planDeviceFileSuffix)
	if err != nil {
		return planDeviceStoreError(err)
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return planDeviceStoreError(err)
	}
	if err := writer.Commit(); err != nil {
		return planDeviceStoreError(err)
	}
	delete(self.made, repoId)
	return nil
}

// See connectionRepos: an id, for a file that its first write makes.
func (self *planDeviceRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	me, err := self.self()
	if err != nil {
		return Id{}, err
	}
	if !confirmed || me.MemberId == nil || *me.MemberId != memberId {
		return Id{}, ErrConnectionUnconfirmed
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoId := NewId()
	self.made[repoId] = memberId
	return repoId, nil
}

// See connectionRepos.
func (self *planDeviceRepos) deleteRepo(ctx context.Context, repoId Id) (err error) {
	store, err := self.store()
	if err != nil {
		return planDeviceStoreError(err)
	}
	// after stateLock is let go
	defer func() {
		if err == nil {
			self.changed()
		}
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.made, repoId)
	return store.Remove(repoId.String() + planDeviceFileSuffix)
}

// repoId as the seal's host states it; nil for none.
func (self *planDeviceRepos) repo(repoId Id) (*deviceSealRepo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if owner, ok := self.made[repoId]; ok {
		return &deviceSealRepo{Kind: protocol.RepoKind_REPO_KIND_SECRET, OwnerMemberId: &owner}, nil
	}
	file, err := self.readWithLock(repoId)
	if err != nil || file == nil {
		return nil, err
	}
	owner := file.MemberId
	return &deviceSealRepo{Kind: protocol.RepoKind_REPO_KIND_SECRET, OwnerMemberId: &owner}, nil
}

// The seal's host for the logins above: this device alone, with a key of its own.
type planDeviceHost struct {
	repos   *planDeviceRepos
	secrets func() (SidecarSecrets, error)

	keyLock sync.Mutex
}

// See deviceSealHost.
func (self *planDeviceHost) self() (*deviceSealSelf, error) {
	return self.repos.self()
}

// See deviceSealHost.
func (self *planDeviceHost) repo(repoId Id) (*deviceSealRepo, error) {
	return self.repos.repo(repoId)
}

// See deviceSealHost: no device but this one.
func (self *planDeviceHost) consented(device Id, memberId Id) (bool, error) {
	me, err := self.repos.self()
	if err != nil {
		return false, err
	}
	return device == me.SidecarId && me.MemberId != nil && *me.MemberId == memberId, nil
}

// See deviceSealHost: none, for no value here is sealed for another.
func (self *planDeviceHost) devices(memberId Id) ([]Id, error) {
	return nil, nil
}

// See deviceSealHost: self refuses on one.
func (self *planDeviceHost) enclave(device Id) (bool, error) {
	return false, nil
}

// See deviceSealHost.
func (self *planDeviceHost) identityKey(device Id) ([]byte, error) {
	return nil, nil
}

// See deviceSealHost: nothing is served for another device.
func (self *planDeviceHost) servedReaderKeys(ctx context.Context, repoId Id, devices []Id) ([]*bridge.Signed, error) {
	return make([]*bridge.Signed, len(devices)), nil
}

// See deviceSealHost.
func (self *planDeviceHost) heldReaderKeys() ([][]byte, error) {
	return nil, nil
}

// See deviceSealHost.
func (self *planDeviceHost) holdReaderKeys(keySha256s [][]byte) error {
	return nil
}

// The seal's key, made at the first use and kept in this device's keychain: its private half and its public key's
// SHA-256.
func (self *planDeviceHost) key() (hpke.PrivateKey, []byte, error) {
	self.keyLock.Lock()
	defer self.keyLock.Unlock()
	secrets, err := self.secrets()
	if err != nil {
		return nil, nil, err
	}
	seed, err := secrets.Get(planDeviceSealKeyName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		seed = make([]byte, planDeviceSeedByteCount)
		if _, err = rand.Read(seed); err == nil {
			err = secrets.Put(planDeviceSealKeyName, seed)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	testHookSecret(deviceSealSecretKind, seed)
	privateKey, err := LoadGkmReaderKey(seed)
	if err != nil {
		return nil, nil, err
	}
	keySha256 := sha256.Sum256(privateKey.PublicKey().Bytes())
	return privateKey, keySha256[:], nil
}

// See deviceSealHost: the one key, which never lapses, since only this device seals to it.
func (self *planDeviceHost) ownReaderKeys() ([]*deviceSealOwnKey, error) {
	privateKey, keySha256, err := self.key()
	if err != nil {
		return nil, err
	}
	return []*deviceSealOwnKey{{
		KeySha256: keySha256, PublicKey: privateKey.PublicKey().Bytes(),
		SignedAt: time.UnixMilli(0), NotAfter: planDeviceSealKeyEnd, Uploaded: true,
	}}, nil
}

// See deviceSealHost.
func (self *planDeviceHost) ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	privateKey, ownSha256, err := self.key()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(keySha256, ownSha256) {
		return nil, ErrGkmKeyMissing
	}
	return privateKey, nil
}

// This device as one that may hold a plan's login: see the file header's who row.
func (self *Sidecar) planDeviceSelf(host *deviceSealSidecarHost) (*deviceSealSelf, error) {
	me, err := host.self()
	if err != nil {
		return nil, err
	}
	if modelEgressInPage {
		if !self.planPageMember(me) {
			return nil, ErrDeviceSealRefused
		}
		me.Platform = DeviceSealPlatformPage
		return me, nil
	}
	capable, err := self.connectApprovalCapable()
	if err != nil {
		return nil, err
	}
	return planDeviceHolder(me, capable, self.webFetchEnclave())
}

// me where it may hold a plan's login: a member's approval-capable device, so none that is tagged, rented, temporary or
// read_only (AclState.ApprovalCapable), and never an enclave's.
func planDeviceHolder(me *deviceSealSelf, capable bool, enclave bool) (*deviceSealSelf, error) {
	if !capable || enclave || me == nil || me.MemberId == nil {
		return nil, ErrConnectionRefused
	}
	return me, nil
}

// What a plan's connections on this device stand on, each read at use.
type planDeviceArgs struct {
	// This device; an error where it may hold no plan's login.
	Self func() (*deviceSealSelf, error)
	// The logins' directory in this device's sealed state, and its keychain's namespace.
	Files   func() (SidecarStore, error)
	Secrets func() (SidecarSecrets, error)
	// Told after a login was written or deleted here.
	Changed func()
}

// store, made anew, with its repos and its seal this device's own: see the file header.
func planConnectionStoreOf(store *ConnectionStore, args *planDeviceArgs) *ConnectionStore {
	repos := &planDeviceRepos{self: args.Self, store: args.Files, changed: args.Changed,
		maxByteCount: 2 * store.settings.Seal.RecordMaxByteCount, made: map[Id]Id{}}
	sealer := &DeviceSealer{host: &planDeviceHost{repos: repos, secrets: args.Secrets}, settings: store.sealer.settings, clock: store.sealer.clock}
	if sidecarEnrolledPageLeg {
		sealer.pagePurpose = planPagePurpose
	}
	store.sealer, store.repos, store.poke = sealer, repos, func() {}
	return store
}

// This device's plan logins as a connection store, registered with the secret matcher as the shared one is.
func newPlanConnectionStore(sidecar *Sidecar) (*ConnectionStore, error) {
	store, err := newSidecarConnectionStore(sidecar)
	if err != nil {
		return nil, err
	}
	shared, ok := store.sealer.host.(*deviceSealSidecarHost)
	if !ok {
		return nil, errors.New("plans: no device to keep a login on")
	}
	return planConnectionStoreOf(store, &planDeviceArgs{
		Self: func() (*deviceSealSelf, error) { return sidecar.planDeviceSelf(shared) },
		Files: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(planDeviceDirectory, planDeviceClass)
		},
		Secrets: func() (SidecarSecrets, error) { return shared.keychainNamespace(planDeviceDirectory) },
		Changed: func() { sidecar.emitEvent(SidecarEvent{Kind: SidecarEventPlanChanged}) },
	}), nil
}
