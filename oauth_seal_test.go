//go:build !ios_extension && !sidecar_http

// The seal of a credential to each device of its member (DESIGN-COMPUTE §25.6, Q-CONN-15, D-CONN-13, as QD-1659 amends them;
// CONN-M13-01): its round trip and vectors, who opens none of it, a Team's audit reader and a tagged sidecar, and another
// platform's device, which holds it but uses none, on a world of real HPKE-XWing seals to ReaderKeys signed by each device's
// identity key and checked as gkm serves them.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/oauth/seal/vectors.json
var deviceSealVectorsJson []byte

var updateDeviceSealVectors = flag.Bool("update-device-seal-vectors", false, "rewrite testdata/oauth/seal/vectors.json")

// One file of a test repo.
type testDeviceSealFile struct {
	content []byte
	version uint64
	// the sidecar whose push put it there; none for a test's own put
	signer Id
}

// One secret repo of a test's world.
type testDeviceSealRepo struct {
	owner   Id
	kind    protocol.RepoKind
	deleted bool
	files   map[string]*testDeviceSealFile
	// the repo's last path version given
	version uint64
	// what every read of the repo ends with, nil for one that answers
	readErr error
}

// One ReaderKey a test device signed.
type testDeviceSealKey struct {
	private  hpke.PrivateKey
	signed   *bridge.Signed
	sha256   []byte
	signedAt time.Time
	notAfter time.Time
	uploaded bool
	erased   bool
}

// The world a member's devices and the sidecars beside them share, as their hosts see it: consent, each device's
// ReaderKeys and the newest one gkm serves, and the secret repos with their files. Safe for concurrent use; its hook
// runs with no lock held.
type testDeviceSealWorld struct {
	t     testing.TB
	clock *testEnvelopeClock

	stateLock  sync.Mutex
	devices    map[Id]*testDeviceSealDevice
	consentIds map[Id][]Id
	// the devices that are enclaves' incarnations
	enclaveIds []Id
	// those of them that may use provider keys, and those revoked for a compromise (provider_key_enclave_test.go)
	keyEnclaveIds, brokenEnclaveIds []Id
	// the devices whose admission no writer has read yet, so a new value is not sealed for them unasked
	unseenIds  map[Id]bool
	repos      map[Id]*testDeviceSealRepo
	writeCount int
	// runs before each write is judged, with no lock held; nil for none
	beforeWrite func(repoId Id, writer Id)
}

func newTestDeviceSealWorld(t testing.TB) *testDeviceSealWorld {
	return &testDeviceSealWorld{
		t:          t,
		clock:      newTestEnvelopeClock(),
		devices:    map[Id]*testDeviceSealDevice{},
		consentIds: map[Id][]Id{},
		unseenIds:  map[Id]bool{},
		repos:      map[Id]*testDeviceSealRepo{},
	}
}

// One sidecar of the world: its host, its store, its seal and its keeper.
type testDeviceSealDevice struct {
	world    *testDeviceSealWorld
	id       Id
	member   *Id
	readOnly bool
	platform DeviceSealPlatform
	signer   *gkmTestSigner
	// newest last, guarded by the world's stateLock
	keys []*testDeviceSealKey
	// the hold record, nil before the first; guarded by the world's stateLock
	holds [][]byte

	sealer *DeviceSealer
	keeper *DeviceSealKeeper
}

// What a test device is.
type testDeviceSealDeviceArgs struct {
	// The member its admission names, a tagged sidecar's sponsor; nil for none.
	member *Id
	// Consented for member.
	consented bool
	// Desktop where empty.
	platform DeviceSealPlatform
	readOnly bool
}

// The record kind the tests keep: a label and its sealed values.
type testDeviceSealRecord struct {
	Label   string                `json:"label"`
	Secrets []*DeviceSealedSecret `json:"secrets"`
}

func (self *testDeviceSealRecord) SealedSecrets() []*DeviceSealedSecret {
	return self.Secrets
}

func (self *testDeviceSealRecord) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// The test kind's file.
const testDeviceSealRecordFile = "record.json"

// The kind every test keeper keeps.
func testDeviceSealKind() *DeviceSealRecordKind {
	return &DeviceSealRecordKind{
		FileName: testDeviceSealRecordFile,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			record := &testDeviceSealRecord{}
			if err := json.Unmarshal(content, record); err != nil {
				return nil, err
			}
			return record, nil
		},
	}
}

// A new sidecar of the world with its first ReaderKey, uploaded.
func (self *testDeviceSealWorld) device(args *testDeviceSealDeviceArgs) *testDeviceSealDevice {
	if args == nil {
		args = &testDeviceSealDeviceArgs{}
	}
	// the device's identity seed, sized by the signing seam; gkmTestSigner holds the key it makes
	seed := make([]byte, bridge.SigningSeedByteCount)
	if _, err := rand.Read(seed); err != nil {
		self.t.Fatal(err)
	}
	id := NewId()
	device := &testDeviceSealDevice{
		world:    self,
		id:       id,
		member:   args.member,
		readOnly: args.readOnly,
		platform: args.platform,
		signer:   &gkmTestSigner{sidecarId: id, privateKey: ed25519.NewKeyFromSeed(seed)},
	}
	if device.platform == "" {
		device.platform = DeviceSealPlatformDesktop
	}
	sealer, err := newDeviceSealer(&deviceSealerArgs{Host: device, Clock: self.clock})
	if err != nil {
		self.t.Fatal(err)
	}
	device.sealer = sealer
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: sealer,
		Store:  device,
		Kinds:  []*DeviceSealRecordKind{testDeviceSealKind()},
		Clock:  self.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	device.keeper = keeper
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.devices[id] = device
		if args.consented && args.member != nil {
			self.consentIds[*args.member] = append(self.consentIds[*args.member], id)
		}
	}()
	device.newReaderKey()
	return device
}

// Takes device off memberId's consented devices: a revocation, a withdrawn consent.
func (self *testDeviceSealWorld) withdraw(memberId Id, device Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.consentIds[memberId] = slices.DeleteFunc(self.consentIds[memberId], func(listed Id) bool { return listed == device })
}

// Puts device back among memberId's consented devices: approved again.
func (self *testDeviceSealWorld) consent(memberId Id, device Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.consentIds[memberId] = append(self.consentIds[memberId], device)
}

// Leaves devices out of what a writer reads of its member's devices, as where they joined while it wrote: a value sealed
// from here on reaches each by its ask alone.
func (self *testDeviceSealWorld) unseen(devices ...Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, device := range devices {
		self.unseenIds[device] = true
	}
}

// Lets writers read devices again: a value sealed from here on is sealed for each that is consented.
func (self *testDeviceSealWorld) seen(devices ...Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, device := range devices {
		delete(self.unseenIds, device)
	}
}

// A new owner-bound secret repo of memberId's.
func (self *testDeviceSealWorld) newRepo(memberId Id) Id {
	repoId := NewId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repos[repoId] = &testDeviceSealRepo{owner: memberId, kind: protocol.RepoKind_REPO_KIND_SECRET, files: map[string]*testDeviceSealFile{}}
	return repoId
}

// Puts content at path, as another writer's push would.
func (self *testDeviceSealWorld) put(repoId Id, path string, content []byte) {
	self.putAs(repoId, path, content, Id{})
}

// Puts content at path as signer's push would.
func (self *testDeviceSealWorld) putAs(repoId Id, path string, content []byte, signer Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repos[repoId]
	repo.version += 1
	repo.files[path] = &testDeviceSealFile{content: bytes.Clone(content), version: repo.version, signer: signer}
}

// The sidecar whose push put the file at path there; none for no file.
func (self *testDeviceSealWorld) signer(repoId Id, path string) Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file := self.repos[repoId].files[path]
	if file == nil {
		return Id{}
	}
	return file.signer
}

// Puts record as the repo's record.
func (self *testDeviceSealWorld) putRecord(repoId Id, record *testDeviceSealRecord) {
	content, err := json.Marshal(record)
	if err != nil {
		self.t.Fatal(err)
	}
	self.put(repoId, testDeviceSealRecordFile, content)
}

// The repo's record, parsed; nil for none.
func (self *testDeviceSealWorld) record(repoId Id) *testDeviceSealRecord {
	content := self.file(repoId, testDeviceSealRecordFile)
	if content == nil {
		return nil
	}
	record := &testDeviceSealRecord{}
	if err := json.Unmarshal(content, record); err != nil {
		self.t.Fatalf("the record of %s: %v", repoId, err)
	}
	return record
}

// A file's bytes, nil for none.
func (self *testDeviceSealWorld) file(repoId Id, path string) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file := self.repos[repoId].files[path]
	if file == nil {
		return nil
	}
	return bytes.Clone(file.content)
}

// The ask of sidecarId the repo holds, parsed; nil for none.
func (self *testDeviceSealWorld) ask(repoId Id, sidecarId Id) *DeviceSealAsk {
	content := self.file(repoId, DeviceSealAskPath(sidecarId))
	if content == nil {
		return nil
	}
	ask := &DeviceSealAsk{}
	if err := json.Unmarshal(content, ask); err != nil {
		self.t.Fatal(err)
	}
	return ask
}

// Plants device's ask in the repo, as its own write would have put it there.
func (self *testDeviceSealWorld) plantAsk(repoId Id, device *testDeviceSealDevice) {
	self.plantAskAs(repoId, device, device.id)
}

// Plants an ask naming device, its platform and its newest key, as signer's push would put it there.
func (self *testDeviceSealWorld) plantAskAs(repoId Id, device *testDeviceSealDevice, signer Id) {
	key := device.newestKey()
	content, err := json.Marshal(&DeviceSealAsk{
		Format:          deviceSealAskFormat,
		SidecarId:       device.id,
		Platform:        device.platform,
		ReaderKeySha256: hex.EncodeToString(key.sha256),
		AskedAtMs:       self.clock.Now().UnixMilli(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.putAs(repoId, DeviceSealAskPath(device.id), content, signer)
}

// How many writes the world took.
func (self *testDeviceSealWorld) writes() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writeCount
}

// Every file's bytes in the world, for a scan.
func (self *testDeviceSealWorld) everything() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	everything := [][]byte{}
	for _, repo := range self.repos {
		for _, file := range repo.files {
			everything = append(everything, bytes.Clone(file.content))
		}
	}
	return everything
}

// A new ReaderKey for the device, signed an hour after its last and uploaded: its newest.
func (self *testDeviceSealDevice) newReaderKey() *testDeviceSealKey {
	self.world.clock.Advance(time.Hour)
	now := self.world.clock.Now()
	signed, private, err := NewGkmReaderKey(self.id, now, now.Add(GkmReaderKeyLifetime), self.signer.sign)
	if err != nil {
		self.world.t.Fatal(err)
	}
	sum := sha256.Sum256(private.PublicKey().Bytes())
	key := &testDeviceSealKey{private: private, signed: signed, sha256: sum[:], signedAt: now, notAfter: now.Add(GkmReaderKeyLifetime), uploaded: true}
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.keys = append(self.keys, key)
	return key
}

// The device's newest ReaderKey.
func (self *testDeviceSealDevice) newestKey() *testDeviceSealKey {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return self.keys[len(self.keys)-1]
}

// Erases a key's private half, as upkeep does 30 days past its not_after.
func (self *testDeviceSealDevice) erase(key *testDeviceSealKey) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	key.erased = true
}

// A new record in repoId holding one value of purpose and platform, sealed for this device alone, as a connection's
// first write was before the member's other devices joined.
func (self *testDeviceSealDevice) save(repoId Id, purpose string, platform DeviceSealPlatform, value []byte) {
	secret := &DeviceSealedSecret{Purpose: purpose, Platform: platform}
	if err := secret.Seal(context.Background(), self.sealer, repoId, value); err != nil {
		self.world.t.Fatal(err)
	}
	for _, holder := range secret.Holders() {
		if holder != self.id {
			secret.dropEntry(holder)
		}
	}
	self.world.putRecord(repoId, &testDeviceSealRecord{Label: "personal", Secrets: []*DeviceSealedSecret{secret}})
}

// The value of the record's secret at index for this device, as it stands in the world.
func (self *testDeviceSealDevice) open(repoId Id, index int) ([]byte, error) {
	record := self.world.record(repoId)
	if record == nil || len(record.Secrets) <= index {
		return nil, errors.New("no such secret")
	}
	value, _, err := record.Secrets[index].Open(context.Background(), self.sealer, repoId)
	return value, err
}

// One sync of repoId by this device's keeper.
func (self *testDeviceSealDevice) sync(repoId Id) *DeviceSealRepoSync {
	result, err := self.keeper.SyncRepo(context.Background(), repoId)
	if err != nil {
		self.world.t.Fatalf("a sync by %s: %v", self.id, err)
	}
	return result
}

func (self *testDeviceSealDevice) self() (*deviceSealSelf, error) {
	me := &deviceSealSelf{SidecarId: self.id, ReadOnly: self.readOnly, Platform: self.platform}
	if self.member != nil {
		memberId := *self.member
		me.MemberId = &memberId
	}
	return me, nil
}

func (self *testDeviceSealDevice) repo(repoId Id) (*deviceSealRepo, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo := self.world.repos[repoId]
	if repo == nil {
		return nil, nil
	}
	owner := repo.owner
	return &deviceSealRepo{Kind: repo.kind, OwnerMemberId: &owner, Deleted: repo.deleted}, nil
}

func (self *testDeviceSealDevice) consented(device Id, memberId Id) (bool, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return slices.Contains(self.world.consentIds[memberId], device), nil
}

func (self *testDeviceSealDevice) enclave(device Id) (bool, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return slices.Contains(self.world.enclaveIds, device), nil
}

// The page Workers of a world are its page devices.
func (self *testDeviceSealDevice) devices(memberId Id) ([]Id, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	devices := []Id{}
	for id, device := range self.world.devices {
		if device.member != nil && *device.member == memberId && device.platform != DeviceSealPlatformPage && !device.readOnly && !self.world.unseenIds[id] {
			devices = append(devices, id)
		}
	}
	slices.SortFunc(devices, Id.Cmp)
	return devices, nil
}

func (self *testDeviceSealDevice) identityKey(device Id) ([]byte, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	other := self.world.devices[device]
	if other == nil {
		return nil, nil
	}
	return other.signer.publicKey(), nil
}

// gkm serves each device's newest uploaded key.
func (self *testDeviceSealDevice) servedReaderKeys(ctx context.Context, repoId Id, devices []Id) ([]*bridge.Signed, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	served := []*bridge.Signed{}
	for _, device := range devices {
		var newest *bridge.Signed
		if other := self.world.devices[device]; other != nil {
			for _, key := range other.keys {
				if key.uploaded {
					newest = key.signed
				}
			}
		}
		served = append(served, newest)
	}
	return served, nil
}

func (self *testDeviceSealDevice) ownReaderKeys() ([]*deviceSealOwnKey, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	keys := []*deviceSealOwnKey{}
	for _, key := range self.keys {
		if !key.erased {
			keys = append(keys, &deviceSealOwnKey{
				KeySha256: bytes.Clone(key.sha256),
				PublicKey: key.private.PublicKey().Bytes(),
				SignedAt:  key.signedAt,
				NotAfter:  key.notAfter,
				Uploaded:  key.uploaded,
			})
		}
	}
	return keys, nil
}

func (self *testDeviceSealDevice) ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	for _, key := range self.keys {
		if !key.erased && bytes.Equal(key.sha256, keySha256) {
			return key.private, nil
		}
	}
	return nil, ErrGkmKeyMissing
}

func (self *testDeviceSealDevice) heldReaderKeys() ([][]byte, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	holds := [][]byte{}
	for _, held := range self.holds {
		holds = append(holds, bytes.Clone(held))
	}
	return holds, nil
}

func (self *testDeviceSealDevice) holdReaderKeys(keySha256s [][]byte) error {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.holds = [][]byte{}
	for _, held := range keySha256s {
		self.holds = append(self.holds, bytes.Clone(held))
	}
	return nil
}

// The hold record's keys, as hex.
func (self *testDeviceSealDevice) heldHex() []string {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	held := []string{}
	for _, keySha256 := range self.holds {
		held = append(held, hex.EncodeToString(keySha256))
	}
	slices.Sort(held)
	return held
}

func (self *testDeviceSealDevice) secretRepos(memberId Id) ([]Id, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repoIds := []Id{}
	for repoId, repo := range self.world.repos {
		if repo.owner == memberId && repo.kind == protocol.RepoKind_REPO_KIND_SECRET && !repo.deleted {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds, nil
}

func (self *testDeviceSealDevice) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	if err := self.world.repos[repoId].readErr; err != nil {
		return nil, err
	}
	file := self.world.repos[repoId].files[path]
	if file == nil {
		return nil, nil
	}
	if maxByteCount < len(file.content) {
		return nil, errDeviceSealFormat
	}
	return &deviceSealFile{Content: bytes.Clone(file.content), Version: file.version, SignerSidecarId: file.signer}, nil
}

func (self *testDeviceSealDevice) listFiles(ctx context.Context, repoId Id, directory string) ([]string, error) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	names, prefix := []string{}, directory+"/"
	if directory == "" {
		prefix = ""
	}
	for path := range self.world.repos[repoId].files {
		if name, found := strings.CutPrefix(path, prefix); found && !strings.Contains(name, "/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// One push: refused for a sidecar that may not write the repo, a conflict where any path moved past its IfVersion.
func (self *testDeviceSealDevice) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, _ *evsSecretWriteHead) error {
	self.world.stateLock.Lock()
	beforeWrite := self.world.beforeWrite
	self.world.stateLock.Unlock()
	if beforeWrite != nil {
		beforeWrite(repoId, self.id)
	}
	if err := ctx.Err(); err != nil {
		// a write whose call ended meanwhile does not land, as over the network
		return err
	}
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo := self.world.repos[repoId]
	if self.readOnly || !slices.Contains(self.world.consentIds[repo.owner], self.id) {
		self.world.t.Errorf("%s wrote a repo it may not write", self.id)
		return errors.New("not a writer of the repo")
	}
	for _, write := range writes {
		standing := uint64(0)
		if file := repo.files[write.Path]; file != nil {
			standing = file.version
		}
		if standing != write.IfVersion {
			return errDeviceSealConflict
		}
	}
	for _, write := range writes {
		repo.version += 1
		if write.Remove {
			delete(repo.files, write.Path)
			continue
		}
		repo.files[write.Path] = &testDeviceSealFile{content: bytes.Clone(write.Content), version: repo.version, signer: self.id}
	}
	self.world.writeCount += 1
	return nil
}

// A value's first seal opens on every device of the member at once, asked or not, a desktop's token sealed for a phone as
// well (§25.6), and on none beside them: not on another member's, a page Worker's, an unconsented one's or one whose
// ReaderKey gkm does not hold. Where gkm does not answer, the first seal is the writer's alone, and a later one, which
// would take a device its entry, is refused.
func TestDeviceSealNewValueReachesEveryDevice(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member, other := NewId(), NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos})
	keyless := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	keyless.newestKey().uploaded = false
	world.device(&testDeviceSealDeviceArgs{member: &member})
	world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage, readOnly: true})
	world.device(&testDeviceSealDeviceArgs{member: &other, consented: true})
	repoId := world.newRepo(member)
	value := []byte("the first refresh token")
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	if err := secret.Seal(ctx, desktop.sealer, repoId, value); err != nil {
		t.Fatal(err)
	}
	want := []Id{desktop.id, laptop.id, phone.id}
	slices.SortFunc(want, Id.Cmp)
	if holders := secret.Holders(); !slices.Equal(holders, want) {
		t.Fatalf("a new value sealed for %v, want %v", holders, want)
	}
	for _, device := range []*testDeviceSealDevice{desktop, laptop} {
		if opened, _, err := secret.Open(ctx, device.sealer, repoId); err != nil || !bytes.Equal(opened, value) {
			t.Errorf("%s opened %q: %v", device.id, opened, err)
		}
	}

	unanswered := errors.New("gkm did not answer")
	desktop.sealer.host = &testDeviceSealUnservedHost{deviceSealHost: desktop, err: unanswered}
	alone := &DeviceSealedSecret{Purpose: "caldav", Platform: DeviceSealPlatformAny}
	if err := alone.Seal(ctx, desktop.sealer, repoId, value); err != nil || !slices.Equal(alone.Holders(), []Id{desktop.id}) {
		t.Errorf("with gkm unanswered a first value is sealed for %v: %v", alone.Holders(), err)
	}
	if err := secret.Seal(ctx, desktop.sealer, repoId, []byte("the second refresh token")); !errors.Is(err, unanswered) || !slices.Equal(secret.Holders(), want) {
		t.Errorf("with gkm unanswered a later value is sealed for %v: %v", secret.Holders(), err)
	}
}

// A device whose gkm serves no ReaderKeys.
type testDeviceSealUnservedHost struct {
	deviceSealHost
	err error
}

// See deviceSealHost.
func (self *testDeviceSealUnservedHost) servedReaderKeys(ctx context.Context, repoId Id, devices []Id) ([]*bridge.Signed, error) {
	return nil, self.err
}

// A sealed value round-trips for the device that sealed it, a new value reaches every holder, and the info and aad bind
// the repo, the purpose and the key: moved to another repo, renamed or relabeled to another key, an entry opens under
// none.
func TestDeviceSealOpenRoundTrip(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	world.unseen(laptop.id)
	repoId := world.newRepo(member)

	first := []byte("refresh token one of the desktop client")
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	if err := secret.Seal(ctx, desktop.sealer, repoId, first); err != nil {
		t.Fatal(err)
	}
	if holders := secret.Holders(); len(holders) != 1 || holders[0] != desktop.id {
		t.Fatalf("a new value sealed for %v, before the laptop joined", holders)
	}
	opened, resealed, err := secret.Open(ctx, desktop.sealer, repoId)
	if err != nil || resealed || !bytes.Equal(opened, first) {
		t.Fatalf("the writer opened %q, %v, %v", opened, resealed, err)
	}
	if _, _, err := secret.Open(ctx, laptop.sealer, repoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("a device with no entry: %v", err)
	}

	// the laptop asks at its sync and the desktop answers at its next
	world.putRecord(repoId, &testDeviceSealRecord{Label: "personal", Secrets: []*DeviceSealedSecret{secret}})
	if result := laptop.sync(repoId); !result.Asked {
		t.Fatalf("the laptop did not ask: %+v", result)
	}
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{laptop.id}) {
		t.Fatalf("the desktop sealed for %v", result.Sealed)
	}
	if value, err := laptop.open(repoId, 0); err != nil || !bytes.Equal(value, first) {
		t.Fatalf("the laptop opened %q: %v", value, err)
	}

	// a new value is sealed for its writer and again for every holder
	second := []byte("refresh token two of the desktop client")
	record := world.record(repoId)
	if err := record.Secrets[0].Seal(ctx, desktop.sealer, repoId, second); err != nil {
		t.Fatal(err)
	}
	world.putRecord(repoId, record)
	for _, device := range []*testDeviceSealDevice{desktop, laptop} {
		if value, err := device.open(repoId, 0); err != nil || !bytes.Equal(value, second) {
			t.Errorf("%s opened %q after the new value: %v", device.id, value, err)
		}
	}

	// the info names the repo and the purpose, the aad the key
	otherRepoId := world.newRepo(member)
	if _, _, err := world.record(repoId).Secrets[0].Open(ctx, desktop.sealer, otherRepoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("an entry moved to another repo: %v", err)
	}
	renamed := world.record(repoId).Secrets[0]
	renamed.Purpose = "another-client.apps.example"
	if _, _, err := renamed.Open(ctx, desktop.sealer, repoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("an entry under another purpose: %v", err)
	}
	// the laptop's seal in the desktop's entry opens under the desktop's key no more than an entry relabeled to another
	// key of the desktop's does
	relabeled := world.record(repoId).Secrets[0]
	relabeled.Entry(desktop.id).Sealed = bytes.Clone(relabeled.Entry(laptop.id).Sealed)
	if _, _, err := relabeled.Open(ctx, desktop.sealer, repoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("the laptop's seal under the desktop's key: %v", err)
	}
	newKey := desktop.newReaderKey()
	relabeled = world.record(repoId).Secrets[0]
	relabeled.Entry(desktop.id).ReaderKeySha256 = hex.EncodeToString(newKey.sha256)
	if _, _, err := relabeled.Open(ctx, desktop.sealer, repoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("an entry relabeled to the desktop's newer key: %v", err)
	}
	clear(opened)
}

// What testdata/oauth/seal/vectors.json holds.
type testDeviceSealVectors struct {
	Label string                 `json:"label"`
	Seals []testDeviceSealVector `json:"seals"`
	// A sealed value as a record embeds it, its entries the seals'.
	Secret json.RawMessage `json:"secret"`
	// An ask and its path.
	Ask     json.RawMessage `json:"ask"`
	AskPath string          `json:"ask_path"`
}

// One seal: its inputs, info, aad and the bytes under its random stream.
type testDeviceSealVector struct {
	Name            string   `json:"name"`
	RepoId          hexBytes `json:"repo_id"`
	Purpose         string   `json:"purpose"`
	SidecarId       hexBytes `json:"sidecar_id"`
	RecipientSeed   hexBytes `json:"recipient_seed"`
	ReaderKeySha256 hexBytes `json:"reader_key_sha256"`
	NotAfterMs      int64    `json:"not_after_ms"`
	Info            hexBytes `json:"info"`
	Aad             hexBytes `json:"aad"`
	Value           hexBytes `json:"value"`
	RandomSeed      uint64   `json:"random_seed"`
	Sealed          hexBytes `json:"sealed"`
}

// Bytes no other vector shares.
func testDeviceSealVectorBytes(label string, length int) []byte {
	digest := sha256.Sum256([]byte("device seal vector " + label))
	return bytes.Clone(digest[:length])
}

// The vectors, computed by this build, each seal under its own random stream.
func computeDeviceSealVectors(t *testing.T) *testDeviceSealVectors {
	t.Helper()
	vectors := &testDeviceSealVectors{Label: deviceSealInfoLabel}
	repoId := testDeviceSealVectorBytes("repo", 16)
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	for index, c := range []struct {
		name    string
		purpose string
		value   string
	}{
		{name: "desktop token", purpose: "desktop-client.apps.example", value: "a refresh token of the desktop client"},
		{name: "laptop token", purpose: "desktop-client.apps.example", value: "a refresh token of the desktop client"},
		{name: "calendar password", purpose: "caldav", value: "an app password limited to calendars"},
	} {
		vector := testDeviceSealVector{
			Name:          c.name,
			RepoId:        repoId,
			Purpose:       c.purpose,
			SidecarId:     testDeviceSealVectorBytes("sidecar "+c.name, 16),
			RecipientSeed: testDeviceSealVectorBytes("recipient "+c.name, 32),
			NotAfterMs:    1767225600000 + int64(index),
			Value:         []byte(c.value),
			RandomSeed:    uint64(index + 1),
		}
		privateKey, err := hpke.MLKEM768X25519().NewPrivateKey(vector.RecipientSeed)
		if err != nil {
			t.Fatal(err)
		}
		keySha256 := sha256.Sum256(privateKey.PublicKey().Bytes())
		vector.ReaderKeySha256 = keySha256[:]
		info, err := deviceSealInfo(Id(vector.RepoId), vector.Purpose)
		if err != nil {
			t.Fatal(err)
		}
		vector.Info = info
		vector.Aad = vector.ReaderKeySha256
		cryptotest.SetGlobalRandom(t, vector.RandomSeed)
		sealed, err := deviceSealSeal(privateKey.PublicKey(), vector.Info, vector.Aad, vector.Value)
		if err != nil {
			t.Fatal(err)
		}
		vector.Sealed = sealed
		vectors.Seals = append(vectors.Seals, vector)
		if c.purpose == secret.Purpose {
			secret.putEntry(&DeviceSealEntry{
				SidecarId:           Id(vector.SidecarId),
				ReaderKeySha256:     hex.EncodeToString(vector.ReaderKeySha256),
				ReaderKeyNotAfterMs: vector.NotAfterMs,
				Sealed:              vector.Sealed,
			})
		}
	}
	encoded, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	vectors.Secret = encoded
	askSidecarId := Id(testDeviceSealVectorBytes("sidecar asker", 16))
	ask, err := json.Marshal(&DeviceSealAsk{
		Format:          deviceSealAskFormat,
		SidecarId:       askSidecarId,
		Platform:        DeviceSealPlatformIos,
		ReaderKeySha256: hex.EncodeToString(testDeviceSealVectorBytes("asker key", 32)),
		AskedAtMs:       1767225600000,
	})
	if err != nil {
		t.Fatal(err)
	}
	vectors.Ask = ask
	vectors.AskPath = DeviceSealAskPath(askSidecarId)
	return vectors
}

// The info and aad of each seal, the seals' openings, a sealed value's and an ask's JSON and an ask's path, equal on
// this leg to testdata/oauth/seal/vectors.json. A seal's opening is the stable half: crypto/hpke keeps the right to
// change how it draws an encapsulation, so a new toolchain failing only on the seals' bytes, with every opening
// passing, means that and not a broken seal. Regenerate with -update-device-seal-vectors.
func TestDeviceSealVectors(t *testing.T) {
	computed := computeDeviceSealVectors(t)
	if *updateDeviceSealVectors {
		writeGkmVectors(t, "testdata/oauth/seal/vectors.json", computed)
		return
	}
	stored := &testDeviceSealVectors{}
	if err := json.Unmarshal(deviceSealVectorsJson, stored); err != nil {
		t.Fatal(err)
	}
	if stored.Label != deviceSealInfoLabel || len(stored.Seals) != len(computed.Seals) {
		t.Fatalf("label %q, %d seals stored, %d computed", stored.Label, len(stored.Seals), len(computed.Seals))
	}
	for index, vector := range stored.Seals {
		info, err := deviceSealInfo(Id(vector.RepoId), vector.Purpose)
		if err != nil || !bytes.Equal(info, vector.Info) {
			t.Errorf("%s: info %x: %v", vector.Name, info, err)
		}
		privateKey, err := hpke.MLKEM768X25519().NewPrivateKey(vector.RecipientSeed)
		if err != nil {
			t.Fatal(err)
		}
		keySha256 := sha256.Sum256(privateKey.PublicKey().Bytes())
		if !bytes.Equal(keySha256[:], vector.ReaderKeySha256) || !bytes.Equal(vector.Aad, vector.ReaderKeySha256) {
			t.Errorf("%s: the aad is not the ReaderKey's SHA-256", vector.Name)
		}
		opened, err := deviceSealOpen(privateKey, vector.Info, vector.Aad, vector.Sealed)
		if err != nil || !bytes.Equal(opened, vector.Value) {
			t.Errorf("%s does not open: %v", vector.Name, err)
		}
		if _, err := deviceSealOpen(privateKey, vector.Info, testDeviceSealVectorBytes("another key", 32), vector.Sealed); !errors.Is(err, ErrDeviceSealNoEntry) {
			t.Errorf("%s opens under another aad: %v", vector.Name, err)
		}
		if !bytes.Equal(computed.Seals[index].Sealed, vector.Sealed) {
			t.Errorf("%s: this build seals other bytes under random seed %d", vector.Name, vector.RandomSeed)
		}
	}
	secret := &DeviceSealedSecret{}
	if err := json.Unmarshal(stored.Secret, secret); err != nil {
		t.Fatal(err)
	}
	if err := secret.check(DefaultDeviceSealSettings()); err != nil {
		t.Errorf("the stored secret: %v", err)
	}
	for _, pair := range []struct {
		name     string
		stored   []byte
		computed []byte
	}{
		{name: "secret", stored: stored.Secret, computed: computed.Secret},
		{name: "ask", stored: stored.Ask, computed: computed.Ask},
	} {
		compact := &bytes.Buffer{}
		if err := json.Compact(compact, pair.stored); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(compact.Bytes(), pair.computed) {
			t.Errorf("the %s's JSON is\n%s\nnot\n%s", pair.name, pair.computed, compact.Bytes())
		}
	}
	askName, _ := strings.CutPrefix(stored.AskPath, deviceSealAskDirectory+"/")
	ask, err := parseDeviceSealAsk(stored.Ask, askName)
	if err != nil || stored.AskPath != computed.AskPath || DeviceSealAskPath(ask.SidecarId) != stored.AskPath {
		t.Errorf("the ask at %s: %v", stored.AskPath, err)
	}
}

// A Team's audit reader holds the repo and reads its record, but no entry is sealed to it, none opens under its keys,
// its ask is refused and removed, and its own keeper keeps nothing of another member's repo.
func TestDeviceSealAuditReaderOpensNone(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member, auditMember := NewId(), NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	auditor := world.device(&testDeviceSealDeviceArgs{member: &auditMember, consented: true})
	repoId := world.newRepo(member)
	value := []byte("an app password that also opens mail")
	desktop.save(repoId, "caldav", DeviceSealPlatformAny, value)

	record := world.record(repoId)
	if _, _, err := record.Secrets[0].Open(ctx, auditor.sealer, repoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the audit reader's open: %v", err)
	}
	info, err := deviceSealInfo(repoId, "caldav")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range record.Secrets[0].Entries {
		for _, key := range auditor.keys {
			if _, err := deviceSealOpen(key.private, info, key.sha256, entry.Sealed); err == nil {
				t.Errorf("an entry opened under the audit reader's key")
			}
		}
	}

	world.plantAsk(repoId, auditor)
	result := desktop.sync(repoId)
	if len(result.Sealed) != 0 || result.AsksRemoved != 1 {
		t.Errorf("the audit reader's ask: %+v", result)
	}
	if world.record(repoId).Secrets[0].Entry(auditor.id) != nil || world.ask(repoId, auditor.id) != nil {
		t.Error("an entry sealed to the audit reader, or its ask left")
	}
	writes := world.writes()
	if err := auditor.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if world.writes() != writes {
		t.Error("the audit reader's keeper wrote")
	}
	secret := &DeviceSealedSecret{Purpose: "caldav", Platform: DeviceSealPlatformAny}
	if err := secret.Seal(ctx, auditor.sealer, repoId, value); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the audit reader sealed in another member's repo: %v", err)
	}
}

// Every device of the member holds every value, whatever its platform (QD-1659): an iPhone asks for a desktop token too and
// is sealed one, whose copy opens for it as Disconnect and Replace open it (oauth_revoke.go); but a device uses only what its
// platform's devices use, so Open refuses it the desktop token and it seals none anew, while a value that serves any opens.
// A record whose values serve no iPhone is asked for and answered all the same.
func TestDeviceSealOtherPlatformHoldsButUsesNone(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos})
	world.unseen(phone.id)
	repoId := world.newRepo(member)
	desktopToken := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	if err := desktopToken.Seal(ctx, desktop.sealer, repoId, []byte("the desktop's refresh token")); err != nil {
		t.Fatal(err)
	}
	everyToken := &DeviceSealedSecret{Purpose: "public-client.example", Platform: DeviceSealPlatformAny}
	if err := everyToken.Seal(ctx, desktop.sealer, repoId, []byte("the one token of every device")); err != nil {
		t.Fatal(err)
	}
	world.putRecord(repoId, &testDeviceSealRecord{Label: "work", Secrets: []*DeviceSealedSecret{desktopToken, everyToken}})

	if result := phone.sync(repoId); !result.Asked {
		t.Fatalf("the phone did not ask for its entries: %+v", result)
	}
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{phone.id}) || result.AsksRemoved != 1 {
		t.Fatalf("the desktop's answer: %+v", result)
	}
	record := world.record(repoId)
	if record.Secrets[0].Entry(phone.id) == nil || record.Secrets[1].Entry(phone.id) == nil {
		t.Fatal("the phone holds no copy of a value of its member's")
	}
	if value, err := phone.sealer.openEntry(repoId, record.Secrets[0].Purpose, record.Secrets[0].Entry(phone.id)); err != nil || string(value) != "the desktop's refresh token" {
		t.Errorf("the phone's copy of the desktop token: %q %v", value, err)
	}
	if _, err := phone.open(repoId, 0); !errors.Is(err, ErrDeviceSealPlatform) {
		t.Errorf("the phone used the desktop token: %v", err)
	}
	if value, err := phone.open(repoId, 1); err != nil || string(value) != "the one token of every device" {
		t.Errorf("the phone opened %q: %v", value, err)
	}
	// nor does a phone seal a desktop token anew
	if err := record.Secrets[0].Seal(ctx, phone.sealer, repoId, []byte("a token the phone made")); !errors.Is(err, ErrDeviceSealPlatform) {
		t.Errorf("the phone sealed a desktop token: %v", err)
	}
	if result := phone.sync(repoId); result.Asked || 0 < result.Dropped {
		t.Errorf("the phone's next sync: %+v", result)
	}

	// a record whose values serve no iPhone: asked for, and answered
	desktopOnly := world.newRepo(member)
	desktop.save(desktopOnly, "desktop-client.apps.example", DeviceSealPlatformDesktop, []byte("another desktop token"))
	if result := phone.sync(desktopOnly); !result.Asked {
		t.Error("the phone did not ask for a value of its member's")
	}
	if result := desktop.sync(desktopOnly); !slices.Equal(result.Sealed, []Id{phone.id}) || result.AsksRemoved != 1 {
		t.Errorf("an ask for a desktop token: %+v", result)
	}
}

// A tagged sidecar, though its admission names the member as its sponsor, is no consented device: it opens nothing,
// seals nothing, its keeper writes nothing, and its ask is refused.
func TestDeviceSealTaggedSidecarOpensNone(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	tagged := world.device(&testDeviceSealDeviceArgs{member: &member})
	repoId := world.newRepo(member)
	value := []byte("a token of every device")
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, value)

	if _, err := tagged.open(repoId, 0); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the tagged sidecar's open: %v", err)
	}
	secret := &DeviceSealedSecret{Purpose: "public-client.example", Platform: DeviceSealPlatformAny}
	if err := secret.Seal(ctx, tagged.sealer, repoId, value); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the tagged sidecar sealed: %v", err)
	}
	writes := world.writes()
	if err := tagged.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if world.writes() != writes {
		t.Error("the tagged sidecar's keeper wrote")
	}
	world.plantAsk(repoId, tagged)
	if result := desktop.sync(repoId); len(result.Sealed) != 0 || result.AsksRemoved != 1 {
		t.Errorf("the tagged sidecar's ask: %+v", result)
	}
	if world.record(repoId).Secrets[0].Entry(tagged.id) != nil {
		t.Error("an entry sealed to the tagged sidecar")
	}
}

// A device re-seals its own entry to its newest ReaderKey as it opens it, and its keeper does at its sync; an entry
// sealed to a key it erased opens for no one, so it asks, and a device that holds the value seals it one.
func TestDeviceSealResealsToNewestReaderKey(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	value := []byte("a token of every device")
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, value)
	laptop.sync(repoId)
	desktop.sync(repoId)

	first := desktop.newestKey()
	second := desktop.newReaderKey()
	record := world.record(repoId)
	if record.Secrets[0].Entry(desktop.id).ReaderKeySha256 != hex.EncodeToString(first.sha256) {
		t.Fatal("the desktop's entry is not sealed to its first key")
	}
	opened, resealed, err := record.Secrets[0].Open(ctx, desktop.sealer, repoId)
	if err != nil || !resealed || !bytes.Equal(opened, value) {
		t.Fatalf("the open after a new key: %q %v %v", opened, resealed, err)
	}
	if record.Secrets[0].Entry(desktop.id).ReaderKeySha256 != hex.EncodeToString(second.sha256) {
		t.Fatal("the entry is not re-sealed to the newest key")
	}
	world.putRecord(repoId, record)
	if _, resealed, err := world.record(repoId).Secrets[0].Open(ctx, desktop.sealer, repoId); err != nil || resealed {
		t.Errorf("the second open re-sealed again: %v %v", resealed, err)
	}

	// the keeper re-seals at its sync, without an open
	laptopSecond := laptop.newReaderKey()
	if result := laptop.sync(repoId); result.Resealed != 1 || !result.Wrote {
		t.Fatalf("the laptop's sync after its new key: %+v", result)
	}
	if world.record(repoId).Secrets[0].Entry(laptop.id).ReaderKeySha256 != hex.EncodeToString(laptopSecond.sha256) {
		t.Fatal("the laptop's entry is not on its newest key")
	}

	// a key erased under an entry: the entry opens for no one, so the device asks and is sealed one again
	laptop.erase(laptopSecond)
	laptopThird := laptop.newReaderKey()
	if _, err := laptop.open(repoId, 0); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("an entry under an erased key: %v", err)
	}
	if result := laptop.sync(repoId); !result.Asked {
		t.Fatalf("the laptop did not ask after its key was erased: %+v", result)
	}
	if ask := world.ask(repoId, laptop.id); ask == nil || ask.ReaderKeySha256 != hex.EncodeToString(laptopThird.sha256) {
		t.Fatalf("the laptop's ask %+v", ask)
	}
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{laptop.id}) {
		t.Fatalf("the desktop's answer: %+v", result)
	}
	if value, err := laptop.open(repoId, 0); err != nil || string(value) != "a token of every device" {
		t.Errorf("the laptop opened %q: %v", value, err)
	}
	if world.ask(repoId, laptop.id) != nil {
		t.Error("the answered ask is left")
	}
}

// A sealed secret that does not hold to the format is refused before anything opens or seals.
func TestDeviceSealSecretFormatRefused(t *testing.T) {
	settings := DefaultDeviceSealSettings()
	key := hex.EncodeToString(testDeviceSealVectorBytes("a key", 32))
	sealed := make([]byte, gkmXWingEncapsulationByteCount+deviceSealTagByteCount+8)
	entry := func() *DeviceSealEntry {
		return &DeviceSealEntry{SidecarId: Id(testDeviceSealVectorBytes("a device", 16)), ReaderKeySha256: key, ReaderKeyNotAfterMs: 1, Sealed: sealed}
	}
	whole := func() *DeviceSealedSecret {
		return &DeviceSealedSecret{Purpose: "caldav", Platform: DeviceSealPlatformAny, Entries: []*DeviceSealEntry{entry()}}
	}
	if err := whole().check(settings); err != nil {
		t.Fatalf("a whole secret: %v", err)
	}
	cases := []struct {
		name   string
		change func(secret *DeviceSealedSecret)
	}{
		{name: "no purpose", change: func(secret *DeviceSealedSecret) { secret.Purpose = "" }},
		{name: "a long purpose", change: func(secret *DeviceSealedSecret) { secret.Purpose = strings.Repeat("p", settings.PurposeMaxByteCount+1) }},
		{name: "no platform", change: func(secret *DeviceSealedSecret) { secret.Platform = "" }},
		{name: "an unknown platform", change: func(secret *DeviceSealedSecret) { secret.Platform = "watch" }},
		{name: "android alone", change: func(secret *DeviceSealedSecret) { secret.Platform = DeviceSealPlatformAndroid }},
		{name: "a nil entry", change: func(secret *DeviceSealedSecret) { secret.Entries = append(secret.Entries, nil) }},
		{name: "a second entry of one device", change: func(secret *DeviceSealedSecret) { secret.Entries = append(secret.Entries, entry()) }},
		{name: "no device", change: func(secret *DeviceSealedSecret) { secret.Entries[0].SidecarId = Id{} }},
		{name: "an upper case key", change: func(secret *DeviceSealedSecret) { secret.Entries[0].ReaderKeySha256 = strings.ToUpper(key) }},
		{name: "a short key", change: func(secret *DeviceSealedSecret) { secret.Entries[0].ReaderKeySha256 = key[:62] }},
		{name: "no not_after", change: func(secret *DeviceSealedSecret) { secret.Entries[0].ReaderKeyNotAfterMs = 0 }},
		{name: "a short seal", change: func(secret *DeviceSealedSecret) {
			secret.Entries[0].Sealed = sealed[:gkmXWingEncapsulationByteCount+deviceSealTagByteCount]
		}},
		{name: "a long seal", change: func(secret *DeviceSealedSecret) {
			secret.Entries[0].Sealed = make([]byte, gkmXWingEncapsulationByteCount+settings.ValueMaxByteCount+deviceSealTagByteCount+1)
		}},
		{name: "too many entries", change: func(secret *DeviceSealedSecret) {
			for range settings.EntryMaxCount {
				extra := entry()
				extra.SidecarId = NewId()
				secret.Entries = append(secret.Entries, extra)
			}
		}},
	}
	for _, c := range cases {
		secret := whole()
		c.change(secret)
		if err := secret.check(settings); !errors.Is(err, errDeviceSealFormat) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The platform a build says its device is, and which values serve which devices: a value serves desktop, ios or
// any, an Android phone taking only what serves any; ur.io's page Worker (js) names none, so it opens nothing.
func TestDeviceSealPlatformOfGoos(t *testing.T) {
	for goos, want := range map[string]DeviceSealPlatform{
		"darwin": DeviceSealPlatformDesktop, "linux": DeviceSealPlatformDesktop, "windows": DeviceSealPlatformDesktop,
		"freebsd": DeviceSealPlatformDesktop, "ios": DeviceSealPlatformIos, "android": DeviceSealPlatformAndroid,
	} {
		if got := DeviceSealPlatformOfGoos(goos); got != want || !got.deviceValid() {
			t.Errorf("%s: %s", goos, got)
		}
	}
	if page := DeviceSealPlatformOfGoos("js"); page.deviceValid() || DeviceSealPlatformAny.Serves(page) {
		t.Errorf("the page Worker names %q, which a value serves", page)
	}
	if DeviceSealPlatformAny.deviceValid() || !DeviceSealPlatformAny.Serves(DeviceSealPlatformAndroid) ||
		DeviceSealPlatformDesktop.Serves(DeviceSealPlatformIos) || DeviceSealPlatformAny.Serves(DeviceSealPlatformAny) ||
		DeviceSealPlatformAndroid.valueValid() || DeviceSealPlatformAndroid.Serves(DeviceSealPlatformAndroid) {
		t.Error("the platform rule")
	}

	// a device that names no platform is refused whatever it holds
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	// the world gives a device desktop where it names none, so the page's word is set after
	page := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	page.platform = DeviceSealPlatformOfGoos("js")
	repoId := world.newRepo(member)
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))
	if _, err := page.open(repoId, 0); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the page Worker's open: %v", err)
	}
	secret := &DeviceSealedSecret{Purpose: "public-client.example", Platform: DeviceSealPlatformAny}
	if err := secret.Seal(context.Background(), page.sealer, repoId, []byte("a token the page made")); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the page Worker's seal: %v", err)
	}
}

// The clear part of a record, and every ask, never holds the value: a canary is in no file, as bytes, hex or base64.
func TestDeviceSealValueNeverInTheClear(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos})
	repoId := world.newRepo(member)
	canary := []byte("canary-3f6a1d0e-the-refresh-token-itself")
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, canary)
	laptop.sync(repoId)
	phone.sync(repoId)
	desktop.sync(repoId)
	laptop.newReaderKey()
	laptop.sync(repoId)
	if value, err := phone.open(repoId, 0); err != nil || !bytes.Equal(value, canary) {
		t.Fatalf("the phone opened %q: %v", value, err)
	}
	forms := [][]byte{canary, []byte(hex.EncodeToString(canary)), []byte(base64.StdEncoding.EncodeToString(canary)), []byte(base64.RawURLEncoding.EncodeToString(canary))}
	for _, content := range world.everything() {
		for _, form := range forms {
			if bytes.Contains(content, form) {
				t.Errorf("a file holds the value in the clear: %s", content)
			}
		}
	}
}
