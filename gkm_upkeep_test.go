// Key upkeep (KEYS-M2-18), pass by pass on a clock the test moves: FS-106's steps at unit level, a ReaderKey every
// 6 days, its private key kept exactly 30 days past its not_after, the self-check, KeyPackages and acks.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// keychain.ur's namespace in memory.
type gkmTestSecrets struct {
	stateLock  sync.Mutex
	nameValues map[string][]byte
}

func newGkmTestSecrets() *gkmTestSecrets {
	return &gkmTestSecrets{nameValues: map[string][]byte{}}
}

func (self *gkmTestSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.nameValues[name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return bytes.Clone(value), nil
}

func (self *gkmTestSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameValues[name] = bytes.Clone(value)
	return nil
}

func (self *gkmTestSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.nameValues, name)
	return nil
}

func (self *gkmTestSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range maps.Keys(self.nameValues) {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// gkm as upkeep sees it: what it was sent, and answers a test sets.
type gkmTestUpkeepApi struct {
	stateLock    sync.Mutex
	readerKeys   []*bridge.Signed
	readerKeyErr error
	// what the next ReaderKey uploads answer, in order, before readerKeyErr does
	readerKeyRefusals []error
	// every ReaderKey upload, refused or not
	readerKeyTries int
	// when set, each ReaderKey upload tells entered and waits for release, outside the lock
	readerKeyEntered   chan struct{}
	readerKeyRelease   chan struct{}
	served             *bridge.Signed
	servedSet          bool
	keyPackageUploads  [][][]byte
	keyPackageErr      error
	acks               []*GkmAckGroup
	selfCheckReadCount int
}

func (self *gkmTestUpkeepApi) UploadReaderKey(ctx context.Context, readerKey *bridge.Signed) error {
	entered, release := func() (chan struct{}, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.readerKeyEntered, self.readerKeyRelease
	}()
	if entered != nil {
		entered <- struct{}{}
		<-release
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readerKeyTries += 1
	if 0 < len(self.readerKeyRefusals) {
		err := self.readerKeyRefusals[0]
		self.readerKeyRefusals = self.readerKeyRefusals[1:]
		return err
	}
	if self.readerKeyErr != nil {
		return self.readerKeyErr
	}
	self.readerKeys = append(self.readerKeys, readerKey)
	return nil
}

// The ReaderKey uploads gkm took and the uploads tried, refused ones included.
func (self *gkmTestUpkeepApi) readerKeyCounts() (taken int, tried int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.readerKeys), self.readerKeyTries
}

// What gkm serves: what a test set, else the newest upload.
func (self *gkmTestUpkeepApi) ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.selfCheckReadCount += 1
	if self.servedSet {
		return self.served, nil
	}
	if len(self.readerKeys) == 0 {
		return nil, nil
	}
	return self.readerKeys[len(self.readerKeys)-1], nil
}

func (self *gkmTestUpkeepApi) UploadKeyPackages(ctx context.Context, keyPackages [][]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keyPackageErr != nil && 1 < len(keyPackages) {
		return self.keyPackageErr
	}
	self.keyPackageUploads = append(self.keyPackageUploads, keyPackages)
	return nil
}

func (self *gkmTestUpkeepApi) Ack(ctx context.Context, repoId Id, groupId Id, epoch uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acks = append(self.acks, &GkmAckGroup{RepoId: repoId, GroupId: groupId, Epoch: epoch})
	return nil
}

// A sidecar's upkeep on a test clock, keychain and gkm, driven pass by pass.
type gkmUpkeepFixture struct {
	t          *testing.T
	clock      *gkmTestClock
	secrets    *gkmTestSecrets
	api        *gkmTestUpkeepApi
	upkeep     *GkmUpkeep
	sidecarId  Id
	publicKey  []byte
	privateKey *bridge.SigningSeamKey
	role       GkmUpkeepRole
	ackGroups  []*GkmAckGroup
	events     []SidecarEvent
	created    int
}

func newGkmUpkeepFixture(t *testing.T, role GkmUpkeepRole) *gkmUpkeepFixture {
	privateKey := bridge.TestSigningKey("gkm upkeep fixture")
	publicKey := privateKey.PublicKey()
	fixture := &gkmUpkeepFixture{
		t:          t,
		clock:      newGkmTestClock(),
		secrets:    newGkmTestSecrets(),
		api:        &gkmTestUpkeepApi{},
		sidecarId:  NewId(),
		publicKey:  publicKey,
		privateKey: privateKey,
		role:       role,
	}
	var err error
	fixture.upkeep, err = newGkmUpkeep(context.Background(), &GkmUpkeepArgs{
		SidecarId: fixture.sidecarId,
		Api:       fixture.api,
		Sign:      fixture.sign,
		Secrets:   fixture.secrets,
		CreateKeyPackage: func(lastResort bool) (*MlsKeyPackage, error) {
			fixture.created += 1
			return &MlsKeyPackage{Encoded: binary.AppendUvarint(nil, uint64(fixture.created)), LastResort: lastResort}, nil
		},
		Role:      func() GkmUpkeepRole { return fixture.role },
		AckGroups: func() []*GkmAckGroup { return fixture.ackGroups },
		Emit:      func(event SidecarEvent) { fixture.events = append(fixture.events, event) },
		Clock:     fixture.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (self *gkmUpkeepFixture) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	return &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  self.sidecarId.Bytes(),
		Signature: self.privateKey.Sign(purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

// One pass at the clock's now.
func (self *gkmUpkeepFixture) pass() {
	self.upkeep.pass(context.Background())
}

// The digests of the ReaderKeys whose private keys the keychain holds.
func (self *gkmUpkeepFixture) heldDigests() [][]byte {
	self.t.Helper()
	names, err := self.secrets.List(gkmUpkeepReaderKeyPrefix)
	if err != nil {
		self.t.Fatal(err)
	}
	digests := [][]byte{}
	for _, name := range names {
		record, err := decodeGkmReaderKeyRecord(self.secrets.nameValues[name], DefaultGkmSettings().ReaderKeySignedMaxByteCount)
		if err != nil {
			self.t.Fatal(err)
		}
		digests = append(digests, record.keySha256)
	}
	return digests
}

// A ReaderKey's key digest and not_after.
func gkmTestReaderKeyOf(t *testing.T, signed *bridge.Signed) ([]byte, time.Time) {
	t.Helper()
	body := &protocol.ReaderKey{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body.GetXwingPublicKey())
	return digest[:], time.UnixMilli(body.GetNotAfter())
}

// FS-106 at unit level over 35 days on a fake clock, a reader-only member device holding only r scopes: a ReaderKey
// every 6 days, each valid 7, each checked under the identity key and named for this sidecar; acks once a day; a
// key-packages-low hint's refill.
func TestGkmUpkeepKeepsAReaderKeyEverySixDaysAndAcksDaily(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	repoId, groupId := NewId(), NewId()
	fixture.ackGroups = []*GkmAckGroup{{RepoId: repoId, GroupId: groupId, Epoch: 1}}
	start := fixture.clock.Now()
	for hour := 0; hour <= 35*24; hour += 1 {
		if hour == 10*24 {
			fixture.upkeep.RefillKeyPackages()
		}
		fixture.ackGroups[0].Epoch = uint64(1 + hour/24)
		fixture.pass()
		fixture.clock.Advance(time.Hour)
	}
	uploads := fixture.api.readerKeys
	// days 0, 6, 12, 18, 24, 30
	if len(uploads) != 6 {
		t.Fatalf("%d ReaderKeys in 35 days, want 6", len(uploads))
	}
	for i, signed := range uploads {
		readerKey, err := CheckGkmReaderKey(signed, fixture.sidecarId, fixture.publicKey, start.Add(time.Duration(i)*6*24*time.Hour).UnixMilli())
		if err != nil {
			t.Fatalf("ReaderKey %d: %v", i, err)
		}
		if notAfter := time.UnixMilli(readerKey.Body.GetNotAfter()); !notAfter.Equal(start.Add(time.Duration(i)*6*24*time.Hour + 7*24*time.Hour)) {
			t.Errorf("ReaderKey %d valid to %s", i, notAfter)
		}
		for j := 0; j < i; j += 1 {
			if bytes.Equal(uploads[j].GetBody(), signed.GetBody()) {
				t.Error("a ReaderKey was signed again")
			}
		}
	}
	if len(fixture.api.acks) != 36 {
		t.Errorf("%d acks in 35 days, want 36", len(fixture.api.acks))
	}
	if ack := fixture.api.acks[len(fixture.api.acks)-1]; ack.GroupId != groupId || ack.Epoch != 36 {
		t.Errorf("the last ack %+v", ack)
	}
	// a full set and a last-resort at first, a refill at the hint's ask
	keyPackages := fixture.api.keyPackageUploads
	if len(keyPackages) != 2 || len(keyPackages[0]) != 129 || len(keyPackages[1]) != 97 {
		t.Errorf("KeyPackage uploads of %d sets", len(keyPackages))
	}
}

// D-KEYS-25: a replaced or lapsed private key is kept until exactly 30 days past its not_after, opening what was
// sealed to it until then, and is gone after.
func TestGkmUpkeepKeepsAPrivateKeyExactlyThirtyDaysPastItsNotAfter(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.pass()
	first := fixture.api.readerKeys[0]
	digest, notAfter := gkmTestReaderKeyOf(t, first)
	privateKey, err := fixture.upkeep.ReaderPrivateKey(digest)
	if err != nil {
		t.Fatal(err)
	}
	if publicKeySha256 := sha256.Sum256(privateKey.PublicKey().Bytes()); !bytes.Equal(publicKeySha256[:], digest) {
		t.Fatal("the kept private key is not the ReaderKey's")
	}
	keptUntil := notAfter.Add(30 * 24 * time.Hour)
	fixture.clock.Advance(keptUntil.Sub(fixture.clock.Now()) - time.Millisecond)
	fixture.pass()
	if _, err := fixture.upkeep.ReaderPrivateKey(digest); err != nil {
		t.Errorf("a millisecond before 30 days past its not_after: %v", err)
	}
	fixture.clock.Advance(time.Millisecond)
	fixture.pass()
	if _, err := fixture.upkeep.ReaderPrivateKey(digest); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("30 days past its not_after: %v", err)
	}
	if slices.ContainsFunc(fixture.heldDigests(), func(held []byte) bool { return bytes.Equal(held, digest) }) {
		t.Error("the keychain still holds its record")
	}
}

// A ReaderKey goes into the keychain before its upload, so a failed upload sends the same bytes at the next pass,
// never a key signed again; a parked device's waits for its lift.
func TestGkmUpkeepSendsTheSameReaderKeyAfterAFailedUpload(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusForbidden}
	fixture.pass()
	digests := fixture.heldDigests()
	if len(digests) != 1 || len(fixture.api.readerKeys) != 0 {
		t.Fatalf("after a refused upload: %d keys held, %d uploaded", len(digests), len(fixture.api.readerKeys))
	}
	fixture.clock.Advance(time.Hour)
	fixture.api.readerKeyErr = nil
	fixture.pass()
	if len(fixture.api.readerKeys) != 1 {
		t.Fatal("the ReaderKey did not go up after the lift")
	}
	if digest, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0]); !bytes.Equal(digest, digests[0]) {
		t.Error("another key went up in its place")
	}
	fixture.pass()
	if len(fixture.api.readerKeys) != 1 {
		t.Error("an uploaded ReaderKey went up again")
	}
}

// A device whose clock ran ahead as it signed: gkm refuses a key valid that far off, and once api's first answer has set
// the clock right the next try signs a fresh pair, valid at once, instead of sending the refused key until its date
// comes. The same where the clock ran ahead over a key gkm serves, which stays the current one.
func TestGkmUpkeepSignsAFreshReaderKeyOnceAClockThatRanAheadIsRight(t *testing.T) {
	for _, ahead := range []time.Duration{3 * time.Hour, 20 * 24 * time.Hour, 400 * 24 * time.Hour} {
		fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
		right := fixture.clock.Now()
		fixture.clock.Advance(ahead)
		fixture.api.readerKeyErr = &GkmError{Status: http.StatusForbidden}
		fixture.pass()
		if digests := fixture.heldDigests(); len(digests) != 1 || len(fixture.api.readerKeys) != 0 {
			t.Fatalf("%s ahead: %d keys held, %d uploaded", ahead, len(digests), len(fixture.api.readerKeys))
		}
		fixture.clock.Advance(-ahead)
		fixture.api.readerKeyErr = nil
		fixture.upkeep.retryReaderKey(context.Background())
		if len(fixture.api.readerKeys) != 1 {
			t.Fatalf("%s ahead: no ReaderKey went up once the clock was right", ahead)
		}
		digest, notAfter := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
		if want := right.Add(GkmReaderKeyLifetime); !notAfter.Equal(want) {
			t.Errorf("%s ahead: the key that went up lasts until %s, want %s", ahead, notAfter, want)
		}
		if current := fixture.upkeep.CurrentReaderKeySha256(); !bytes.Equal(current, digest) {
			t.Errorf("%s ahead: the current key is %x, want %x", ahead, current, digest)
		}
		fixture.pass()
		if len(fixture.api.readerKeys) != 1 || len(fixture.events) != 0 {
			t.Errorf("%s ahead: %d uploads and events %+v after another pass", ahead, len(fixture.api.readerKeys), fixture.events)
		}
	}

	// the key that stood goes on standing, and is sent again where gkm lost it
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.pass()
	stood, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusForbidden}
	fixture.clock.Advance(10 * 24 * time.Hour)
	fixture.pass()
	fixture.clock.Advance(-10 * 24 * time.Hour)
	fixture.api.readerKeyErr = nil
	fixture.pass()
	if len(fixture.api.readerKeys) != 1 || !bytes.Equal(fixture.upkeep.CurrentReaderKeySha256(), stood) {
		t.Errorf("a key gkm serves was replaced for a clock that ran ahead: %d uploads", len(fixture.api.readerKeys))
	}
	fixture.api.servedSet = true
	fixture.upkeep.CheckReaderKey()
	fixture.pass()
	if len(fixture.api.readerKeys) != 2 {
		t.Fatalf("%d uploads after gkm lost the key", len(fixture.api.readerKeys))
	}
	if again, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[1]); !bytes.Equal(again, stood) {
		t.Error("another key than the current one went up again")
	}
}

// What was last done while the clock ran ahead is done again once it is right: the daily check of gkm's copy, the acks
// that retention reads and the KeyPackages, none of which waits for the date the clock showed.
func TestGkmUpkeepWaitsForNoTimeAClockThatRanAheadKept(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.ackGroups = []*GkmAckGroup{{RepoId: NewId(), GroupId: NewId(), Epoch: 3}}
	const ahead = 400 * 24 * time.Hour
	fixture.clock.Advance(ahead)
	fixture.pass()
	checks, uploads, acks := fixture.api.selfCheckReadCount, len(fixture.api.keyPackageUploads), len(fixture.api.acks)
	if checks != 1 || uploads != 1 || acks != 1 {
		t.Fatalf("a first pass: %d checks, %d KeyPackage uploads, %d acks", checks, uploads, acks)
	}
	fixture.clock.Advance(-ahead)
	for passCount := 0; passCount < 2; passCount += 1 {
		fixture.pass()
		if fixture.api.selfCheckReadCount != 2 || len(fixture.api.keyPackageUploads) != 2 || len(fixture.api.acks) != 2 {
			t.Errorf("pass %d at the right time: %d checks, %d KeyPackage uploads, %d acks; want 2 of each", passCount, fixture.api.selfCheckReadCount, len(fixture.api.keyPackageUploads), len(fixture.api.acks))
		}
	}
	if last := fixture.api.keyPackageUploads[1]; len(last) != DefaultGkmSettings().KeyPackageCount+1 {
		t.Errorf("%d KeyPackages went up again, want a full set and a last-resort one", len(last))
	}
}

// A leaf's last path is the later of what its credential and this device's record show, and neither where a clock that
// ran ahead dated it, so the next path never waits for that date; a time within gkm's skew of now still counts, and
// before anything has set the clock a time ahead of it counts too, since the clock may run behind.
func TestGkmLastPathLeavesOutAClockThatRanAhead(t *testing.T) {
	now := time.Date(2026, time.November, 8, 9, 10, 11, 0, time.UTC)
	const day = 24 * time.Hour
	at := func(offset time.Duration) time.Time { return now.Add(offset) }
	for _, c := range []struct {
		leafChange, committedAt, want time.Time
	}{
		{leafChange: at(-3 * day), committedAt: at(-2 * day), want: at(-2 * day)},
		{leafChange: at(-2 * day), committedAt: at(-3 * day), want: at(-2 * day)},
		{leafChange: at(-2 * day), want: at(-2 * day)},
		{committedAt: at(400 * day)},
		{leafChange: at(400 * day), committedAt: at(400 * day)},
		{leafChange: at(400 * day), committedAt: at(-2 * day), want: at(-2 * day)},
		{leafChange: at(-2 * day), committedAt: at(400 * day), want: at(-2 * day)},
		{leafChange: at(GkmClockSkew), committedAt: at(-2 * day), want: at(GkmClockSkew)},
		{leafChange: at(GkmClockSkew + time.Millisecond), committedAt: at(-2 * day), want: at(-2 * day)},
	} {
		if got := gkmLastPath(c.leafChange, c.committedAt, now, true); !got.Equal(c.want) {
			t.Errorf("a leaf of %s with a path recorded at %s: last path %s, want %s", c.leafChange, c.committedAt, got, c.want)
		}
		later := c.leafChange
		if later.Before(c.committedAt) {
			later = c.committedAt
		}
		if got := gkmLastPath(c.leafChange, c.committedAt, now, false); !got.Equal(later) {
			t.Errorf("by a clock nothing has set, a leaf of %s with a path recorded at %s: last path %s, want %s", c.leafChange, c.committedAt, got, later)
		}
	}
}

// The upkeep built again over the same keychain, as at a restart, its clock's reading of api as read says.
func (self *gkmUpkeepFixture) restart(read *bool) {
	self.t.Helper()
	args := *self.upkeep.args
	args.clockRead = func() bool { return *read }
	upkeep, err := newGkmUpkeep(context.Background(), &args)
	if err != nil {
		self.t.Fatal(err)
	}
	self.upkeep = upkeep
}

// A device that lost its time starts with its clock behind, until api's first answer sets it. The ReaderKey and the
// KeyPackages gkm took read as dated ahead then, and they stand: no other pair goes up over the one that holders seal to,
// and no set of KeyPackages is made that gkm has no room for.
func TestGkmUpkeepKeepsWhatWentUpWhileItsClockRunsBehind(t *testing.T) {
	for _, behind := range []time.Duration{time.Hour, 3 * 24 * time.Hour, 400 * 24 * time.Hour} {
		fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
		fixture.pass()
		digest, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
		created := fixture.created
		read := false
		fixture.restart(&read)
		fixture.clock.Advance(-behind)
		fixture.pass()
		// what the pass asked set the clock right
		read = true
		fixture.clock.Advance(behind)
		fixture.pass()
		if len(fixture.api.readerKeys) != 1 || len(fixture.api.keyPackageUploads) != 1 || fixture.created != created {
			t.Errorf("%s behind: %d ReaderKeys and %d sets of KeyPackages went up, %d KeyPackages made; want one, one and %d",
				behind, len(fixture.api.readerKeys), len(fixture.api.keyPackageUploads), fixture.created, created)
		}
		if current := fixture.upkeep.CurrentReaderKeySha256(); !bytes.Equal(current, digest) {
			t.Errorf("%s behind: the current key is %x, want %x", behind, current, digest)
		}
	}
}

// A clock a year ahead reads every private key as long past its time. Until api's answer has set the clock, or gkm took a
// key signed near what it shows, none is erased: deliveries are still sealed to the one gkm serves.
func TestGkmUpkeepErasesNoKeyByAClockNothingHasSet(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.pass()
	digest, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
	read := false
	fixture.restart(&read)
	const ahead = 400 * 24 * time.Hour
	fixture.clock.Advance(ahead)
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusForbidden}
	fixture.pass()
	if _, err := fixture.upkeep.ReaderPrivateKey(digest); err != nil {
		t.Fatalf("the key gkm serves, by a clock a year ahead: %v", err)
	}
	read = true
	fixture.clock.Advance(-ahead)
	fixture.api.readerKeyErr = nil
	fixture.upkeep.retryReaderKey(context.Background())
	if current := fixture.upkeep.CurrentReaderKeySha256(); len(fixture.api.readerKeys) != 1 || !bytes.Equal(current, digest) {
		t.Errorf("%d uploads once the clock is right, and the current key is %x, want the first, %x", len(fixture.api.readerKeys), current, digest)
	}

	// a device that never reads api's clock erases by the keys that gkm goes on taking
	fixture = newGkmUpkeepFixture(t, GkmUpkeepRole{})
	read = false
	fixture.restart(&read)
	fixture.pass()
	digest, notAfter := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
	keptUntil := notAfter.Add(DefaultGkmSettings().ReaderKeyKeepAfterNotAfter)
	for fixture.clock.Now().Before(keptUntil) {
		if _, err := fixture.upkeep.ReaderPrivateKey(digest); err != nil {
			t.Fatalf("%s before its time is over: %v", keptUntil.Sub(fixture.clock.Now()), err)
		}
		fixture.clock.Advance(24 * time.Hour)
		fixture.pass()
	}
	if _, err := fixture.upkeep.ReaderPrivateKey(digest); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("30 days past its not_after: %v", err)
	}
}

// The pair signed while the clock ran ahead is no current one again once the date it carries has come: gkm refused it, and
// the fresh pair that went up in its place is replaced at its own 6 days. Where gkm's clock ran ahead too and took it, the
// key a late ask names is the fresh one that gkm serves since.
func TestGkmUpkeepLeavesAPairSignedAheadBehind(t *testing.T) {
	const ahead = 3 * 24 * time.Hour
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.clock.Advance(ahead)
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusForbidden}
	fixture.pass()
	fixture.clock.Advance(-ahead)
	fixture.api.readerKeyErr = nil
	fixture.pass()
	fixture.clock.Advance(ahead + time.Hour)
	fixture.pass()
	if len(fixture.api.readerKeys) != 1 {
		t.Errorf("%d ReaderKeys went up by the date the clock had shown, want the fresh one alone", len(fixture.api.readerKeys))
	}

	fixture = newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.clock.Advance(ahead)
	fixture.pass()
	fixture.clock.Advance(-ahead)
	fixture.pass()
	if len(fixture.api.readerKeys) != 2 {
		t.Fatalf("%d uploads, want the one signed ahead and a fresh one", len(fixture.api.readerKeys))
	}
	fresh, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[1])
	if current := fixture.upkeep.CurrentReaderKeySha256(); !bytes.Equal(current, fresh) {
		t.Errorf("the current key is %x, want the one gkm serves, %x", current, fresh)
	}
}

// The daily self-check (g0-recheck-0-readerkey-forgery #2): a valid key gkm serves that this keychain never signed
// raises key_changed naming its digest; gkm serving none, or an older key of its own, sends the current one again.
func TestGkmUpkeepSelfCheckRaisesKeyChangedForAForeignKey(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.pass()
	if fixture.api.selfCheckReadCount != 1 || len(fixture.events) != 0 {
		t.Fatalf("the first self-check: %d reads, %d events", fixture.api.selfCheckReadCount, len(fixture.events))
	}
	// an active clone's key, signed by this sidecar's identity key outside this keychain
	now := fixture.clock.Now()
	foreign, _, err := NewGkmReaderKey(fixture.sidecarId, now, now.Add(7*24*time.Hour), fixture.sign)
	if err != nil {
		t.Fatal(err)
	}
	fixture.api.servedSet = true
	fixture.api.served = foreign
	fixture.clock.Advance(23 * time.Hour)
	fixture.pass()
	if len(fixture.events) != 0 {
		t.Error("the self-check ran within its day")
	}
	fixture.clock.Advance(time.Hour)
	fixture.pass()
	foreignDigest, _ := gkmTestReaderKeyOf(t, foreign)
	if len(fixture.events) != 1 || fixture.events[0].Kind != SidecarEventKeyChanged || !bytes.Equal(fixture.events[0].Evidence[0], foreignDigest) {
		t.Fatalf("events %+v", fixture.events)
	}
	// gkm lost it: the self-check's own pass sends the current one again
	fixture.api.served = nil
	fixture.clock.Advance(24 * time.Hour)
	fixture.pass()
	if len(fixture.api.readerKeys) != 2 || !bytes.Equal(fixture.api.readerKeys[0].GetBody(), fixture.api.readerKeys[1].GetBody()) {
		t.Errorf("after gkm lost it: %d uploads", len(fixture.api.readerKeys))
	}
}

// A gkm that no longer serves a key it took has lost this device's records, or is a new store's (§7.9): the daily check
// sends the key and a full set of KeyPackages in its own pass.
func TestGkmUpkeepSendsItsKeysAgainWhereTheCheckMissesThem(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.pass()
	fixture.clock.Advance(24 * time.Hour)
	fixture.pass()
	if len(fixture.api.readerKeys) != 1 || len(fixture.api.keyPackageUploads) != 1 {
		t.Fatalf("while gkm serves the key: %d ReaderKeys, %d KeyPackage uploads", len(fixture.api.readerKeys), len(fixture.api.keyPackageUploads))
	}
	fixture.api.servedSet, fixture.api.served = true, nil
	fixture.clock.Advance(24 * time.Hour)
	fixture.pass()
	fixture.requireSentTwice()
}

// The key and the full set of KeyPackages each went up twice, the same key both times.
func (self *gkmUpkeepFixture) requireSentTwice() {
	self.t.Helper()
	if len(self.api.readerKeys) != 2 || !bytes.Equal(self.api.readerKeys[0].GetBody(), self.api.readerKeys[1].GetBody()) {
		self.t.Fatalf("%d ReaderKeys sent, or another key", len(self.api.readerKeys))
	}
	if len(self.api.keyPackageUploads) != 2 || len(self.api.keyPackageUploads[1]) != len(self.api.keyPackageUploads[0]) {
		self.t.Fatalf("%d KeyPackage uploads, or not a full set", len(self.api.keyPackageUploads))
	}
}

// An api whose store can change, which may not answer its first reads there.
type gkmTestMovingApi struct {
	*gkmTestUpkeepApi
	moves *MonitorValue[int]
	// what the next self-check reads answer, in order
	readRefusals chan error
}

// How often the store changed, and its next change.
func (self *gkmTestMovingApi) storeMoves() (int, <-chan struct{}) {
	return self.moves.Get()
}

// The next refusal told, or the key.
func (self *gkmTestMovingApi) ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error) {
	select {
	case err := <-self.readRefusals:
		return nil, err
	default:
		return self.gkmTestUpkeepApi.ReaderKey(ctx, sidecarId)
	}
}

// The network's store moves while a device runs (§7.9), and the new one's gkm holds none of the device's records: the
// move itself starts the check, one the new store does not answer is tried again as an upload is, a second later, and
// the key, the KeyPackages and the ack go up then, so a delivery to this device, a merged repo's or a rotation's, waits
// neither for the next pass nor for the next day.
func TestGkmUpkeepSendsItsKeysToANewStoreAtOnce(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.ackGroups = []*GkmAckGroup{{RepoId: NewId(), GroupId: NewId(), Epoch: 3}}
	api := &gkmTestMovingApi{gkmTestUpkeepApi: fixture.api, moves: NewMonitorValue(0), readRefusals: make(chan error, 1)}
	fixture.upkeep.args.Api = api
	start := fixture.clock.Now()
	fixture.run()
	awaitGkmUpkeepPasses(fixture.upkeep, 0)
	sent := func() (readerKeys int, keyPackages int, acks int) {
		api.stateLock.Lock()
		defer api.stateLock.Unlock()
		return len(api.readerKeys), len(api.keyPackageUploads), len(api.acks)
	}
	if readerKeys, keyPackages, acks := sent(); readerKeys != 1 || keyPackages != 1 || acks != 1 {
		t.Fatalf("at the first store: %d ReaderKeys, %d KeyPackage uploads, %d acks", readerKeys, keyPackages, acks)
	}

	func() {
		api.stateLock.Lock()
		defer api.stateLock.Unlock()
		api.servedSet, api.served = true, nil
	}()
	api.readRefusals <- &GkmError{Status: http.StatusServiceUnavailable}
	api.moves.Set(1)
	awaitGkmUpkeepPasses(fixture.upkeep, 1)
	if readerKeys, keyPackages, acks := sent(); readerKeys != 1 || keyPackages != 1 || acks != 1 {
		t.Fatalf("before the new store answers: %d ReaderKeys, %d KeyPackage uploads, %d acks", readerKeys, keyPackages, acks)
	}
	awaitGkmTestArmed(fixture.clock, time.Second)
	fixture.clock.Advance(time.Second)
	awaitGkmUpkeepPasses(fixture.upkeep, 2)
	fixture.upkeep.Close()
	fixture.requireSentTwice()
	if _, _, acks := sent(); acks != 2 {
		t.Errorf("%d acks once the new store answers", acks)
	}
	if now := fixture.clock.Now(); !now.Equal(start.Add(time.Second)) {
		t.Errorf("the clock moved to %s", now)
	}
}

// A move that comes while a pass is at the old store is not lost with that pass: another looks at the new one at once.
func TestGkmUpkeepSendsItsKeysToAStoreItMovedToInAPass(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	api := &gkmTestMovingApi{gkmTestUpkeepApi: fixture.api, moves: NewMonitorValue(0), readRefusals: make(chan error, 1)}
	fixture.upkeep.args.Api = api
	entered, release := make(chan struct{}), make(chan struct{})
	api.readerKeyEntered, api.readerKeyRelease = entered, release
	start := fixture.clock.Now()
	fixture.run()
	<-entered
	func() {
		api.stateLock.Lock()
		defer api.stateLock.Unlock()
		api.readerKeyEntered, api.readerKeyRelease = nil, nil
		api.servedSet, api.served = true, nil
	}()
	api.moves.Set(1)
	close(release)
	awaitGkmUpkeepPasses(fixture.upkeep, 1)
	fixture.upkeep.Close()
	if readerKeys, keyPackages := len(api.readerKeys), len(api.keyPackageUploads); readerKeys != 2 || keyPackages != 1 {
		t.Errorf("%d ReaderKeys and %d KeyPackage uploads, not one ReaderKey at each store and the KeyPackages at the new one", readerKeys, keyPackages)
	}
	if now := fixture.clock.Now(); !now.Equal(start) {
		t.Errorf("the clock moved to %s", now)
	}
}

// A store that took the KeyPackages and refused the ReaderKey is left for another, which holds neither: both go there,
// though the key is no longer marked as sent.
func TestGkmUpkeepSendsItsKeyPackagesPastAStoreThatRefusedItsKey(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	api := &gkmTestMovingApi{gkmTestUpkeepApi: fixture.api, moves: NewMonitorValue(0), readRefusals: make(chan error, 1)}
	fixture.upkeep.args.Api = api
	requireSent := func(name string, wantReaderKeys int, wantKeyPackages int) {
		t.Helper()
		if readerKeys, keyPackages := len(api.readerKeys), len(api.keyPackageUploads); readerKeys != wantReaderKeys || keyPackages != wantKeyPackages {
			t.Fatalf("%s: %d ReaderKeys and %d KeyPackage uploads, not %d and %d", name, readerKeys, keyPackages, wantReaderKeys, wantKeyPackages)
		}
	}
	fixture.pass()
	requireSent("the first store", 1, 1)
	api.servedSet, api.served = true, nil
	api.readerKeyRefusals = []error{&GkmError{Status: http.StatusServiceUnavailable}}
	api.moves.Set(1)
	fixture.pass()
	requireSent("a store that refuses the key", 1, 2)
	api.moves.Set(2)
	fixture.pass()
	requireSent("the store after it", 2, 3)
}

// A device joins the network's store with clients built for it, so its upkeep begins there and hears of no move (§7.9),
// while its keychain says that its ReaderKey went up, to the store it left: the first check, which the new store does
// not answer or which had no scope to ask with yet, is tried again as an upload is, a second later, and not at the next
// pass an hour off. Until the key is there no device can hand this one the config's key, and its join does not end.
func TestGkmUpkeepSendsItsKeysToTheStoreItBeginsAt(t *testing.T) {
	for _, refusal := range []error{
		&GkmError{Status: http.StatusServiceUnavailable}, ErrStorageStoreUnreachable, ErrGkmNoScope,
		// a holder whose gate has yet to take the entry that admits this device
		&GkmError{Status: http.StatusForbidden}, fmt.Errorf("%w: %w", errGkmPeerRefused, ErrGkmTokenRefused),
	} {
		fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
		fixture.pass()
		first := fixture.api
		if len(first.readerKeys) != 1 {
			t.Fatalf("%d ReaderKeys at the store it left", len(first.readerKeys))
		}

		joined := &gkmTestMovingApi{gkmTestUpkeepApi: &gkmTestUpkeepApi{}, moves: NewMonitorValue(0), readRefusals: make(chan error, 2)}
		joined.readRefusals <- refusal
		joined.readRefusals <- refusal
		args := *fixture.upkeep.args
		args.Api = joined
		upkeep, err := NewGkmUpkeep(context.Background(), &args)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(upkeep.Close)
		awaitGkmUpkeepPasses(upkeep, 0)
		if taken, tried := joined.readerKeyCounts(); taken != 0 || tried != 0 {
			t.Fatalf("%v: %d ReaderKeys sent before the store answered the check", refusal, tried)
		}
		// the second try meets the refusal too, and the wait doubles
		awaitGkmTestArmed(fixture.clock, time.Second)
		fixture.clock.Advance(time.Second)
		awaitGkmTestArmed(fixture.clock, 2*time.Second)
		fixture.clock.Advance(2 * time.Second)
		awaitGkmUpkeepPasses(upkeep, 1)
		upkeep.Close()
		if len(joined.readerKeys) != 1 || !bytes.Equal(joined.readerKeys[0].GetBody(), first.readerKeys[0].GetBody()) {
			t.Fatalf("%v: %d ReaderKeys at the store it joined, or another key", refusal, len(joined.readerKeys))
		}
		if len(joined.keyPackageUploads) != 1 {
			t.Fatalf("%v: %d KeyPackage uploads at the store it joined", refusal, len(joined.keyPackageUploads))
		}
	}
}

// Secrets whose deletes fail as often as told.
type gkmTestFailingSecrets struct {
	*gkmTestSecrets
	deleteFailures chan error
}

// The next failure told, or the delete.
func (self *gkmTestFailingSecrets) Delete(name string) error {
	select {
	case err := <-self.deleteFailures:
		return err
	default:
		return self.gkmTestSecrets.Delete(name)
	}
}

// The store that a device joined says it holds no key of it, and the keychain does not take that down, as a locked one
// does not: the store counts as unread, so the check comes again within seconds and not a day later, and until then no
// late ask names a key that the store does not hold.
func TestGkmUpkeepReadsAStoreAgainWhereItsKeychainFailed(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.pass()
	secrets := &gkmTestFailingSecrets{gkmTestSecrets: fixture.secrets, deleteFailures: make(chan error, 1)}
	secrets.deleteFailures <- errors.New("the keychain is locked")
	joined := &gkmTestUpkeepApi{}
	args := *fixture.upkeep.args
	args.Api, args.Secrets = joined, secrets
	upkeep, err := newGkmUpkeep(context.Background(), &args)
	if err != nil {
		t.Fatal(err)
	}
	upkeep.pass(t.Context())
	if len(joined.readerKeys) != 0 || upkeep.CurrentReaderKeySha256() != nil {
		t.Fatalf("%d ReaderKeys sent, or one named, while the keychain failed", len(joined.readerKeys))
	}
	if retry := upkeep.readerKeyRetry; retry == nil || retry.backoff != upkeep.settings.ReaderKeyRetryWait {
		t.Fatalf("no try comes soon after the keychain failed: %+v", retry)
	}
	upkeep.retryReaderKey(t.Context())
	if len(joined.readerKeys) != 1 || upkeep.CurrentReaderKeySha256() == nil {
		t.Fatalf("%d ReaderKeys at the store it joined, or none named", len(joined.readerKeys))
	}
}

// A late ask that named no key, as the store had yet to say what it holds, is made again once that store answered, by a
// pass and by a try between passes alike, and not before.
func TestGkmUpkeepAsksAgainOnceTheStoreAnswered(t *testing.T) {
	for _, c := range []struct {
		what string
		step func(upkeep *GkmUpkeep)
	}{
		{what: "a pass", step: func(upkeep *GkmUpkeep) { upkeep.pass(t.Context()) }},
		{what: "a try between passes", step: func(upkeep *GkmUpkeep) { upkeep.retryReaderKey(t.Context()) }},
	} {
		fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
		fixture.pass()
		hints, err := NewGkmHints(t.Context(), &GkmHintsArgs{Clock: fixture.clock})
		if err != nil {
			t.Fatal(err)
		}
		// with its loop over, what is asked of it stays to be seen
		hints.Close()
		asked := func() bool {
			hints.stateLock.Lock()
			defer hints.stateLock.Unlock()
			return hints.resyncAsked
		}
		joined := &gkmTestMovingApi{gkmTestUpkeepApi: &gkmTestUpkeepApi{}, moves: NewMonitorValue(0), readRefusals: make(chan error, 1)}
		joined.readRefusals <- &GkmError{Status: http.StatusServiceUnavailable}
		args := *fixture.upkeep.args
		args.Api, args.Hints = joined, hints
		upkeep, err := newGkmUpkeep(t.Context(), &args)
		if err != nil {
			t.Fatal(err)
		}
		if upkeep.CurrentReaderKeySha256() != nil {
			t.Fatalf("%s: a key named before the store answered", c.what)
		}
		c.step(upkeep)
		if asked() {
			t.Fatalf("%s: asked again at a store that gave no answer", c.what)
		}
		c.step(upkeep)
		if !asked() || upkeep.CurrentReaderKeySha256() == nil {
			t.Fatalf("%s: the store answered, asked again %t, a key named %t", c.what, asked(), upkeep.CurrentReaderKeySha256() != nil)
		}
	}
}

// A re-formed group means that gkm may have lost the ReaderKeys with it: the check asked for reads gkm's copy within the
// day of the last one, and the same pass sends the current key again where it is gone. Until gkm answers, no late ask
// may name the key; one that gkm still serves is not sent again; and a check gkm refused is tried again as an upload is.
func TestGkmUpkeepSendsTheReaderKeyAgainThatASiteLossTook(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.pass()
	digest := fixture.upkeep.CurrentReaderKeySha256()
	if digest == nil {
		t.Fatal("the first pass sent no ReaderKey")
	}
	fixture.pass()
	if fixture.api.selfCheckReadCount != 1 {
		t.Fatalf("%d checks within a day that nobody asked for", fixture.api.selfCheckReadCount)
	}

	fixture.upkeep.CheckReaderKey()
	if fixture.upkeep.CurrentReaderKeySha256() != nil {
		t.Error("a late ask may name a key that gkm may have lost")
	}
	fixture.pass()
	if fixture.api.selfCheckReadCount != 2 || len(fixture.api.readerKeys) != 1 {
		t.Errorf("a key gkm still serves: %d checks, %d uploads", fixture.api.selfCheckReadCount, len(fixture.api.readerKeys))
	}
	if !bytes.Equal(fixture.upkeep.CurrentReaderKeySha256(), digest) {
		t.Error("the key gkm confirmed is not the current one")
	}

	fixture.api.servedSet = true
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusServiceUnavailable}
	fixture.upkeep.CheckReaderKey()
	fixture.pass()
	if retry := fixture.readerKeyRetry(); retry == nil || fixture.upkeep.CurrentReaderKeySha256() != nil {
		t.Errorf("after the refused upload of the lost key: retry %+v", retry)
	}
	fixture.api.readerKeyErr = nil
	fixture.upkeep.retryReaderKey(context.Background())
	if len(fixture.api.readerKeys) != 2 || !bytes.Equal(fixture.api.readerKeys[0].GetBody(), fixture.api.readerKeys[1].GetBody()) {
		t.Fatalf("after gkm lost it: %d uploads", len(fixture.api.readerKeys))
	}
	if !bytes.Equal(fixture.upkeep.CurrentReaderKeySha256(), digest) || fixture.readerKeyRetry() != nil {
		t.Error("the key sent again is not the current one, or a retry is still due")
	}
	if len(fixture.events) != 0 {
		t.Errorf("events %+v", fixture.events)
	}
}

// Agents upload only a ReaderKey, and a device recovering by its member's code none of its KeyPackages until it has
// anchored (§7.9's anchor); a read_only member device keeps its upkeep under r, KeyPackages included (FS-106).
func TestGkmUpkeepKeyPackagesOnlyFromAnchoredMemberDevices(t *testing.T) {
	agent := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	agent.pass()
	if len(agent.api.readerKeys) != 1 || len(agent.api.keyPackageUploads) != 0 || agent.created != 0 {
		t.Errorf("an agent: %d ReaderKeys, %d KeyPackage uploads", len(agent.api.readerKeys), len(agent.api.keyPackageUploads))
	}
	restored := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true, AwaitingAnchor: true})
	restored.pass()
	if len(restored.api.readerKeys) != 1 || len(restored.api.keyPackageUploads) != 0 {
		t.Error("a device waiting to anchor uploaded KeyPackages")
	}
	restored.role.AwaitingAnchor = false
	restored.clock.Advance(time.Hour)
	restored.pass()
	if len(restored.api.keyPackageUploads) != 1 {
		t.Error("an anchored device uploaded no KeyPackage")
	}
}

// KeyPackages renew on their own schedule: the last-resort at 60 days, a full set at 90 once every earlier one has
// lapsed, and a renewal gkm refuses past its count goes up again an hour later with the last-resort sent alone.
func TestGkmUpkeepRenewsKeyPackagesBeforeTheyLapse(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.pass()
	if len(fixture.api.keyPackageUploads) != 1 {
		t.Fatal("no first set")
	}
	fixture.clock.Advance(60 * 24 * time.Hour)
	fixture.pass()
	if uploads := fixture.api.keyPackageUploads; len(uploads) != 2 || len(uploads[1]) != 1 {
		t.Fatalf("the last-resort's renewal: %d uploads", len(uploads))
	}
	fixture.clock.Advance(30 * 24 * time.Hour)
	fixture.api.keyPackageErr = &GkmError{Status: http.StatusTooManyRequests}
	fixture.pass()
	if len(fixture.api.keyPackageUploads) != 2 {
		t.Fatal("a refused renewal was recorded as sent")
	}
	fixture.clock.Advance(59 * time.Minute)
	fixture.pass()
	created := fixture.created
	if created != 129+1+128 {
		t.Errorf("%d KeyPackages made, a retry within the hour", created)
	}
	fixture.api.keyPackageErr = nil
	fixture.clock.Advance(time.Minute)
	fixture.pass()
	if uploads := fixture.api.keyPackageUploads; len(uploads) != 3 || len(uploads[2]) != 128 {
		t.Errorf("the renewal an hour on: %d uploads", len(uploads))
	}
}

// A join through the last-resort KeyPackage replaces it at the next pass, well before its 60 days, since its leaf
// key is every Welcome's that package served; a pass after the replacement uploads nothing more (DESIGN-DETAILS
// 6.2.2, TestALastResortJoinSelfUpdatesAtOnce's upkeep half).
func TestGkmUpkeepReplacesTheLastResortKeyPackageAfterAJoinThroughIt(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	fixture.pass()
	if len(fixture.api.keyPackageUploads) != 1 {
		t.Fatal("no first set")
	}
	fixture.clock.Advance(time.Hour)
	fixture.pass()
	if len(fixture.api.keyPackageUploads) != 1 {
		t.Fatal("a KeyPackage went up with nothing due")
	}
	fixture.role.LastResortJoinedAt = fixture.clock.Now()
	fixture.clock.Advance(time.Hour)
	fixture.pass()
	if uploads := fixture.api.keyPackageUploads; len(uploads) != 2 || len(uploads[1]) != 1 {
		t.Fatalf("the last-resort's replacement after a join through it: %d uploads", len(uploads))
	}
	fixture.clock.Advance(time.Hour)
	fixture.pass()
	if len(fixture.api.keyPackageUploads) != 2 {
		t.Errorf("the replaced last-resort KeyPackage went up again")
	}
}

// A running upkeep on a test clock, its loop started, with hints when given.
func startGkmTestUpkeep(t *testing.T, clock *gkmTestClock, hints *GkmHints, api *gkmTestUpkeepApi) *GkmUpkeep {
	t.Helper()
	privateKey := bridge.TestSigningKey("gkm upkeep")
	upkeep, err := NewGkmUpkeep(context.Background(), &GkmUpkeepArgs{
		SidecarId: NewId(),
		Api:       api,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return &bridge.Signed{Body: bytes.Clone(body), Signature: privateKey.Sign(purpose, signedType, body), Type: uint32(signedType)}, nil
		},
		Secrets: newGkmTestSecrets(),
		CreateKeyPackage: func(lastResort bool) (*MlsKeyPackage, error) {
			return &MlsKeyPackage{Encoded: []byte{1}, LastResort: lastResort}, nil
		},
		Role:  func() GkmUpkeepRole { return GkmUpkeepRole{MemberDevice: true} },
		Hints: hints,
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upkeep.Close)
	return upkeep
}

// Waits until upkeep has finished more than after passes.
func awaitGkmUpkeepPasses(upkeep *GkmUpkeep, after int) {
	for {
		count, changed := upkeep.Passes()
		if after < count {
			return
		}
		<-changed
	}
}

// The loop runs a pass at start, at each ask, and every UpkeepInterval.
func TestGkmUpkeepLoopRunsOnItsIntervalAndOnAsks(t *testing.T) {
	clock := newGkmTestClock()
	upkeep := startGkmTestUpkeep(t, clock, nil, &gkmTestUpkeepApi{})
	awaitGkmUpkeepPasses(upkeep, 0)
	<-clock.armed
	upkeep.RefillKeyPackages()
	awaitGkmUpkeepPasses(upkeep, 1)
	<-clock.armed
	clock.Advance(DefaultGkmSettings().UpkeepInterval)
	awaitGkmUpkeepPasses(upkeep, 2)
}

// A key-packages-low hint reaches upkeep through the intake and refills at once.
func TestGkmUpkeepRefillsAtAKeyPackagesLowHint(t *testing.T) {
	clock := newGkmTestClock()
	hints, err := NewGkmHints(context.Background(), &GkmHintsArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	api := &gkmTestUpkeepApi{}
	upkeep := startGkmTestUpkeep(t, clock, hints, api)
	awaitGkmUpkeepPasses(upkeep, 0)
	count, _ := upkeep.Passes()
	hints.Receive(gkmTestNotice(t, PushTopicGkm, 1, &protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_KEY_PACKAGES_LOW}))
	awaitGkmUpkeepPasses(upkeep, count)
	api.stateLock.Lock()
	defer api.stateLock.Unlock()
	if len(api.keyPackageUploads) != 2 || len(api.keyPackageUploads[1]) != 97 {
		t.Errorf("after the hint: %d uploads", len(api.keyPackageUploads))
	}
}

// Waits until upkeep has finished more than after ReaderKey tries between passes.
func awaitGkmUpkeepRetries(upkeep *GkmUpkeep, after int) {
	for {
		count, changed := upkeep.ReaderKeyRetries()
		if after < count {
			return
		}
		<-changed
	}
}

// Waits until clock arms a wait of timeout, passing over the waits armed before it.
func awaitGkmTestArmed(clock *gkmTestClock, timeout time.Duration) {
	for armed := range clock.armed {
		if armed == timeout {
			return
		}
	}
}

// The fixture's upkeep with its loop running until the test ends.
func (self *gkmUpkeepFixture) run() {
	go self.upkeep.run()
	self.t.Cleanup(self.upkeep.Close)
}

// The upkeep's ReaderKey retry as it stands, nil for none.
func (self *gkmUpkeepFixture) readerKeyRetry() *gkmReaderKeyRetry {
	self.upkeep.stateLock.Lock()
	defer self.upkeep.stateLock.Unlock()
	return self.upkeep.readerKeyRetry
}

// A network's first device makes its first ReaderKey upload while gkm is still loading the network's state, which gkm
// refuses with 503 and then the token exchange with its own temporary refusal: the upkeep tries again a second later
// and two seconds after that, and the key stands at gkm 3 s after the first try on the upkeep's clock, with no pass
// between, the same key the keychain kept before the first try. Then no try is due and none is made, and the next
// pass, an UpkeepInterval on, uploads nothing more.
func TestGkmUpkeepTriesARefusedReaderKeyUploadAgainWithinSeconds(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.api.readerKeyRefusals = []error{
		&GkmError{Status: http.StatusServiceUnavailable},
		errors.New("gkm POST /gkm/reader-key: no service token: sidecar api POST /oauth/token refused: 503 temporarily_unavailable"),
	}
	start := fixture.clock.Now()
	fixture.run()
	awaitGkmUpkeepPasses(fixture.upkeep, 0)
	if taken, tried := fixture.api.readerKeyCounts(); taken != 0 || tried != 1 {
		t.Fatalf("the first pass: %d ReaderKeys taken of %d tried", taken, tried)
	}
	digests := fixture.heldDigests()
	if len(digests) != 1 || fixture.upkeep.CurrentReaderKeySha256() != nil {
		t.Fatalf("after the refused upload: %d keys held", len(digests))
	}
	if retry := fixture.readerKeyRetry(); retry == nil || retry.backoff != time.Second {
		t.Fatalf("the retry after the refused upload: %+v", retry)
	}
	awaitGkmTestArmed(fixture.clock, time.Second)
	fixture.clock.Advance(time.Second)
	awaitGkmUpkeepRetries(fixture.upkeep, 0)
	if taken, tried := fixture.api.readerKeyCounts(); taken != 0 || tried != 2 {
		t.Fatalf("the first try again: %d ReaderKeys taken of %d tried", taken, tried)
	}
	awaitGkmTestArmed(fixture.clock, 2*time.Second)
	fixture.clock.Advance(2 * time.Second)
	awaitGkmUpkeepRetries(fixture.upkeep, 1)
	if taken, tried := fixture.api.readerKeyCounts(); taken != 1 || tried != 3 {
		t.Fatalf("the second try again: %d ReaderKeys taken of %d tried", taken, tried)
	}
	if elapsed := fixture.clock.Now().Sub(start); elapsed != 3*time.Second {
		t.Errorf("the ReaderKey stood %s after the first try", elapsed)
	}
	if count, _ := fixture.upkeep.Passes(); count != 1 {
		t.Errorf("%d passes before the ReaderKey stood", count)
	}
	uploaded, _ := gkmTestReaderKeyOf(t, fixture.api.readerKeys[0])
	if !bytes.Equal(uploaded, digests[0]) || !bytes.Equal(fixture.upkeep.CurrentReaderKeySha256(), uploaded) {
		t.Error("the key that stood is not the one kept before the first try")
	}
	if retry := fixture.readerKeyRetry(); retry != nil {
		t.Errorf("a retry is still due after the upload stood: %+v", retry)
	}
	fixture.clock.Advance(DefaultGkmSettings().UpkeepInterval - 3*time.Second)
	awaitGkmUpkeepPasses(fixture.upkeep, 1)
	if taken, tried := fixture.api.readerKeyCounts(); taken != 1 || tried != 3 {
		t.Errorf("after the next pass: %d ReaderKeys taken of %d tried", taken, tried)
	}
	if count, _ := fixture.upkeep.ReaderKeyRetries(); count != 2 {
		t.Errorf("%d tries between passes, want 2", count)
	}
}

// The retry's wait: ReaderKeyRetryWait, twice as long each failed try in a row up to ReaderKeyRetryMaxWait, across a
// pass too; a 429's Retry-After at least; none after gkm's 401 or 400 or an upload that stood, a later failure starting
// over at ReaderKeyRetryWait; none with ReaderKeyRetryWait zero. An upload that found no scope to present, on an api
// that cannot tell its scopes, waits the backoff too.
func TestGkmUpkeepReaderKeyRetryBacksOffToItsCap(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	ctx := context.Background()
	backoff := func() time.Duration {
		t.Helper()
		retry := fixture.readerKeyRetry()
		if retry == nil {
			t.Fatal("no retry is due")
		}
		return retry.backoff
	}
	fixture.api.readerKeyErr = &GkmError{Status: http.StatusServiceUnavailable}
	fixture.pass()
	waits := []time.Duration{backoff()}
	for i := 0; i < 6; i += 1 {
		fixture.upkeep.retryReaderKey(ctx)
		waits = append(waits, backoff())
	}
	fixture.pass()
	waits = append(waits, backoff())
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}
	if !slices.Equal(waits, want) {
		t.Fatalf("the waits %v, want %v", waits, want)
	}

	fixture.api.readerKeyErr = &GkmError{Status: http.StatusTooManyRequests, RetryAfter: 10 * time.Minute}
	fixture.upkeep.retryReaderKey(ctx)
	if retry := fixture.readerKeyRetry(); retry.backoff != time.Minute || retry.retryAfter != 10*time.Minute {
		t.Fatalf("after a 429: %+v", retry)
	}
	retryDue, _ := fixture.upkeep.readerKeyRetryWait()
	if retryDue == nil {
		t.Fatal("no wait after a 429")
	}
	awaitGkmTestArmed(fixture.clock, 10*time.Minute)

	for _, definite := range []error{
		fmt.Errorf("%w: POST /gkm/reader-key", ErrGkmTokenRefused),
		&GkmError{Status: http.StatusBadRequest},
		nil,
	} {
		fixture.api.readerKeyErr = &GkmError{Status: http.StatusServiceUnavailable}
		fixture.upkeep.retryReaderKey(ctx)
		fixture.api.readerKeyErr = definite
		fixture.upkeep.retryReaderKey(ctx)
		if retry := fixture.readerKeyRetry(); retry != nil {
			t.Errorf("a retry after %v: %+v", definite, retry)
		}
		if definite == nil {
			break
		}
		fixture.api.readerKeyErr = &GkmError{Status: http.StatusServiceUnavailable}
		fixture.upkeep.retryReaderKey(ctx)
		if wait := backoff(); wait != time.Second {
			t.Errorf("after %v the backoff starts at %s", definite, wait)
		}
	}

	// a fresh key whose upload finds no scope to present, on an api that cannot tell its scopes
	noScope := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	noScope.api.readerKeyErr = ErrGkmNoScope
	noScope.pass()
	if retry := noScope.readerKeyRetry(); retry == nil || !retry.noScope || retry.backoff != time.Second {
		t.Fatalf("after no scope: %+v", retry)
	}
	if retryDue, scopesChanged := noScope.upkeep.readerKeyRetryWait(); retryDue == nil || scopesChanged != nil {
		t.Error("an api that cannot tell its scopes waits on something else than the backoff")
	}
	// an api that says it holds a scope its uploads do not find is tried again on the backoff, never at once
	inconsistent := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	inconsistent.upkeep.args.Api = &gkmTestHeldScopesApi{gkmTestUpkeepApi: inconsistent.api}
	inconsistent.api.readerKeyErr = ErrGkmNoScope
	inconsistent.pass()
	if retry := inconsistent.readerKeyRetry(); retry == nil || retry.noScope || retry.backoff != time.Second {
		t.Fatalf("after no scope with one held: %+v", retry)
	}
	if retryDue, scopesChanged := inconsistent.upkeep.readerKeyRetryWait(); retryDue == nil || scopesChanged != nil {
		t.Error("an api that holds a scope its upload found none of is not tried on the backoff")
	}
	awaitGkmTestArmed(inconsistent.clock, time.Second)

	settings := DefaultGkmSettings()
	settings.ReaderKeyRetryWait = 0
	off := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	off.upkeep.settings = settings
	off.api.readerKeyErr = &GkmError{Status: http.StatusServiceUnavailable}
	off.pass()
	if retry := off.readerKeyRetry(); retry != nil {
		t.Errorf("a retry with ReaderKeyRetryWait 0: %+v", retry)
	}
}

// An api that says it holds a scope a ReaderKey's upload can present, though its uploads find none.
type gkmTestHeldScopesApi struct {
	*gkmTestUpkeepApi
}

func (self *gkmTestHeldScopesApi) accessScopes() (bool, <-chan struct{}) {
	return true, make(chan struct{})
}

// The POSTs to /gkm/reader-key a fake gkm took.
func gkmTestReaderKeyPosts(transport *gkmTestTransport) []*gkmTestRequest {
	posts := []*gkmTestRequest{}
	for _, request := range transport.taken() {
		if request.method == http.MethodPost && request.path == "/gkm/reader-key" {
			posts = append(posts, request)
		}
	}
	return posts
}

// A network's first device starts its upkeep before any state gives it a repo scope, so its first upload finds no
// scope to present ("gkm: no repo scope to present") and reaches no gkm. A deposit scope alone presents nothing for a
// call on no repo and tries nothing; the state that first gives it an r scope has the key up at once, by the scope's
// change and no clock moved, under a token carrying that scope.
func TestGkmUpkeepPublishesTheReaderKeyWhenItFirstHasAScopeToPresent(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	transport := &gkmTestTransport{}
	tokens := newGkmTestTokens()
	api := newGkmTestApi(t, transport, tokens, fixture.clock)
	fixture.upkeep.args.Api = api
	start := fixture.clock.Now()
	fixture.run()
	awaitGkmUpkeepPasses(fixture.upkeep, 0)
	if posts := gkmTestReaderKeyPosts(transport); len(posts) != 0 {
		t.Fatalf("%d uploads with no scope to present", len(posts))
	}
	if retry := fixture.readerKeyRetry(); retry == nil || !retry.noScope {
		t.Fatalf("the retry after no scope: %+v", retry)
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: NewId(), Role: GkmScopeRoleDeposit}})
	repoId := NewId()
	api.SetRepoScopes([]GkmRepoScope{{RepoId: NewId(), Role: GkmScopeRoleDeposit}, {RepoId: repoId, Role: GkmScopeRoleRead}})
	awaitGkmUpkeepRetries(fixture.upkeep, 0)
	if count, _ := fixture.upkeep.ReaderKeyRetries(); count != 1 {
		t.Errorf("%d tries, the deposit scope's among them", count)
	}
	posts := gkmTestReaderKeyPosts(transport)
	if len(posts) != 1 {
		t.Fatalf("%d uploads once a scope stands", len(posts))
	}
	if !slices.Contains(tokens.scopesOf(posts[0].token), GkmRepoScope{RepoId: repoId, Role: GkmScopeRoleRead}.scope()) {
		t.Errorf("the upload's token holds %v", tokens.scopesOf(posts[0].token))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0].body, signed); err != nil {
		t.Fatal(err)
	}
	digests := fixture.heldDigests()
	if uploaded, _ := gkmTestReaderKeyOf(t, signed); len(digests) != 1 || !bytes.Equal(uploaded, digests[0]) || !bytes.Equal(fixture.upkeep.CurrentReaderKeySha256(), uploaded) {
		t.Error("the key that went up is not the one kept before the first pass")
	}
	if retry := fixture.readerKeyRetry(); retry != nil {
		t.Errorf("a retry is still due after the upload stood: %+v", retry)
	}
	if now := fixture.clock.Now(); !now.Equal(start) {
		t.Errorf("the clock moved to %s", now)
	}
}

// One ReaderKey upload is in flight at most: a try between passes holds passLock across its upload, which every pass
// takes, so a pass a test or the loop asks for meanwhile waits for it and then finds the key up.
func TestGkmUpkeepKeepsOneReaderKeyUploadInFlight(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	fixture.api.readerKeyRefusals = []error{&GkmError{Status: http.StatusServiceUnavailable}}
	fixture.run()
	awaitGkmUpkeepPasses(fixture.upkeep, 0)
	awaitGkmTestArmed(fixture.clock, time.Second)
	entered := make(chan struct{})
	release := make(chan struct{})
	func() {
		fixture.api.stateLock.Lock()
		defer fixture.api.stateLock.Unlock()
		fixture.api.readerKeyEntered, fixture.api.readerKeyRelease = entered, release
	}()
	fixture.clock.Advance(time.Second)
	<-entered
	if fixture.upkeep.passLock.TryLock() {
		fixture.upkeep.passLock.Unlock()
		t.Fatal("a try between passes uploads without passLock")
	}
	func() {
		fixture.api.stateLock.Lock()
		defer fixture.api.stateLock.Unlock()
		fixture.api.readerKeyEntered, fixture.api.readerKeyRelease = nil, nil
	}()
	close(release)
	awaitGkmUpkeepRetries(fixture.upkeep, 0)
	fixture.upkeep.Refresh()
	awaitGkmUpkeepPasses(fixture.upkeep, 1)
	if taken, tried := fixture.api.readerKeyCounts(); taken != 1 || tried != 2 {
		t.Errorf("%d ReaderKeys taken of %d tried", taken, tried)
	}
}

// GkmSettings refuses a ReaderKey valid past §10.5's 7 days or not past its replacement, a refill point past the
// count, a last-resort renewed no sooner than the set, and a ReaderKey retry whose wait shrinks or stops below where
// it starts.
func TestGkmSettingsRefuseWhatTheDesignCannotTake(t *testing.T) {
	if err := DefaultGkmSettings().validate(); err != nil {
		t.Fatalf("the defaults: %v", err)
	}
	for _, edit := range []func(settings *GkmSettings){
		func(settings *GkmSettings) { settings.ReaderKeyLifetime = GkmReaderKeyLifetime + time.Minute },
		func(settings *GkmSettings) { settings.ReaderKeyReplaceAge = settings.ReaderKeyLifetime },
		func(settings *GkmSettings) { settings.KeyPackageLowCount = settings.KeyPackageCount + 1 },
		func(settings *GkmSettings) { settings.KeyPackageLastResortRenewAge = settings.KeyPackageRenewAge },
		func(settings *GkmSettings) { settings.ReaderKeyRetryFactor = 0.5 },
		func(settings *GkmSettings) { settings.ReaderKeyRetryMaxWait = settings.ReaderKeyRetryWait / 2 },
	} {
		settings := DefaultGkmSettings()
		edit(settings)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("a refused value passed: %v", err)
		}
	}
}

// Upkeep rejects a fresh key that would exceed its local record limit before saving or uploading it.
func TestGkmUpkeepChecksReaderKeySizeBeforeSavingOrUploading(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{})
	now := fixture.clock.Now()
	fixture.upkeep.settings.ReaderKeySignedMaxByteCount = 4 * 1024
	if err := fixture.upkeep.keepReaderKey(t.Context(), now); !errors.Is(err, ErrGkmMalformed) {
		t.Fatalf("a double-signed ReaderKey past the configured limit: %v", err)
	}
	if names, err := fixture.secrets.List(gkmUpkeepReaderKeyPrefix); err != nil || len(names) != 0 {
		t.Fatalf("a refused ReaderKey left %d keychain records: %v", len(names), err)
	}
	if _, tried := fixture.api.readerKeyCounts(); tried != 0 {
		t.Fatalf("a refused ReaderKey was uploaded %d times", tried)
	}

	fixture.upkeep.settings.ReaderKeySignedMaxByteCount = DefaultGkmSettings().ReaderKeySignedMaxByteCount
	if err := fixture.upkeep.keepReaderKey(t.Context(), now); err != nil {
		t.Fatalf("ReaderKey upkeep under the default limit: %v", err)
	}
	if held := fixture.heldDigests(); len(held) != 1 || !bytes.Equal(held[0], fixture.upkeep.CurrentReaderKeySha256()) {
		t.Fatal("upkeep did not keep one readable, published ReaderKey")
	}
	if taken, tried := fixture.api.readerKeyCounts(); taken != 1 || tried != 1 {
		t.Fatalf("the default limit gave %d successful uploads in %d tries", taken, tried)
	}
}

// The reader holds each local record to the same configured signed size limit.
func TestGkmReaderKeyRecordIsHeldToItsSettingsBound(t *testing.T) {
	body, err := proto.Marshal(&protocol.ReaderKey{XwingPublicKey: bytes.Repeat([]byte{7}, 1216)})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: body, Signature: bytes.Repeat([]byte{8}, bridge.SigningSignatureSize)})
	if err != nil {
		t.Fatal(err)
	}
	record := &gkmReaderKeyRecord{
		signedAt: time.UnixMilli(1_800_000_000_000),
		notAfter: time.UnixMilli(1_800_000_000_000).Add(7 * 24 * time.Hour),
		seed:     bytes.Repeat([]byte{9}, gkmUpkeepSeedByteCount),
		signed:   signed,
	}
	encoded := record.encode()
	if _, err := decodeGkmReaderKeyRecord(encoded, DefaultGkmSettings().ReaderKeySignedMaxByteCount); err != nil {
		t.Fatalf("a record at the default bound: %v", err)
	}
	if _, err := decodeGkmReaderKeyRecord(encoded, len(signed)-1); !errors.Is(err, ErrGkmMalformed) || !strings.Contains(err.Error(), "length") {
		t.Errorf("a record past a bound of %d bytes: %v", len(signed)-1, err)
	}
	if _, err := decodeGkmReaderKeyRecord(encoded, len(signed)); err != nil {
		t.Errorf("a record at a bound of its own size: %v", err)
	}
}
