//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A holder's world: the filer world's net and heads as the accepting network's config, a keyring, and a config
// generation and write gate a test moves.
type testBridgeShareHolder struct {
	t       *testing.T
	world   *testBridgeFileWorld
	keys    *testBridgeShareKeys
	renewer *BridgeShareSignerRenewer
	shareId Id

	stateLock sync.Mutex
	// the config's generation as the holder reads it, and the least generation evs takes a head sealed at
	generation uint64
	covers     uint64
	// run inside a SaveHead before the gate judges it: where a removal's rotation lands
	beforeWrite func()
	// how many of the next SaveHeads find that another writer's head landed since they read theirs
	beaten int
	// the generation each SaveHead was sealed at, and the files it refused
	refused [][]byte
	// how often the newest log was read, and what a renewal is told of the log and of the share
	catchUps int
	offline  error
	ended    error
	endsMs   int64
}

// The write gate: a head sealed at the holder's generation lands only when that generation covers the config's
// holders_shrunk_at.
type testBridgeShareHolderWriter struct {
	holder *testBridgeShareHolder
}

func (self testBridgeShareHolderWriter) RenewShareSigner(ctx context.Context, shareId Id, file []byte) (*bridge.AuthPin, error) {
	holder := self.holder
	edit := func(head *ConfigHead) (*ConfigHead, error) {
		return head.WithFile(ConfigHeadBridgeSharePath(shareId), file)
	}
	holder.stateLock.Lock()
	sealedAt := holder.generation
	beforeWrite := holder.beforeWrite
	holder.beforeWrite = nil
	beaten := 0 < holder.beaten
	if beaten {
		holder.beaten -= 1
	}
	holder.stateLock.Unlock()
	if beforeWrite != nil {
		beforeWrite()
	}
	if beaten {
		return nil, fmt.Errorf("%w: another writer's head landed first", ErrConfigHeadConflict)
	}
	holder.stateLock.Lock()
	covers := holder.covers
	holder.stateLock.Unlock()
	if sealedAt < covers {
		// what the refused head would have held, so a test sees its seed never lands
		base := holder.world.net.log.State().Base()
		head, err := holder.world.heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err == nil {
			if next, err := edit(head); err == nil {
				holder.stateLock.Lock()
				holder.refused = append(holder.refused, next.File(ConfigHeadBridgeSharePath(holder.shareId)))
				holder.stateLock.Unlock()
			}
		}
		return nil, fmt.Errorf("evs: a head sealed at generation %d, which no longer covers the repo's holders", sealedAt)
	}
	return holder.world.heads.SaveHead(ctx, edit)
}

func newTestBridgeShareHolder(t *testing.T) *testBridgeShareHolder {
	t.Helper()
	world := newTestBridgeFileWorld(t, true)
	keys := newTestBridgeShareKeys(t)
	keys.clock = world.clock
	keyStore, _ := NewBridgeShareKeyLocalStore(keys.store)
	keyring, err := NewBridgeShareKeyring(&BridgeShareKeyringArgs{Store: keyStore, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	keys.keyring = keyring
	holder := &testBridgeShareHolder{t: t, world: world, keys: keys, shareId: testConfigId("holder share"), generation: 7, covers: 7}
	if _, err := keyring.Create(context.Background(), holder.shareId); err != nil {
		t.Fatal(err)
	}
	// the first signer, which the accept writes
	first, err := keyring.Certify(context.Background(), holder.shareId, 7)
	if err != nil {
		t.Fatal(err)
	}
	firstBytes, err := proto.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.heads.SaveHead(context.Background(), func(head *ConfigHead) (*ConfigHead, error) {
		return head.WithFile(ConfigHeadBridgeSharePath(holder.shareId), firstBytes)
	}); err != nil {
		t.Fatal(err)
	}
	holder.renewer, err = NewBridgeShareSignerRenewer(&BridgeShareSignerRenewerArgs{
		Keyring: keyring, Config: testBridgeFileConfig{net: world.net}, Heads: world.heads,
		Writer:    func() BridgeShareSignerWriter { return testBridgeShareHolderWriter{holder: holder} },
		CatchUp:   holder.catchUp,
		Renewable: holder.renewable,
		Generation: func(ctx context.Context) (uint64, error) {
			holder.stateLock.Lock()
			defer holder.stateLock.Unlock()
			return holder.generation, nil
		},
		Clock: world.clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return holder
}

// The newest log read, and how the share stands on it, as a test set them.
func (self *testBridgeShareHolder) catchUp(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.catchUps += 1
	return self.offline
}

func (self *testBridgeShareHolder) renewable(ctx context.Context, shareId Id) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.endsMs, self.ended
}

// The network rotates its config to generation, for a removal when shrunk: evs then takes no head sealed below it.
func (self *testBridgeShareHolder) rotate(generation uint64, shrunk bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.generation = generation
	if shrunk {
		self.covers = generation
	}
}

// The share's file in the head saved last, nil for none.
func (self *testBridgeShareHolder) file() *bridge.BridgeShareSigner {
	self.t.Helper()
	head, _ := self.world.heads.savedHead()
	if head == nil {
		return nil
	}
	fileBytes := head.File(ConfigHeadBridgeSharePath(self.shareId))
	if fileBytes == nil {
		return nil
	}
	file := &bridge.BridgeShareSigner{}
	if err := proto.Unmarshal(fileBytes, file); err != nil {
		self.t.Fatal(err)
	}
	return file
}

func (self *testBridgeShareHolder) renew(want bool) {
	self.t.Helper()
	landed, err := self.renewer.Renew(context.Background(), self.shareId)
	if err != nil || landed != want {
		self.t.Fatalf("a renewal landed %t, expected %t: %v", landed, want, err)
	}
}

// §17.9's renew row: a holder writes a signer when the share has no file, when the config's generation passed the
// file's, and when the file's cert has under 3 days left, each with a new seed; a pass that finds none of them writes
// nothing.
func TestRenewalIsDueOnlyWhenItsRowSays(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	first := holder.file()
	if first == nil || first.GetConfigGeneration() != 7 {
		t.Fatalf("the first signer: %v", first.GetConfigGeneration())
	}
	_, saves := holder.world.heads.savedHead()
	holder.renew(false)
	holder.world.clock.advance(23 * time.Hour)
	holder.renew(false)
	if _, again := holder.world.heads.savedHead(); again != saves || holder.catchUps != 0 {
		t.Fatalf("a pass that was not due saved %d heads and read the log %d times", again-saves, holder.catchUps)
	}
	// under 6 days left: renewed at its generation, over the newest log
	holder.world.clock.advance(2 * time.Hour)
	holder.renew(true)
	second := holder.file()
	if second.GetConfigGeneration() != 7 || bytes.Equal(second.GetSignerSeed(), first.GetSignerSeed()) {
		t.Fatal("the renewal at its generation reused a seed or moved the generation")
	}
	// a new generation: renewed at once
	holder.rotate(8, false)
	holder.renew(true)
	third := holder.file()
	if third.GetConfigGeneration() != 8 || bytes.Equal(third.GetSignerSeed(), second.GetSignerSeed()) {
		t.Fatal("the renewal at a new generation")
	}
	holder.renew(false)
	if holder.catchUps != 2 {
		t.Errorf("two renewals read the newest log %d times", holder.catchUps)
	}
	// a device with no config writer renews nothing
	renewer, err := NewBridgeShareSignerRenewer(&BridgeShareSignerRenewerArgs{
		Keyring: holder.keys.keyring, Config: testBridgeFileConfig{net: holder.world.net}, Heads: holder.world.heads,
		CatchUp: holder.catchUp, Renewable: holder.renewable,
		Generation: func(ctx context.Context) (uint64, error) { return 9, nil }, Clock: holder.world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renewer.Renew(context.Background(), holder.shareId); !errors.Is(err, ErrBridgeShareSignerRenew) {
		t.Errorf("no config writer: %v", err)
	}
	// every share held is passed over, and one whose key is not held is not renewed
	if renewed, err := holder.renewer.RenewAll(context.Background()); err != nil || len(renewed) != 0 {
		t.Errorf("a pass over every share: %v, %v", renewed, err)
	}
	// a share whose file no person's yes wrote is never due
	if landed, err := holder.renewer.Renew(context.Background(), testConfigId("holder share not held")); err != nil || landed {
		t.Errorf("a share the config holds no file of: %t, %v", landed, err)
	}
}

// A renewal goes no further than the person's yes: the renewed cert ends with the share, a share that runs as long as
// its cert is not renewed again, and with the share ended, the log out of reach or no word how it stands, nothing is
// certified and nothing written.
func TestRenewalEndsWithItsShare(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	first := holder.file()
	_, saves := holder.world.heads.savedHead()
	holder.world.clock.advance(100 * time.Hour)
	for name, set := range map[string]func(){
		"a share that was ended": func() { holder.ended = ErrBridgeShareNotRenewable },
		"the log out of reach":   func() { holder.offline = errors.New("offline") },
	} {
		holder.ended, holder.offline = nil, nil
		set()
		if landed, err := holder.renewer.Renew(context.Background(), holder.shareId); landed || !errors.Is(err, ErrBridgeShareSignerRenew) {
			t.Errorf("%s: landed %t, %v", name, landed, err)
		}
	}
	if _, again := holder.world.heads.savedHead(); again != saves || !bytes.Equal(holder.file().GetSignerSeed(), first.GetSignerSeed()) {
		t.Fatal("a refused renewal wrote a head")
	}
	holder.ended, holder.offline = nil, nil
	holder.endsMs = holder.world.clock.Now().Add(80 * time.Hour).UnixMilli()
	holder.renew(true)
	head, _ := holder.world.heads.savedHead()
	use, err := ReadBridgeShareSigner(head, holder.shareId)
	if err != nil || use.NotAfterMs != holder.endsMs {
		t.Fatalf("the renewed cert ends at %d, the share at %d: %v", use.NotAfterMs, holder.endsMs, err)
	}
	holder.renew(false)
	// turned on for longer by a person: renewed again
	holder.endsMs = holder.world.clock.Now().Add(700 * time.Hour).UnixMilli()
	holder.renew(true)
}

// A key store that panics as it reads the key named so.
type testBridgeSharePanickingStore struct {
	BridgeShareKeyStore
	panicsAt string
}

func (self *testBridgeSharePanickingStore) ReadShareKey(ctx context.Context, name string) ([]byte, error) {
	if name == self.panicsAt {
		panic("a share key that did not expect it")
	}
	return self.BridgeShareKeyStore.ReadShareKey(ctx, name)
}

// A share whose renewal panics is one that did not land: the shares after it are renewed in the same pass, and it is
// renewed too once its renewal runs, so one share never ends another.
func TestAShareWhoseRenewalPanicsLeavesTheOthersRenewed(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	ctx := t.Context()
	keyStore, err := NewBridgeShareKeyLocalStore(holder.keys.store)
	if err != nil {
		t.Fatal(err)
	}
	store := &testBridgeSharePanickingStore{BridgeShareKeyStore: keyStore}
	keyring, err := NewBridgeShareKeyring(&BridgeShareKeyringArgs{Store: store, Clock: holder.world.clock})
	if err != nil {
		t.Fatal(err)
	}
	// a second share this device took, with the signer its accept wrote
	beside := testConfigId("holder share beside")
	if _, err := keyring.Create(ctx, beside); err != nil {
		t.Fatal(err)
	}
	first, err := keyring.Certify(ctx, beside, 7)
	if err != nil {
		t.Fatal(err)
	}
	firstBytes, err := proto.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.world.heads.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		return head.WithFile(ConfigHeadBridgeSharePath(beside), firstBytes)
	}); err != nil {
		t.Fatal(err)
	}
	shareIds, err := keyring.Shares(ctx)
	if err != nil || len(shareIds) != 2 {
		t.Fatalf("the shares held: %v, %v", shareIds, err)
	}
	renewer, err := NewBridgeShareSignerRenewer(&BridgeShareSignerRenewerArgs{
		Keyring: keyring, Config: testBridgeFileConfig{net: holder.world.net}, Heads: holder.world.heads,
		Writer:  func() BridgeShareSignerWriter { return testBridgeShareHolderWriter{holder: holder} },
		CatchUp: holder.catchUp, Renewable: holder.renewable,
		// both signers are of the generation before
		Generation: func(ctx context.Context) (uint64, error) { return 8, nil },
		Clock:      holder.world.clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	store.panicsAt = bridgeShareKeyName(shareIds[0])
	if renewed, err := renewer.RenewAll(ctx); !errors.Is(err, ErrBridgeShareSignerRenew) || !slices.Equal(renewed, shareIds[1:]) {
		t.Fatalf("with the first share's renewal panicking the pass renewed %v of %v: %v", renewed, shareIds, err)
	}
	store.panicsAt = ""
	if renewed, err := renewer.RenewAll(ctx); err != nil || !slices.Equal(renewed, shareIds[:1]) {
		t.Fatalf("the next pass renewed %v of %v: %v", renewed, shareIds, err)
	}
}

// FS-38's stale holder (§17.9's renew row; §10.6's write gate): a holder that read generation 7 and certified it writes
// after the network rotated to 8 for a removal. evs refuses the head sealed at 7, the signer it carried is dropped,
// and the holder starts over at 8 with a new seed, so the removed sidecar, which holds 7's key, reads no seed of a new
// cert.
func TestAStaleHoldersRenewalIsRefusedAndRemade(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	before := holder.file()
	// the rotation lands between the holder's read of the generation and its write
	holder.world.clock.advance(100 * time.Hour)
	holder.stateLock.Lock()
	holder.beforeWrite = func() { holder.rotate(8, true) }
	holder.stateLock.Unlock()
	holder.renew(true)
	after := holder.file()
	if after.GetConfigGeneration() != 8 {
		t.Fatalf("the signer that landed is of generation %d", after.GetConfigGeneration())
	}
	if len(holder.refused) != 1 {
		t.Fatalf("the gate refused %d heads", len(holder.refused))
	}
	dropped := &bridge.BridgeShareSigner{}
	if err := proto.Unmarshal(holder.refused[0], dropped); err != nil {
		t.Fatal(err)
	}
	if dropped.GetConfigGeneration() != 7 || bytes.Equal(dropped.GetSignerSeed(), before.GetSignerSeed()) {
		t.Fatal("the refused head did not carry a new signer of the stale generation")
	}
	if bytes.Equal(dropped.GetSignerSeed(), after.GetSignerSeed()) {
		t.Fatal("the seed the gate refused landed at the next generation")
	}
	// a refusal with the generation unmoved is not retried: the next pass tries again
	holder.world.clock.advance(100 * time.Hour)
	holder.stateLock.Lock()
	holder.covers = 9
	holder.stateLock.Unlock()
	if _, err := holder.renewer.Renew(context.Background(), holder.shareId); !errors.Is(err, ErrBridgeShareSignerRenew) {
		t.Fatalf("a refused renewal: %v", err)
	}
	if len(holder.refused) != 2 || !bytes.Equal(holder.file().GetSignerSeed(), after.GetSignerSeed()) {
		t.Fatalf("the gate refused %d heads, or the file changed", len(holder.refused))
	}
}

// A clock whose timers fire only where the test says so, each wait told on waits first.
type testRenewClock struct {
	*identityTestClock
	waits chan time.Duration
	fire  chan time.Time
}

// Tells of the wait, which the test ends.
func (self *testRenewClock) After(timeout time.Duration) <-chan time.Time {
	self.waits <- timeout
	return self.fire
}

// A renewal that met another writer's head, as the save that takes a removed device's name out lands while the holder
// renews for the same rotation, starts over on that head in the same pass. Beaten at every start, it leaves the signer
// to the next pass.
func TestARenewalAnotherWriterBeatStartsOverAtOnce(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	before := holder.file()
	holder.rotate(8, true)
	holder.stateLock.Lock()
	holder.beaten = 2
	holder.stateLock.Unlock()
	holder.renew(true)
	after := holder.file()
	if after.GetConfigGeneration() != 8 || bytes.Equal(after.GetSignerSeed(), before.GetSignerSeed()) {
		t.Fatalf("the signer after another writer's heads is of generation %d", after.GetConfigGeneration())
	}
	holder.rotate(9, true)
	holder.stateLock.Lock()
	holder.beaten = DefaultBridgeShareSignerSettings().RenewAttemptCount
	holder.stateLock.Unlock()
	if _, err := holder.renewer.Renew(t.Context(), holder.shareId); !errors.Is(err, ErrConfigHeadConflict) || !errors.Is(err, ErrBridgeShareSignerRenew) {
		t.Fatalf("a renewal beaten at every start: %v", err)
	}
	if holder.beaten != 0 || holder.file().GetConfigGeneration() != 8 {
		t.Fatalf("a renewal beaten at every start left %d starts and a signer of generation %d", holder.beaten, holder.file().GetConfigGeneration())
	}
}

// A pass that left a due signer unwritten is followed by another within seconds, each further one after twice as long up
// to five minutes, and the hourly pass is back once the signer landed: a removed device holds the old signer until then.
func TestAFailedRenewalIsTriedAgainSoon(t *testing.T) {
	holder := newTestBridgeShareHolder(t)
	clock := &testRenewClock{identityTestClock: holder.world.clock, waits: make(chan time.Duration), fire: make(chan time.Time)}
	holder.renewer.clock = clock
	// the signer that the accept wrote is due: its cert has 68 of its 168 hours left
	clock.advance(100 * time.Hour)
	// evs refuses every head: it holds a removal whose generation this device was not given yet
	holder.stateLock.Lock()
	holder.covers = 8
	holder.stateLock.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		holder.renewer.Run(ctx, nil)
	}()
	for i, want := range []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute,
	} {
		if wait := <-clock.waits; wait != want {
			t.Errorf("after %d failed passes the next waits %s, expected %s", i+1, wait, want)
		}
		if i == 7 {
			holder.rotate(8, true)
		}
		clock.fire <- time.Time{}
	}
	if wait := <-clock.waits; wait != time.Hour {
		t.Errorf("after the signer landed the next pass waits %s", wait)
	}
	if file := holder.file(); file == nil || file.GetConfigGeneration() != 8 {
		t.Errorf("the signer that landed: generation %d", file.GetConfigGeneration())
	}
	// a failure after that starts again from the shortest wait
	holder.stateLock.Lock()
	holder.generation, holder.covers = 9, 10
	holder.stateLock.Unlock()
	clock.fire <- time.Time{}
	if wait := <-clock.waits; wait != 5*time.Second {
		t.Errorf("the first failed pass after one that landed waits %s", wait)
	}
	cancel()
	<-done
}

// §17.9's use row: a sidecar signs with a share's file only when it is its path's share, its cert is a ShareCert of
// that share at the file's generation certifying the seed, the cert is unexpired, and its generation is no lower than
// the newest this sidecar used.
func TestASignerIsUsedOnlyAsItsFileCertifies(t *testing.T) {
	keys := newTestBridgeShareKeys(t)
	net := newTestConfigNet(t)
	ctx := context.Background()
	shareId, otherId := testConfigId("use share"), testConfigId("use other share")
	sharePublicKey, err := keys.keyring.Create(ctx, shareId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.keyring.Create(ctx, otherId); err != nil {
		t.Fatal(err)
	}
	headOf := func(path string, file *bridge.BridgeShareSigner) *ConfigHead {
		fileBytes, err := proto.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis, path: fileBytes})
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	file, err := keys.keyring.Certify(ctx, shareId, 7)
	if err != nil {
		t.Fatal(err)
	}
	nowMs := keys.clock.Now().UnixMilli()
	use, err := ReadBridgeShareSigner(headOf(ConfigHeadBridgeSharePath(shareId), file), shareId)
	if err != nil || use.Generation != 7 || use.NotAfterMs != nowMs+(168*time.Hour).Milliseconds() {
		t.Fatalf("the use: %v, %v", use, err)
	}
	if err := BridgeShareSignerUsable(use, 7, nowMs); err != nil {
		t.Fatal(err)
	}
	// what it signs verifies at a host under the pinned ShareKey
	windowPublicKey := bytes.Repeat([]byte{0x77}, 32)
	delegation := &bridge.WindowDelegation{
		NetworkId: testConfigId("use network").Bytes(), SubjectSidecarId: testConfigId("use subject").Bytes(),
		WindowClientId: testConfigId("use window").Bytes(), WindowClientPublicKey: windowPublicKey,
		TargetSidecarId: testConfigId("use target").Bytes(), NotAfterMs: nowMs + 1000,
		ShareId: shareId.Bytes(), ShareCert: use.CertSigned,
	}
	signed, err := bridge.WindowDelegationSigned(delegation, use.sign, nil)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := bridge.VerifyWindowDelegationAdmission(signed, &bridge.WindowDelegationCheck{
		NetworkId: delegation.NetworkId, WindowClientId: delegation.WindowClientId, WindowClientPublicKey: windowPublicKey,
		TargetSidecarId: delegation.TargetSidecarId, NowMs: nowMs,
		IdentityKey: func(sidecarId []byte) ([]byte, bool) { return nil, false },
		Share: func(got []byte) (*bridge.WindowDelegationShare, bool) {
			return &bridge.WindowDelegationShare{ShareKeySha256: testSigningKeyHash(sharePublicKey), Generation: 7}, bytes.Equal(got, shareId.Bytes())
		},
	})
	if err != nil || admission.ShareCert.GetConfigGeneration() != 7 {
		t.Fatalf("a host's admission of what the signer signed: %v", err)
	}
	if _, err := use.sign(bridge.SignedPurposeWindowDelegation, bridge.SignedType_SIGNED_SHARE_CERT, []byte("x")); !errors.Is(err, ErrBridgeShareSignerRefused) {
		t.Errorf("a signer asked to sign another type: %v", err)
	}

	otherFile, err := keys.keyring.Certify(ctx, otherId, 7)
	if err != nil {
		t.Fatal(err)
	}
	otherGeneration := proto.Clone(file).(*bridge.BridgeShareSigner)
	otherGeneration.ConfigGeneration = 8
	otherSeed := proto.Clone(file).(*bridge.BridgeShareSigner)
	otherSeed.SignerSeed = bytes.Repeat([]byte{0x42}, 32)
	shortSeed := proto.Clone(file).(*bridge.BridgeShareSigner)
	shortSeed.SignerSeed = shortSeed.SignerSeed[:16]
	noCert := proto.Clone(file).(*bridge.BridgeShareSigner)
	noCert.ShareCert = []byte("no certificate")
	renamed := proto.Clone(otherFile).(*bridge.BridgeShareSigner)
	renamed.ShareId = shareId.Bytes()
	for name, refused := range map[string]*bridge.BridgeShareSigner{
		"another share's file under the path":       otherFile,
		"another share's cert under the share's id": renamed,
		"a cert of another generation":              otherGeneration,
		"a seed the cert does not certify":          otherSeed,
		"a short seed":                              shortSeed,
		"no certificate":                            noCert,
	} {
		if _, err := ReadBridgeShareSigner(headOf(ConfigHeadBridgeSharePath(shareId), refused), shareId); !errors.Is(err, ErrBridgeShareSignerRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, edit := range map[string]func(*bridge.Signed){
		"only the Ed25519 half":  func(cert *bridge.Signed) { cert.Signature = cert.Signature[:64] },
		"only the ML-DSA half":   func(cert *bridge.Signed) { cert.Signature = cert.Signature[64:] },
		"a short key ID":         func(cert *bridge.Signed) { cert.KeyId = cert.KeyId[:bridge.SigningKeyHashSize-1] },
		"a short carried key":    func(cert *bridge.Signed) { cert.PublicKey = make([]byte, bridge.SigningPublicKeySize-1) },
		"no carried key":         func(cert *bridge.Signed) { cert.PublicKey = nil },
		"a wrong carried key":    func(cert *bridge.Signed) { cert.PublicKey[0] ^= 1 },
		"identity-only evidence": func(cert *bridge.Signed) { cert.Webauthn = &bridge.WebAuthnEvidence{KeyId: shareId.Bytes()} },
	} {
		cert := &bridge.Signed{}
		if err := proto.Unmarshal(file.GetShareCert(), cert); err != nil {
			t.Fatal(err)
		}
		edit(cert)
		refused := proto.Clone(file).(*bridge.BridgeShareSigner)
		refused.ShareCert, err = proto.Marshal(cert)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadBridgeShareSigner(headOf(ConfigHeadBridgeSharePath(shareId), refused), shareId); !errors.Is(err, ErrBridgeShareSignerRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if use, err := ReadBridgeShareSigner(headOf(ConfigHeadBridgeSharePath(otherId), otherFile), shareId); use != nil || err != nil {
		t.Errorf("a head with no file for the share: %v, %v", use, err)
	}
	if err := BridgeShareSignerUsable(use, 8, nowMs); !errors.Is(err, ErrBridgeShareSignerRefused) {
		t.Errorf("below the floor: %v", err)
	}
	if err := BridgeShareSignerUsable(use, 7, use.NotAfterMs); !errors.Is(err, ErrBridgeShareSignerRefused) {
		t.Errorf("an expired cert: %v", err)
	}
	if err := BridgeShareSignerUsable(nil, 0, nowMs); !errors.Is(err, ErrBridgeShareSignerRefused) {
		t.Errorf("no signer: %v", err)
	}
	// an unexpired signer of an older generation than the config's goes on until the holder's renewal lands
	if err := BridgeShareSignerUsable(use, 6, use.NotAfterMs-1); err != nil {
		t.Errorf("an unexpired signer above the floor: %v", err)
	}
}

// A seed is in no rendering of a signer's use (I-7): not its prints, not its JSON.
func TestSeedsNeverLeaveTheSigner(t *testing.T) {
	keys := newTestBridgeShareKeys(t)
	ctx := context.Background()
	shareId := testConfigId("seed share")
	if _, err := keys.keyring.Create(ctx, shareId); err != nil {
		t.Fatal(err)
	}
	file, err := keys.keyring.Certify(ctx, shareId, 3)
	if err != nil {
		t.Fatal(err)
	}
	fileBytes, _ := proto.Marshal(file)
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: newTestConfigNet(t).signedGenesis, ConfigHeadBridgeSharePath(shareId): fileBytes})
	if err != nil {
		t.Fatal(err)
	}
	use, err := ReadBridgeShareSigner(head, shareId)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(use)
	if err != nil {
		t.Fatal(err)
	}
	valueEncoded, _ := json.Marshal(*use)
	seed := file.GetSignerSeed()
	for name, rendering := range map[string]string{
		"%v": fmt.Sprintf("%v", use), "%+v": fmt.Sprintf("%+v", use), "%#v": fmt.Sprintf("%#v", use),
		"value %v": fmt.Sprintf("%v", *use), "value %+v": fmt.Sprintf("%+v", *use), "value %#v": fmt.Sprintf("%#v", *use),
		"%s": fmt.Sprintf("%s", use), "json": string(encoded), "value json": string(valueEncoded),
	} {
		for _, form := range []string{fmt.Sprintf("%x", seed), fmt.Sprintf("%v", seed), fmt.Sprintf("%d", seed[:4]), string(seed)} {
			if bytes.Contains([]byte(rendering), []byte(form[:min(len(form), 12)])) {
				t.Errorf("%s holds the seed", name)
			}
		}
	}
}

// The floor of the use row: the newest generation a sidecar signed with is saved before it signs with it, never
// falls, and a restart starts from what was saved.
func TestASignersFloorIsSavedBeforeItIsUsed(t *testing.T) {
	shareId := testConfigId("floor share")
	saved := map[Id]uint64{}
	saveErr := error(nil)
	floors := NewBridgeShareSignerFloors(nil, func(floors map[Id]uint64) error {
		if saveErr != nil {
			return saveErr
		}
		saved = floors
		return nil
	})
	if err := floors.Use(shareId, 7); err != nil || floors.Floor(shareId) != 7 || saved[shareId] != 7 {
		t.Fatalf("a first use: %v", err)
	}
	if err := floors.Use(shareId, 6); err != nil || floors.Floor(shareId) != 7 {
		t.Fatalf("a lower use moved the floor: %v", err)
	}
	saveErr = errors.New("the store is full")
	if err := floors.Use(shareId, 9); err == nil || floors.Floor(shareId) != 7 {
		t.Fatalf("a floor that was not saved rose: %v", err)
	}
	restarted := NewBridgeShareSignerFloors(saved, nil)
	if restarted.Floor(shareId) != 7 || restarted.Floor(testConfigId("floor other")) != 0 {
		t.Fatal("a restart lost the floor")
	}
}

// §17.9's bound row: a share's holder that is no longer one, its device revoked, is named by every compile of the
// accepting network in bridge_alarm share_holder_removed, once a share; a holder that stands alarms nothing.
func TestARemovedShareHolderIsNamed(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	holder := net.device("share holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	aliasType := bridge.SignedType_SIGNED_BRIDGE_ALIAS
	net.mustPost(holder, aliasType, net.bridgeAlias(testBridgeShareAliasBody("held share", 0, testBridgePrefix(100, 80, 128, 0, 24))))
	net.mustPost(holder, aliasType, net.bridgeAlias(testBridgeShareAliasBody("held share", 1, testBridgePrefix(100, 80, 129, 0, 24))))
	net.mustPost(net.owner, aliasType, net.bridgeAlias(testBridgeShareAliasBody("owner share", 0, testBridgePrefix(100, 80, 130, 0, 24))))
	if removed, gone := BridgeShareHolderRemoved(net.log.State(), holder.sidecarId); gone || removed != (Id{}) {
		t.Fatal("a holder that stands reads as removed")
	}
	compiled, _ := testBridgeCompile(t, net.view(), net.local())
	if testBridgeCompileAlarmed(compiled, SidecarBridgeAlarmShareHolderRemoved) {
		t.Fatal("a share whose holder stands alarmed")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if removed, gone := BridgeShareHolderRemoved(net.log.State(), holder.sidecarId); !gone || removed != holder.sidecarId {
		t.Fatal("a revoked holder reads as standing")
	}
	compiled, _ = testBridgeCompile(t, net.view(), net.local())
	named := []BridgeAlarm{}
	for _, alarm := range compiled.Alarms {
		if alarm.Reason == SidecarBridgeAlarmShareHolderRemoved {
			named = append(named, alarm)
		}
	}
	if len(named) != 1 || named[0].SidecarId != holder.sidecarId || !strings.Contains(named[0].Detail, hex.EncodeToString(testConfigId("held share").Bytes())) {
		t.Fatalf("the alarms: %+v", named)
	}
	// the next compile finds the same alarm, which the component raises once (raiseAlarms)
	again, _ := testBridgeCompile(t, net.view(), net.local())
	for _, alarm := range again.Alarms {
		if alarm.Reason == SidecarBridgeAlarmShareHolderRemoved && alarm != named[0] {
			t.Fatalf("the alarm changed between compiles: %+v", alarm)
		}
	}
}
