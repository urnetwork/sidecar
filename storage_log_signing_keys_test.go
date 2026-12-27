//go:build !sidecar_http && !sidecar_page && !ios_extension

// The sequencer's verifier past retention (§6.9's keys row; D-TEAM-44): rows hold a signing key's hash, so a verifier
// loaded from a base's rows once retention took the admission before it finds the key only where it was kept. The
// sequencer keeps each network's keys through a verifier's reload while it holds the network, and a cold sequencer, as
// after a restart, asks its SigningKeyFetcher, failing closed without one.

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A look-up that answers the keys it holds by hash, as api's over a network's identity rows, counting what it is asked.
type testSequencerKeysFetcher struct {
	stateLock sync.Mutex
	keys      map[[bridge.SigningKeyHashSize]byte][]byte
	asked     int
}

func (self *testSequencerKeysFetcher) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	if publicKey, found := self.keys[keyHash]; found {
		return append([]byte(nil), publicKey...), nil
	}
	return nil, sidecar.ErrSigningKeyUnknown
}

func (self *testSequencerKeysFetcher) askedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked
}

// A device's statement, a RepoCreate signed by its own key at the tip the world last saw.
func testSequencerKeysRepoCreate(t *testing.T, world *sidecartest.ConfigLogSuiteWorld, deviceId sidecar.Id, deviceKey *bridge.SigningSeamKey) []byte {
	t.Helper()
	signedType := bridge.SignedType_SIGNED_REPO_CREATE
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RepoCreate{
		Header: world.Header(), RepoId: sidecar.NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if err != nil {
		t.Fatal(err)
	}
	purpose, ok := sidecar.ConfigStatementPurpose(signedType)
	if !ok {
		t.Fatalf("no purpose for %s", signedType)
	}
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body: body, SignerId: deviceId.Bytes(), Signature: deviceKey.Sign(purpose, signedType, body), Type: uint32(signedType),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Whether err is the sequencer's refusal at the tip (403).
func testSequencerKeysRefused(err error) bool {
	var refusal *sidecar.ConfigSequencerError
	return errors.As(err, &refusal) && refusal.Status == http.StatusForbidden
}

// The owner admits a device of its member; two folds over the rows that admit it, then retention keeps the older base
// and takes the admission before it. The same sequencer, its verifier dropped, loads again from that base's rows and
// still takes the device's statement; a cold sequencer with no look-up refuses it, the row's key unknown, and one whose
// look-up holds the key takes it.
func TestConfigSequencerFindsRowKeysPastRetention(t *testing.T) {
	ctx := t.Context()
	cluster, err := sidecartest.NewFakeBlobs(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	id := world.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, nil, nil)
	sequencer := sidecartest.ConfigSequencerAdmission{Core: core}
	if err := world.Start(sequencer); err != nil {
		t.Fatal(err)
	}

	deviceKey := bridge.TestSigningKey("rows keys past retention")
	deviceId := sidecar.NewId()
	pin, err := core.AppendStatement(ctx, id, world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.Header(), NetworkId: id.Bytes(), SidecarId: deviceId.Bytes(),
		IdentityPublicKey: deviceKey.PublicKey(), IdentityAlg: "mldsa65-ed25519", MemberId: world.OwnerMemberId().Bytes(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	world.SetTip(pin)
	for range 2 {
		state, err := core.State(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := proto.MarshalOptions{Deterministic: true}.Marshal(state.Rows())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.PostFold(sequencer, rows); err != nil {
			t.Fatal(err)
		}
	}
	retention, err := core.Retain(ctx, id, world.Clock().Now(), &sidecar.ConfigSequencerRetentionSettings{DeleteMaxCount: 1000, ListPageCount: 500})
	if err != nil || retention.DeletedCount == 0 || retention.Point <= pin.GetVersion() {
		t.Fatalf("retention kept the admission: %+v %v", retention, err)
	}

	if err := core.Forget(ctx, id); err != nil {
		t.Fatal(err)
	}
	if pin, err = core.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); err != nil {
		t.Fatalf("the reloaded verifier lost the device's key: %v", err)
	}
	world.SetTip(pin)

	coldSettings := func(fetcher sidecar.SigningKeyFetcher) *sidecar.ConfigSequencerSettings {
		settings := sidecar.DefaultConfigSequencerSettings()
		settings.Clock = world.Clock()
		settings.Verifier.Log = sidecar.NewNoopLogger()
		if fetcher != nil {
			settings.SigningKeyFetcher = func(networkId sidecar.Id) sidecar.SigningKeyFetcher {
				if networkId != id {
					t.Errorf("a look-up for network %s", networkId)
				}
				return fetcher
			}
		}
		return settings
	}
	cold := sidecar.NewConfigSequencer(cluster, coldSettings(nil), nil)
	if state, err := cold.State(ctx, id); err != nil || state.IdentityKey(deviceId) != nil {
		t.Fatalf("a cold verifier with no look-up found a key: %v", err)
	}
	if _, err := cold.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); !testSequencerKeysRefused(err) {
		t.Fatalf("a signer whose key no one holds: %v", err)
	}

	// a look-up that does not answer refuses nothing: the sender hears that the log is unavailable, and tries again
	var unavailable *sidecar.ConfigSequencerError
	unanswered := sidecar.NewConfigSequencer(cluster, coldSettings(testSequencerKeysUnanswered{}), nil)
	if _, err := unanswered.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); !errors.As(err, &unavailable) ||
		unavailable.Status != http.StatusServiceUnavailable || !errors.Is(err, sidecar.ErrConfigSignerKeyWaits) {
		t.Fatalf("a signer whose key's look-up does not answer: %v", err)
	}

	fetcher := &testSequencerKeysFetcher{keys: map[[bridge.SigningKeyHashSize]byte][]byte{
		bridge.SigningKeyHash(deviceKey.PublicKey()): deviceKey.PublicKey(),
	}}
	restarted := sidecar.NewConfigSequencer(cluster, coldSettings(fetcher), nil)
	if pin, err = restarted.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); err != nil {
		t.Fatalf("the look-up's key: %v", err)
	}
	world.SetTip(pin)
	asked := fetcher.askedCount()
	if asked == 0 {
		t.Fatal("the cold verifier did not ask its look-up")
	}
	// the found key is kept for the network: a reload asks nothing again
	if err := restarted.Forget(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); err != nil {
		t.Fatal(err)
	}
	if again := fetcher.askedCount(); again != asked {
		t.Errorf("a reload asked the look-up %d more times", again-asked)
	}
}

// A look-up that does not answer.
type testSequencerKeysUnanswered struct{}

// Never in time.
func (self testSequencerKeysUnanswered) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return nil, context.DeadlineExceeded
}
