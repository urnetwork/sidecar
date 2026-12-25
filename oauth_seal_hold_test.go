//go:build !ios_extension && !sidecar_http

// The hold (DESIGN-COMPUTE §25.6: a device "keeps a ReaderKey's private half while an entry is sealed to it";
// CONN-M13-01): the keeper records the keys its entries stand sealed to, and gkm's upkeep keeps those keys past its
// 30 days. On oauth_seal_test.go's world, and composed with a real GkmUpkeep over its keychain records.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A world device whose own ReaderKeys are a real GkmUpkeep's keychain records and whose hold record is a keychain
// namespace of its own, as deviceSealSidecarHost reads them; the rest is the world's.
type testDeviceSealKeychainHost struct {
	*testDeviceSealDevice
	gkmSecrets  SidecarSecrets
	sealSecrets SidecarSecrets
}

func (self *testDeviceSealKeychainHost) ownReaderKeys() ([]*deviceSealOwnKey, error) {
	return deviceSealKeychainReaderKeys(self.gkmSecrets, DefaultGkmSettings())
}

func (self *testDeviceSealKeychainHost) ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	return deviceSealKeychainPrivateKey(self.gkmSecrets, DefaultGkmSettings(), keySha256)
}

func (self *testDeviceSealKeychainHost) heldReaderKeys() ([][]byte, error) {
	return readDeviceSealHolds(self.sealSecrets)
}

func (self *testDeviceSealKeychainHost) holdReaderKeys(keySha256s [][]byte) error {
	return writeDeviceSealHolds(self.sealSecrets, keySha256s)
}

// One device of the world on a real upkeep: the upkeep, its keychain host, and a sealer and keeper over it.
type testDeviceSealUpkeepDevice struct {
	device     *testDeviceSealDevice
	upkeep     *GkmUpkeep
	gkmSecrets *gkmTestSecrets
	host       *testDeviceSealKeychainHost
	sealer     *DeviceSealer
	keeper     *DeviceSealKeeper
}

// A consented desktop of member whose upkeep keeps the keys its keeper holds when hold is set, and none otherwise.
func newTestDeviceSealUpkeepDevice(t *testing.T, world *testDeviceSealWorld, member *Id, hold bool) *testDeviceSealUpkeepDevice {
	device := world.device(&testDeviceSealDeviceArgs{member: member, consented: true})
	gkmSecrets := newGkmTestSecrets()
	sealSecrets := newGkmTestSecrets()
	args := &GkmUpkeepArgs{
		SidecarId: device.id,
		Api:       &gkmTestUpkeepApi{},
		Sign:      device.signer.sign,
		Secrets:   gkmSecrets,
		Clock:     world.clock,
	}
	if hold {
		args.Held = func(keySha256 []byte) (bool, error) {
			holds, err := readDeviceSealHolds(sealSecrets)
			return deviceSealHolds(holds, keySha256), err
		}
	}
	upkeep, err := newGkmUpkeep(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	host := &testDeviceSealKeychainHost{testDeviceSealDevice: device, gkmSecrets: gkmSecrets, sealSecrets: sealSecrets}
	sealer, err := newDeviceSealer(&deviceSealerArgs{Host: host, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: sealer,
		Store:  device,
		Kinds:  []*DeviceSealRecordKind{testDeviceSealKind()},
		Clock:  world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testDeviceSealUpkeepDevice{device: device, upkeep: upkeep, gkmSecrets: gkmSecrets, host: host, sealer: sealer, keeper: keeper}
}

// The digest of the upkeep's current ReaderKey.
func (self *testDeviceSealUpkeepDevice) currentKey(t *testing.T) []byte {
	t.Helper()
	keySha256 := self.upkeep.CurrentReaderKeySha256()
	if keySha256 == nil {
		t.Fatal("the upkeep holds no current ReaderKey")
	}
	return keySha256
}

// A device back after weeks away runs its upkeep's pass before its keeper's first sync: its entry was sealed to a
// key past the upkeep's 30 days, which the hold keeps, so the entry still opens, the sync re-seals it to the newest
// key, and only then does the next pass erase the old one. Without the hold the same pass erases the key, and the
// device's one copy of the value opens for no one.
func TestDeviceSealHoldKeepsReaderKeyWhileSealed(t *testing.T) {
	ctx := context.Background()
	for _, hold := range []bool{true, false} {
		world := newTestDeviceSealWorld(t)
		member := NewId()
		desktop := newTestDeviceSealUpkeepDevice(t, world, &member, hold)
		repoId := world.newRepo(member)
		desktop.upkeep.pass(ctx)
		first := desktop.currentKey(t)

		value := []byte("the refresh token only this desktop holds")
		secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
		if err := secret.Seal(ctx, desktop.sealer, repoId, value); err != nil {
			t.Fatal(err)
		}
		world.putRecord(repoId, &testDeviceSealRecord{Label: "personal", Secrets: []*DeviceSealedSecret{secret}})
		if err := desktop.keeper.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		if holds, err := readDeviceSealHolds(desktop.host.sealSecrets); err != nil || len(holds) != 1 || !bytes.Equal(holds[0], first) {
			t.Fatalf("the hold after the first sync: %x %v", holds, err)
		}

		// weeks away: past the first key's not_after and the 30 days upkeep keeps it, the upkeep's pass before any sync
		world.clock.Advance(GkmReaderKeyLifetime + DefaultGkmSettings().ReaderKeyKeepAfterNotAfter + time.Hour)
		desktop.upkeep.pass(ctx)
		_, keptErr := desktop.upkeep.ReaderPrivateKey(first)
		if !hold {
			if !errors.Is(keptErr, ErrGkmKeyMissing) {
				t.Fatalf("with no hold the first key is kept: %v", keptErr)
			}
			if _, _, err := world.record(repoId).Secrets[0].Open(ctx, desktop.sealer, repoId); !errors.Is(err, ErrDeviceSealNoEntry) {
				t.Errorf("with no hold the entry on an erased key: %v", err)
			}
			// all the device can do is ask, and no device holds the value to answer it
			if result, err := desktop.keeper.SyncRepo(ctx, repoId); err != nil || !result.Asked || result.Dropped != 1 {
				t.Errorf("with no hold the sync: %+v %v", result, err)
			}
			continue
		}
		if keptErr != nil {
			t.Fatalf("the held key was erased: %v", keptErr)
		}
		newest := desktop.currentKey(t)
		if bytes.Equal(newest, first) {
			t.Fatal("no newer key")
		}
		if opened, resealed, err := world.record(repoId).Secrets[0].Open(ctx, desktop.sealer, repoId); err != nil || !resealed || !bytes.Equal(opened, value) {
			t.Fatalf("the entry on the held key opened %q, %v: %v", opened, resealed, err)
		}

		// the sync re-seals it to the newest key, the hold moves there, and the next pass erases the first
		if err := desktop.keeper.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		if entry := world.record(repoId).Secrets[0].Entry(desktop.device.id); entry.ReaderKeySha256 != hex.EncodeToString(newest) {
			t.Fatalf("the entry is on %s", entry.ReaderKeySha256)
		}
		if holds, err := readDeviceSealHolds(desktop.host.sealSecrets); err != nil || len(holds) != 1 || !bytes.Equal(holds[0], newest) {
			t.Fatalf("the hold after the re-seal: %x %v", holds, err)
		}
		desktop.upkeep.pass(ctx)
		if _, err := desktop.upkeep.ReaderPrivateKey(first); !errors.Is(err, ErrGkmKeyMissing) {
			t.Errorf("the first key once nothing is sealed to it: %v", err)
		}
		if opened, _, err := world.record(repoId).Secrets[0].Open(ctx, desktop.sealer, repoId); err != nil || !bytes.Equal(opened, value) {
			t.Errorf("the re-sealed entry opened %q: %v", opened, err)
		}
	}
}

// The hold reaches a Sidecar's gkm upkeep through Sidecar.GkmUpkeepArgs, by the device seal's registration: Held
// answers from the seal's record in the network's keychain, false before any record, true for a key it names and false
// for another, and an error, which upkeep answers by keeping the key, for a record that does not read.
func TestDeviceSealHoldThroughSidecarUpkeepArgs(t *testing.T) {
	networkId := NewId()
	instance, _ := newIdentityTestSecrets(t, networkId)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings()}
	sidecar.networkId = &networkId
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	args, err := sidecar.GkmUpkeepArgs(&gkmTestUpkeepApi{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if args.Held == nil {
		t.Fatal("the Sidecar's upkeep takes no hold")
	}
	held, other := testDeviceSealVectorBytes("held key", 32), testDeviceSealVectorBytes("other key", 32)
	if kept, err := args.Held(held); err != nil || kept {
		t.Fatalf("before any hold record: %v %v", kept, err)
	}
	sealSecrets := instance.secrets(networkId, deviceSealSecretsNamespace)
	if err := writeDeviceSealHolds(sealSecrets, [][]byte{held}); err != nil {
		t.Fatal(err)
	}
	if kept, err := args.Held(held); err != nil || !kept {
		t.Errorf("the held key: %v %v", kept, err)
	}
	if kept, err := args.Held(other); err != nil || kept {
		t.Errorf("a key the record does not name: %v %v", kept, err)
	}
	if err := sealSecrets.Put(deviceSealHoldRecordName, []byte("not a hold record")); err != nil {
		t.Fatal(err)
	}
	if _, err := args.Held(other); !errors.Is(err, errDeviceSealFormat) {
		t.Errorf("a record that does not read: %v", err)
	}
}

// A hold that cannot answer keeps the key, as the record's loss would leave no one able to say which entries need it.
func TestDeviceSealHoldErrorKeepsReaderKey(t *testing.T) {
	ctx := context.Background()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := newTestDeviceSealUpkeepDevice(t, world, &member, true)
	desktop.upkeep.pass(ctx)
	first := desktop.currentKey(t)
	if err := desktop.host.sealSecrets.Put(deviceSealHoldRecordName, []byte("not a hold record")); err != nil {
		t.Fatal(err)
	}
	if _, err := readDeviceSealHolds(desktop.host.sealSecrets); !errors.Is(err, errDeviceSealFormat) {
		t.Fatalf("a record that does not decode: %v", err)
	}
	world.clock.Advance(GkmReaderKeyLifetime + DefaultGkmSettings().ReaderKeyKeepAfterNotAfter + time.Hour)
	desktop.upkeep.pass(ctx)
	if _, err := desktop.upkeep.ReaderPrivateKey(first); err != nil {
		t.Errorf("a key whose hold could not answer was erased: %v", err)
	}
}

// The hold record holds each key once, sorted, and refuses a digest of another size; an absent record holds none.
func TestDeviceSealHoldRecordCodec(t *testing.T) {
	secrets := newGkmTestSecrets()
	if holds, err := readDeviceSealHolds(secrets); err != nil || len(holds) != 0 {
		t.Fatalf("no record: %x %v", holds, err)
	}
	a, b := testDeviceSealVectorBytes("hold a", 32), testDeviceSealVectorBytes("hold b", 32)
	if err := writeDeviceSealHolds(secrets, [][]byte{b, a, b}); err != nil {
		t.Fatal(err)
	}
	holds, err := readDeviceSealHolds(secrets)
	sorted := [][]byte{a, b}
	slices.SortFunc(sorted, bytes.Compare)
	if err != nil || !slices.EqualFunc(holds, sorted, bytes.Equal) {
		t.Fatalf("the record holds %x: %v", holds, err)
	}
	if !deviceSealHolds(holds, a) || deviceSealHolds(holds, testDeviceSealVectorBytes("hold c", 32)) {
		t.Error("membership")
	}
	if err := writeDeviceSealHolds(secrets, [][]byte{a[:31]}); !errors.Is(err, errDeviceSealFormat) {
		t.Errorf("a short digest: %v", err)
	}
	for _, encoded := range [][]byte{{}, {2}, append([]byte{deviceSealHoldRecordVersion}, a[:31]...)} {
		if err := secrets.Put(deviceSealHoldRecordName, encoded); err != nil {
			t.Fatal(err)
		}
		if _, err := readDeviceSealHolds(secrets); !errors.Is(err, errDeviceSealFormat) {
			t.Errorf("a record of %x: %v", encoded, err)
		}
	}
}

// One repo's sync only adds to the hold, and a full sync replaces it, but a full sync that could not read a repo's
// record keeps what the hold held beside what it found; the hold names only keys the device still keeps.
func TestDeviceSealHoldReplacedOnlyByFullSync(t *testing.T) {
	ctx := context.Background()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	first, second := world.newRepo(member), world.newRepo(member)
	desktop.save(first, "public-client.example", DeviceSealPlatformAny, []byte("the first token of every device"))
	desktop.save(second, "caldav", DeviceSealPlatformAny, []byte("an app password limited to calendars"))
	firstKey := desktop.newestKey()
	if err := desktop.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if held := desktop.heldHex(); !slices.Equal(held, []string{hex.EncodeToString(firstKey.sha256)}) {
		t.Fatalf("the hold after the first sync: %v", held)
	}

	// a new key: one repo's sync re-seals that repo and adds the new key, keeping the old one the other repo needs
	secondKey := desktop.newReaderKey()
	if result := desktop.sync(first); result.Resealed != 1 {
		t.Fatalf("the first repo's sync: %+v", result)
	}
	both := []string{hex.EncodeToString(firstKey.sha256), hex.EncodeToString(secondKey.sha256)}
	slices.Sort(both)
	if held := desktop.heldHex(); !slices.Equal(held, both) {
		t.Fatalf("the hold after one repo's sync: %v", held)
	}

	// a full sync that cannot read the second repo's record keeps both
	world.put(second, testDeviceSealRecordFile, []byte("not a record"))
	if err := desktop.keeper.Sync(ctx); err == nil {
		t.Fatal("a sync over a record that does not parse")
	}
	if held := desktop.heldHex(); !slices.Equal(held, both) {
		t.Fatalf("the hold after a sync that left a repo unread: %v", held)
	}

	// once every repo reads, a full sync replaces the hold with what the entries need
	desktop.save(second, "caldav", DeviceSealPlatformAny, []byte("an app password limited to calendars"))
	if err := desktop.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if held := desktop.heldHex(); !slices.Equal(held, []string{hex.EncodeToString(secondKey.sha256)}) {
		t.Fatalf("the hold after a full sync: %v", held)
	}

	// a key the device no longer keeps leaves the hold, whatever the entries say
	desktop.erase(secondKey)
	desktop.newReaderKey()
	if err := desktop.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if held := desktop.heldHex(); slices.Contains(held, hex.EncodeToString(secondKey.sha256)) {
		t.Errorf("the hold names an erased key: %v", held)
	}
}

// A repo whose device was removed before evs placed it stands in the log until somebody deletes it, and holds no entry. The
// keeper passes over it as the lists do: a full sync beside it answers no error, and the hold lets go of a ReaderKey that no
// entry names any more. A repo that only does not answer now keeps the hold as it was.
func TestDeviceSealHoldPassesOverARepoNobodyMakes(t *testing.T) {
	ctx := t.Context()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	first, dead := world.newRepo(member), world.newRepo(member)
	answers := func(err error) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repos[dead].readErr = err
	}
	desktop.save(first, "public-client.example", DeviceSealPlatformAny, []byte("the first token of every device"))
	firstKey := desktop.newestKey()
	if err := desktop.keeper.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	secondKey := desktop.newReaderKey()
	both := []string{hex.EncodeToString(firstKey.sha256), hex.EncodeToString(secondKey.sha256)}
	slices.Sort(both)

	away := errors.New("evs is away")
	answers(away)
	for range 2 {
		if err := desktop.keeper.Sync(ctx); !errors.Is(err, away) {
			t.Fatalf("a sync beside a repo that did not answer: %v", err)
		}
	}
	if held := desktop.heldHex(); !slices.Equal(held, both) {
		t.Fatalf("the hold after a sync that left a repo unread: %v", held)
	}

	for _, err := range []error{fmt.Errorf("%w: %w", errDeviceSealRepoAbandoned, ErrGkmKeyMissing), errGkmGroupUnformed} {
		if err := desktop.holdReaderKeys([][]byte{firstKey.sha256, secondKey.sha256}); err != nil {
			t.Fatal(err)
		}
		answers(err)
		if syncErr := desktop.keeper.Sync(ctx); syncErr != nil {
			t.Errorf("a sync beside a repo that ended with %v: %v", err, syncErr)
		}
		if held := desktop.heldHex(); !slices.Equal(held, []string{hex.EncodeToString(secondKey.sha256)}) {
			t.Errorf("the hold beside a repo that ended with %v: %v", err, held)
		}
	}
}
