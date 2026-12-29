//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A selected store's log projection in the scoped client tests.
type storageMigrationTestProjection func(ctx context.Context, after uint64) (*ConfigProjection, error)

// ReadConfigProjection serves the fixture's exact projection.
func (self storageMigrationTestProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self(ctx, after)
}

type storageMigrationTestSigningKeys struct {
	ConfigProjectionReader
	lookup func([bridge.SigningKeyHashSize]byte) ([]byte, error)
}

func (self storageMigrationTestSigningKeys) GetSigningKey(_ context.Context, hash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return self.lookup(hash)
}

// The scoped reader accepts only the selected network and Genesis, even if a different log is validly signed.
func TestStorageMigrationStoreChecksSignedGenesis(t *testing.T) {
	selected := newTestConfigNetOf(t, "selected migration network")
	other := newTestConfigNetOf(t, "different migration network")
	reader := storageMigrationTestProjection(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		return &ConfigProjection{SignedGenesis: selected.signedGenesis}, nil
	})
	expected := bridge.GenesisChain(selected.signedGenesis)
	_, repoId, err := storageMigrationCheckGenesis(t.Context(), reader, selected.networkId, expected)
	if err != nil || repoId != testConfigId("config repo") {
		t.Fatalf("the selected config repo: %s, %v", repoId, err)
	}
	if _, _, err := storageMigrationCheckGenesis(t.Context(), reader, selected.networkId, bridge.GenesisChain(other.signedGenesis)); !errors.Is(err, ErrConfigClientGenesis) {
		t.Fatalf("another Genesis: %v", err)
	}
	if _, _, err := storageMigrationCheckGenesis(t.Context(), reader, other.networkId, expected); !errors.Is(err, ErrConfigClientGenesis) {
		t.Fatalf("Genesis of another network: %v", err)
	}
	scoped := &storageMigrationProjection{
		reader: storageMigrationTestProjection(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
			return &ConfigProjection{SignedGenesis: other.signedGenesis}, nil
		}),
		genesis: expected,
		first:   &ConfigProjection{SignedGenesis: selected.signedGenesis},
	}
	if _, err := scoped.ReadConfigProjection(t.Context(), 0); err != nil {
		t.Fatalf("the first verified page: %v", err)
	}
	if _, err := scoped.ReadConfigProjection(t.Context(), 1); !errors.Is(err, ErrConfigClientGenesis) {
		t.Fatalf("the later change of Genesis: %v", err)
	}
}

// A name change retains its store scope, while changed holders and Geneses get independent pins and keys.
func TestStorageMigrationStoreScopeBindsHolderAndGenesis(t *testing.T) {
	first, second := evsTestId("migration holder one"), evsTestId("migration holder two")
	ref := StorageStoreRef{Mode: StorageModeIsland, HolderId: &first, GenesisSha256: evsTestBytes("migration Genesis", 32), Name: "old"}
	scope := storageMigrationScopeDigest(ref)
	renamed := ref.clone()
	renamed.Name = "new"
	if storageMigrationScopeDigest(renamed) != scope || storageMigrationCheckHandle(ref, renamed) != nil {
		t.Fatal("a display name change altered the scope or handle")
	}
	otherHolder := ref.clone()
	otherHolder.HolderId = &second
	if storageMigrationScopeDigest(otherHolder) == scope || !errors.Is(storageMigrationCheckHandle(ref, otherHolder), ErrStorageMigrationIncomplete) {
		t.Fatal("a different holder reused the selected scope")
	}
	otherGenesis := ref.clone()
	otherGenesis.GenesisSha256 = evsTestBytes("other migration Genesis", 32)
	if storageMigrationScopeDigest(otherGenesis) == scope || !errors.Is(storageMigrationCheckHandle(ref, otherGenesis), ErrStorageMigrationIncomplete) {
		t.Fatal("a different Genesis reused the selected scope")
	}
}

func TestStorageMigrationStoreRefusesRetainedIdentityAfterLockOrRevocation(t *testing.T) {
	identity := &SidecarIdentity{
		NetworkId: evsTestId("migration driver network"), SidecarId: evsTestId("migration driver sidecar"),
		IdentityPublicKey: evsTestSigningKey(evsTestBytes("migration driver key", bridge.SigningSeedByteCount)).PublicKey(),
	}
	sidecar := &Sidecar{identity: identity.clone(), lifecycle: sidecarLifecycle{state: SidecarStateOffline}}
	driver := storageMigrationDriver{ctx: t.Context(), sidecar: sidecar, expected: identity}
	live := driver.identity()
	if live == nil || !bytes.Equal(live.IdentityPublicKey, identity.IdentityPublicKey) {
		t.Fatal("the offline driver's matching identity was refused")
	}
	live.IdentityPublicKey[0] ^= 1
	if current := driver.identity(); current == nil || !bytes.Equal(current.IdentityPublicKey, identity.IdentityPublicKey) {
		t.Fatal("changing the callback's copy altered the scoped identity")
	}
	for _, state := range []SidecarState{SidecarStateLocked, SidecarStateRevoked} {
		func(t *testing.T) {
			sidecar.stateLock.Lock()
			sidecar.lifecycle.state = state
			sidecar.stateLock.Unlock()
			if retained := sidecar.currentIdentity(); retained == nil || retained.SidecarId != identity.SidecarId ||
				!bytes.Equal(retained.IdentityPublicKey, identity.IdentityPublicKey) {
				t.Fatal("the fixture needs the original identity to remain in memory")
			}
			if driver.identity() != nil {
				t.Fatal("the EVS identity callback supplied a driver after its lifecycle stopped")
			}
			if signed, err := driver.sign("gen-rotate", bridge.SignedType_SIGNED_GEN_ROTATE, nil, nil); signed != nil || !errors.Is(err, ErrSidecarNoIdentity) {
				t.Fatalf("scoped signer: %v, %v", signed, err)
			}
			store := &StorageMigrationStoreClients{projection: &storageMigrationProjection{}, driver: driver}
			if verified, err := store.Refresh(t.Context()); verified != nil || !errors.Is(err, ErrSidecarNoIdentity) {
				t.Fatalf("refresh after local authority ended: %v, %v", verified, err)
			}
		}(t)
	}
}

// Reaching a valid base is insufficient when the selected endpoint advertises a later or different head.
func TestStorageMigrationStoreRefusesIncompleteVerifiedFollow(t *testing.T) {
	network := newTestConfigNetOf(t, "migration follow network")
	oldTip := network.log.Pin()
	network.createRepo("migration follow new repo")
	projection := &storageMigrationProjection{genesis: bridge.GenesisChain(network.signedGenesis)}
	client := &ConfigClient{clock: &mailTestClock{now: time.UnixMilli(network.timeMs)}}
	client.configLog.Store(network.log)
	identity := &SidecarIdentity{
		NetworkId: network.networkId, SidecarId: network.owner.sidecarId, IdentityPublicKey: network.owner.publicKey(),
	}
	tip := network.log.Pin()
	projection.rememberTip(&ConfigProjection{Tip: tip, More: true})
	if _, err := projection.verifiedState(client, identity); !errors.Is(err, ErrConfigClientWithheld) {
		t.Fatalf("the unfinished page: %v", err)
	}
	projection.rememberTip(&ConfigProjection{Tip: &bridge.AuthPin{Version: tip.GetVersion(), Chain: evsTestBytes("another tip", 32)}})
	if _, err := projection.verifiedState(client, identity); !errors.Is(err, ErrConfigClientWithheld) {
		t.Fatalf("the mismatched tip: %v", err)
	}
	projection.rememberTip(&ConfigProjection{Tip: oldTip})
	if _, err := projection.verifiedState(client, identity); !errors.Is(err, ErrConfigClientWithheld) {
		t.Fatalf("a verified ancestor advertised as the tip: %v", err)
	}
	projection.rememberTip(&ConfigProjection{Tip: tip})
	if state, err := projection.verifiedState(client, identity); err != nil || state == nil {
		t.Fatalf("the verified tip: %v, %v", state, err)
	}
	identity.IdentityPublicKey = network.device("other migration driver", network.ownerMemberId).publicKey()
	if _, err := projection.verifiedState(client, identity); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("the selected driver with a different key: %v", err)
	}
}

// A hosted log names no tip on a page past its end, as a second follow with nothing new reads it. The store then shows
// the entry this device holds as its newest: a store behind it is refused, and one that moved on meanwhile is read on.
func TestStorageMigrationStoreRefreshesWhereNothingIsNew(t *testing.T) {
	network := newTestConfigNetOf(t, "migration quiet network")
	network.createRepo("migration quiet repo")
	client := &ConfigClient{clock: &mailTestClock{now: time.UnixMilli(network.timeMs)}}
	client.configLog.Store(network.log)
	identity := &SidecarIdentity{
		NetworkId: network.networkId, SidecarId: network.owner.sidecarId, IdentityPublicKey: network.owner.publicKey(),
	}
	tip := network.log.Pin().GetVersion()
	served := newTestConfigProjection(network)
	// as api's log answers; a store that a device holds names its tip on every page
	served.tipUnnamed = true
	projection := &storageMigrationProjection{reader: served, genesis: bridge.GenesisChain(network.signedGenesis)}
	read := func() *ConfigProjection {
		t.Helper()
		page, err := projection.ReadConfigProjection(t.Context(), tip)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	if page := read(); page.Tip != nil || len(page.Entries) != 0 {
		t.Fatalf("the fixture needs a page past the log's end: %+v", page)
	}
	if state, err := projection.verifiedState(client, identity); err != nil || state == nil || served.readCount() != 2 {
		t.Fatalf("nothing new: %v, %v after %d reads", state, err, served.readCount())
	}

	served.withhold(tip)
	read()
	if _, err := projection.verifiedState(client, identity); !errors.Is(err, ErrConfigClientWithheld) {
		t.Fatalf("a store behind this device: %v", err)
	}

	served.withhold(0)
	moves := 0
	projection.reader = storageMigrationTestProjection(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		page, err := served.ReadConfigProjection(ctx, after)
		if after == tip && moves == 0 {
			moves += 1
			network.createRepo("migration quiet repo made meanwhile")
			served.publish(network)
		}
		return page, err
	})
	if page := read(); len(page.Entries) != 1 {
		t.Fatalf("an entry between the two reads: %d entries", len(page.Entries))
	}
	if state, err := projection.verifiedState(client, identity); err != nil || state.Pin().GetVersion() != tip+1 {
		t.Fatalf("the entry between the two reads: %v", err)
	}
}

func TestStorageMigrationStorePreservesSelectedSigningKeyLookup(t *testing.T) {
	network := newTestConfigNetOf(t, "migration signing-key lookup")
	reader := storageMigrationTestProjection(func(context.Context, uint64) (*ConfigProjection, error) {
		return &ConfigProjection{SignedGenesis: network.signedGenesis, Tip: network.log.Pin()}, nil
	})
	projection := &storageMigrationProjection{reader: reader, genesis: bridge.GenesisChain(network.signedGenesis)}
	if _, ok := projection.withSigningKeys().(storageMigrationSigningKeyFetcher); ok {
		t.Fatal("a projection without a key source advertised one")
	}
	key := network.owner.publicKey()
	hash := bridge.SigningKeyHash(key)
	projection.reader = storageMigrationTestSigningKeys{ConfigProjectionReader: reader, lookup: func(got [bridge.SigningKeyHashSize]byte) ([]byte, error) {
		if got != hash {
			t.Fatalf("requested key hash %x, want %x", got, hash)
		}
		return key, nil
	}}
	wrapped := projection.withSigningKeys()
	fetcher, ok := wrapped.(storageMigrationSigningKeyFetcher)
	if !ok {
		t.Fatal("the selected log's key lookup was lost")
	}
	if got, err := fetcher.GetSigningKey(t.Context(), hash); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the selected log's signing key: %x, %v", got, err)
	}
	if _, err := wrapped.ReadConfigProjection(t.Context(), 0); err != nil {
		t.Fatalf("the selected log's Genesis: %v", err)
	}
}

// A test log's view on whose chain one pin more stands.
type ownKeysTestView struct {
	GkmAuthView
	stands *bridge.AuthPin
}

func (self *ownKeysTestView) OnChain(pin *bridge.AuthPin) bool {
	return proto.Equal(pin, self.stands) || self.GkmAuthView.OnChain(pin)
}

// A commitment is public to a store, so a log with another Genesis can state this device's own for the same repo and
// generation, under its own members. The store a merge writes into takes nothing from this device's keychain for what
// another log states, the very statement the key was kept with included: only for one that this device signed at a pin of
// the destination's own chain, as a merged repo's first write does (GkmGroupClientArgs.OwnKey). A store of this device's
// own log takes it for that statement alone; and a merge refuses a destination that looks there.
func TestAMergesDestinationOpensNothingByThisDevicesOwnKeys(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	signer := newGkmTestSigner("merge destination")
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	encoded, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(repoId, 1), encoded); err != nil {
		t.Fatal(err)
	}
	// the other log's: the same repo, generation and C_1, at a pin of its own chain, in the same group or another
	copied := func(change func(rotate *protocol.GenRotate)) *GkmGeneration {
		rotate := proto.Clone(generations[0].Rotate).(*protocol.GenRotate)
		change(rotate)
		return gkmTestGeneration(t, newGkmTestSigner("the other log's device"), rotate)
	}
	otherPin := copied(func(rotate *protocol.GenRotate) { rotate.Auth.Chain = evsTestBytes("the other log's chain", 32) })
	otherGroup := copied(func(rotate *protocol.GenRotate) { rotate.GroupId = evsTestId("the other log's group").Bytes() })
	if !bytes.Equal(otherPin.Rotate.GetCommitment(), keys[0].Commitment()) || !bytes.Equal(otherGroup.Rotate.GetCommitment(), keys[0].Commitment()) {
		t.Fatal("the other log's statements need this device's own commitment")
	}

	sidecar := newTestSidecar(t)
	networkId := testNetworkId
	identity := &SidecarIdentity{NetworkId: networkId, SidecarId: signer.sidecarId, IdentityPublicKey: evsTestBytes("merge destination identity", 32)}
	sidecar.instance, sidecar.networkId, sidecar.identity = instance, &networkId, identity
	sidecar.lifecycle.state = SidecarStateOffline
	driver := storageMigrationDriver{ctx: t.Context(), sidecar: sidecar, expected: identity}
	endpoint := StorageEndpoint{Url: "https://store.example", Transport: http.DefaultTransport, PeerAuthenticated: true}
	open := func(name string, heldKey func(Id, uint64) *EvsRepoKey) *GkmGroupClient {
		scope := sha256.Sum256([]byte(name))
		gkm, err := sidecar.storageMigrationGroupClient(endpoint, driver, scope, evsTestId("merge destination config"), scope, heldKey, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return gkm.GkmGroupClient
	}
	own, destination := open("own", sidecar.GkmHeldKey), open("destination", nil)
	// neither log's chain has the pin of what this device signed at its own, but for the one that is told to
	pin := generations[0].Rotate.GetAuth()
	other := newGkmTestView(t, newAclTestFixture(), nil, pin.GetVersion()+1)
	if gkmPinStanding(other, pin) == nil {
		t.Fatal("the destination's log needs a chain of its own")
	}
	ownLog := &ownKeysTestView{GkmAuthView: other, stands: pin}
	for _, c := range []struct {
		name       string
		client     *GkmGroupClient
		state      GkmAuthView
		generation *GkmGeneration
		opens      bool
	}{
		{name: "the device's own log", client: own, state: ownLog, generation: generations[0], opens: true},
		{name: "its own log with another pin", client: own, state: ownLog, generation: otherPin},
		{name: "its own log with another group", client: own, state: ownLog, generation: otherGroup},
		{name: "the destination", client: destination, state: other, generation: otherPin},
		{name: "the destination with the statement copied whole", client: destination, state: other, generation: generations[0]},
		{name: "the destination with what this device signed there", client: destination, state: ownLog, generation: generations[0], opens: true},
		{name: "the destination with another's statement at that pin", client: destination, state: ownLog, generation: otherGroup},
	} {
		groupId := Id(c.generation.Rotate.GetGroupId())
		key, _, err := c.client.manager(repoId).openGenerationKey(c.state, groupId, c.generation, nil, gkmTestTime)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (key != nil) != c.opens {
			t.Errorf("%s: a key %t", c.name, key != nil)
		}
	}

	merge := &StorageMigrateGkmCarryArgs{SourceGenesis: sha256.Sum256([]byte("source")), DestinationGenesis: sha256.Sum256([]byte("destination")), Destination: own}
	if _, err := NewStorageMigrateVerifiedGkmKeys(merge); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Errorf("a merge into a store that opens by this device's own keys: %v", err)
	}
	// the other goes on to its log, which it has not read here
	merge.Destination = destination
	if _, err := NewStorageMigrateVerifiedGkmKeys(merge); err == nil || errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Errorf("a merge into a store that takes none of them: %v", err)
	}
}

// A merge reads files and pushes by its stores' own clients. What those keep in memory, and the watch of the instance's
// lock that keeps it, end as the merge closes them: HOME-4 (ReposOfOneName) held one for each merge until the app ended.
func TestAMergesClientsKeepNoReadOnceTheyClose(t *testing.T) {
	world := newEvsTestWorld(t)
	world.pushTainted(t, &evsTestChange{path: "docs/plan.md", content: []byte("the plan")})
	reader := world.reader(t, evsTestId("reader"))
	reader.countReads(world)
	configCtx, configCancel := context.WithCancel(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	released := false
	clients := &StorageMigrationStoreClients{
		Evs: reader.client, Config: &ConfigClient{ctx: configCtx, cancel: configCancel}, cancel: cancel, release: func() { released = true },
	}
	args := &EvsReadArgs{Path: "docs/plan.md", Provenance: true}
	if _, _, err := evsTestSharedRead(ctx, clients.Evs.Repo(world.repoId), args); err != nil {
		t.Fatal(err)
	}
	shares := reader.shares()
	// whether a watch of the instance's lock runs
	watched := func() bool {
		shares.stateLock.Lock()
		defer shares.stateLock.Unlock()
		return shares.watchCancel != nil
	}
	if !watched() || shares.kept.heldByteCount() == 0 {
		t.Fatal("the fixture needs a read that the client keeps")
	}
	clients.Close()
	if watched() || shares.kept.heldByteCount() != 0 {
		t.Errorf("the closed clients of a merge still keep %d bytes, the instance's lock watched: %t", shares.kept.heldByteCount(), watched())
	}
	if ctx.Err() == nil || configCtx.Err() == nil || !released {
		t.Errorf("the closed clients go on: %v, %v, released %t", ctx.Err(), configCtx.Err(), released)
	}
}

// Every client a move reads or fills a store with reads format 2 as its settings have it, whatever the device's own client
// is doing.
func TestStorageMigrationClientReadsFormat2(t *testing.T) {
	device := newStorageCurrentRemoteTestDevice(t, newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler()), nil)
	device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, `{}`))
	for _, maxFormat := range []int{EvsRepoFormat1, EvsRepoFormat2} {
		current := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
		args := *current.args
		settings := *args.Settings
		settings.MaxFormat = maxFormat
		args.Settings = &settings
		held, err := NewEvsClient(&args)
		if err != nil {
			t.Fatal(err)
		}
		device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{NewEvsComponent(held)}}
		moving, err := device.storageMigrationClient(t.Context(), StorageStoreRef{Mode: StorageModeHosted})
		if err != nil {
			t.Fatal(err)
		}
		if reads := moving.format2Reader() != nil; reads != (maxFormat == EvsRepoFormat2) {
			t.Errorf("a move's client of settings for format %d reads format 2: %t", maxFormat, reads)
		}
		if moving.sharing != nil || current.sharing == nil {
			t.Errorf("a move's client, which nobody closes, keeps its reads in memory, or the device's own client keeps none")
		}
	}
}

// A store move reads the selected store's log, which this device's own follower does not follow. A key made at an entry the
// move has yet to read there waits for that log and not for the running network's, where the entry may never come.
func TestAStoreMovesKeyClientAsksTheLogOfItsStore(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	identity := device.currentIdentity()
	device.networkId = &identity.NetworkId
	device.instance, _ = newIdentityTestSecrets(t, identity.NetworkId)
	asked := []uint64{}
	group, err := device.storageMigrationGroupClient(
		StorageEndpoint{Url: "https://gkm.example", Transport: &evsTestTransport{handler: http.NotFoundHandler()}, PeerAuthenticated: true},
		storageMigrationDriver{ctx: t.Context(), sidecar: device, expected: identity},
		bridge.GenesisChain(newTestConfigNetOf(t, "a move's own log").signedGenesis), testConfigId("config repo"), [32]byte{1}, nil,
		func(_ context.Context, n uint64) error {
			asked = append(asked, n)
			return nil
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := group.args.AwaitPin(t.Context(), 22); err != nil || len(asked) != 1 || asked[0] != 22 {
		t.Fatalf("a key made at entry 22 asked the selected store's log for %v: %v", asked, err)
	}
}
