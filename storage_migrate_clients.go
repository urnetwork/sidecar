//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Holds the independently anchored clients for one side of a migration.
type StorageMigrationStoreClients struct {
	Evs    *EvsClient
	Gkm    *GkmGroupClient
	Config *ConfigClient
	Log    ConfigLogClient

	projection *storageMigrationProjection
	driver     storageMigrationDriver
	// a source this device holds: what its own keychain has of the store's repos, nil for any other
	sourceKeys *storageMigrationSourceKeys
	// the store this device uses: what its own keychain has of that store's config repo, nil for any other
	configKeys   *storageMigrationSourceKeys
	configRepoId Id
	closeOnce    sync.Once
	cancel       context.CancelFunc
	release      func()
}

// Verifies the selected log through its advertised tip and rechecks this device before a migration act.
func (self *StorageMigrationStoreClients) Refresh(ctx context.Context) (*ConfigState, error) {
	if err := self.configKeys.copyRepos(ctx, []Id{self.configRepoId}); err != nil {
		return nil, err
	}
	state, err := self.projection.refresh(ctx, self.Config, self.driver)
	if err != nil {
		return nil, err
	}
	if err := self.copySourceKeys(ctx, state); err != nil {
		return nil, err
	}
	return state, nil
}

// Brings this device's own keys of a store it holds to the store's clients (storage_migrate_source_keys.go).
func (self *StorageMigrationStoreClients) copySourceKeys(ctx context.Context, state *ConfigState) error {
	if self.sourceKeys == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	return self.sourceKeys.copyRepos(ctx, acl.RepoIds())
}

// Brings this device's own keys of one repo of the store to the store's clients, for a merge into it
// (storage_migrate_source_keys.go).
func (self *StorageMigrationStoreClients) copyHeldKeys(ctx context.Context, repoId Id) error {
	identity := self.driver.identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	keys, err := self.driver.sidecar.storageMigrationHeldKeys(identity, self.Gkm.args.Secrets)
	if err != nil {
		return err
	}
	return keys.copyRepos(ctx, []Id{repoId})
}

// Reads the store's log to its tip, and brings what this device's own clients hold of one repo of the store it uses,
// for a delivery that waits (storage_migrate_gkm_carry.go).
func (self *StorageMigrationStoreClients) catchUpKeys(ctx context.Context, repoId Id) error {
	if _, err := self.Refresh(ctx); err != nil {
		return err
	}
	if self.configKeys == nil {
		return nil
	}
	return self.copyHeldKeys(ctx, repoId)
}

// Stops the config follower, drops what the store's reads keep in memory (evs_read_shared.go) and releases the store's
// client scope, once.
func (self *StorageMigrationStoreClients) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		self.Config.Close()
		self.Config.followLock.Lock()
		self.Config.followLock.Unlock()
		self.Evs.Close()
		self.release()
	})
}

// The selected store's scope within a device instance.
type storageMigrationClientScope struct {
	instance  *SidecarInstance
	networkId Id
	store     [sha256.Size]byte
}

// A store's migration clients hold its local state exclusively while open: a *storageMigrationScopeHold for each scope.
var storageMigrationClientScopes sync.Map

// One opening's hold of a store's scope.
type storageMigrationScopeHold struct {
	// Something of the store is read for a person (ReadKeptRepo), which is over in a moment. Whoever comes next waits for it,
	// so a move that begins then goes on. The clients of a migration stay for as long as it runs, and nobody waits for them.
	reads bool
	// closed as the hold ends
	ended chan struct{}
}

// Takes scope until release is called. One that a read holds is waited for, for as long as ctx stands.
func holdStorageMigrationScope(ctx context.Context, scope storageMigrationClientScope, reads bool) (release func(), err error) {
	hold := &storageMigrationScopeHold{reads: reads, ended: make(chan struct{})}
	for {
		held, taken := storageMigrationClientScopes.LoadOrStore(scope, hold)
		if !taken {
			return func() {
				storageMigrationClientScopes.Delete(scope)
				close(hold.ended)
			}, nil
		}
		other := held.(*storageMigrationScopeHold)
		if !other.reads {
			return nil, fmt.Errorf("%w: the selected store's migration clients are in use", ErrStorageMigrationRunning)
		}
		select {
		case <-other.ended:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Reads the local identity and the lifecycle that permits using it in one snapshot.
func (self *Sidecar) storageMigrationIdentity(expected *SidecarIdentity) *SidecarIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lifecycle.state == SidecarStateLocked || self.lifecycle.state == SidecarStateRevoked {
		return nil
	}
	current := self.identity
	if current == nil || expected != nil && (current.NetworkId != expected.NetworkId || current.SidecarId != expected.SidecarId ||
		!bytes.Equal(current.IdentityPublicKey, expected.IdentityPublicKey)) {
		return nil
	}
	return current.clone()
}

// Shares one local identity guard across the lifetime of the store's clients.
type storageMigrationDriver struct {
	ctx      context.Context
	sidecar  *Sidecar
	expected *SidecarIdentity
}

// Returns the expected device identity only while its migration context and enrollment remain current.
func (self storageMigrationDriver) identity() *SidecarIdentity {
	if self.ctx.Err() != nil {
		return nil
	}
	return self.sidecar.storageMigrationIdentity(self.expected)
}

// Signs with the expected device and checks that the identity and returned signer still match.
func (self storageMigrationDriver) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	identity := self.identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	signed, err := self.sidecar.Sign(purpose, signedType, body, agentId)
	if err != nil {
		return nil, err
	}
	if self.identity() == nil || !bytes.Equal(signed.GetSignerId(), identity.SidecarId.Bytes()) {
		return nil, ErrSidecarNoIdentity
	}
	return signed, nil
}

// Opens the selected log against a Genesis already verified by the caller.
// Each store has separate EVS pins, authorization state and GKM generations.
// The log is one this device's own keys were made in: the store it uses, its island, a merge's source, either side of
// a whole move. A generation made here opens by the device's keychain. OpenStorageMergeDestination opens a merge's other side.
func (self *Sidecar) OpenStorageMigrationStore(ctx context.Context, ref StorageStoreRef) (*StorageMigrationStoreClients, error) {
	return self.openStorageMigrationStore(ctx, ref, false)
}

// OpenStorageMigrationStore, as a merge's source where source says so: one this device holds starts from the keys the
// device's own keychain has of its repos (storage_migrate_source_keys.go).
func (self *Sidecar) openStorageMigrationStore(ctx context.Context, ref StorageStoreRef, source bool) (*StorageMigrationStoreClients, error) {
	return self.openStorageMigrationStoreWith(ctx, ref, source, nil)
}

// openStorageMigrationStore, taking the store's keys with recovery's words where it is not nil (storage_restore_merge.go).
// A store whose keys the words open can be another log's, so it takes none from the keychain, as a merge's destination.
func (self *Sidecar) openStorageMigrationStoreWith(ctx context.Context, ref StorageStoreRef, source bool, recovery *storageImportRecovery) (*StorageMigrationStoreClients, error) {
	heldKey := self.GkmHeldKey
	if recovery != nil {
		heldKey = nil
	}
	return self.openStorageMigrationHandle(ctx, ref, source, self.StoreHandle(ref), heldKey, recovery, false)
}

// OpenStorageMigrationStore for the store a merge writes into, whose log is another. A commitment is public to a store,
// so that log can state one of this device's own under other members: no key is taken from the keychain for it, but for a
// generation that this device made there itself (GkmGroupClientArgs.OwnKey).
func (self *Sidecar) OpenStorageMergeDestination(ctx context.Context, ref StorageStoreRef) (*StorageMigrationStoreClients, error) {
	return self.openStorageMigrationHandle(ctx, ref, false, self.StoreHandle(ref), nil, nil, false)
}

// OpenStorageMigrationStore for the merge of this device's own store into the hosted store, whose calls the store takes
// while it takes nobody else's writes (storage_merge_gate.go). It has to be open in this process.
func (self *Sidecar) openStorageMergeSource(ctx context.Context, ref StorageStoreRef) (*StorageMigrationStoreClients, error) {
	handle := self.StoreHandle(ref)
	if err := handle.Err(); err != nil {
		return nil, err
	}
	own, inProcess := handle.Evs().Transport.(*storageOwnTransport)
	if !inProcess {
		return nil, fmt.Errorf("%w: a store is merged by the device that holds it open", ErrStorageStoreUnreachable)
	}
	_, caller := own.current()
	peer := caller.clone()
	peer.mover = true
	return self.openStorageMigrationHandle(ctx, ref, false, NewStorageInProcessStoreHandle(handle.Ref(), own.service, peer), self.GkmHeldKey, nil, false)
}

// The openers above, over the store's handle. heldKey is GkmGroupClientArgs.HeldKey, and reads storageMigrationScopeHold's.
func (self *Sidecar) openStorageMigrationHandle(
	ctx context.Context,
	ref StorageStoreRef,
	source bool,
	handle *StorageStoreHandle,
	heldKey func(repoId Id, generation uint64) *EvsRepoKey,
	recovery *storageImportRecovery,
	reads bool,
) (*StorageMigrationStoreClients, error) {
	identity := self.storageMigrationIdentity(nil)
	if identity == nil || self.instance == nil {
		return nil, ErrSidecarNoIdentity
	}
	var genesis [sha256.Size]byte
	if len(ref.GenesisSha256) != len(genesis) {
		return nil, fmt.Errorf("%w: a store client needs a trusted Genesis", ErrStorageMigrationIncomplete)
	}
	copy(genesis[:], ref.GenesisSha256)
	if genesis == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("%w: a store client needs a trusted Genesis", ErrStorageMigrationIncomplete)
	}
	if err := handle.Err(); err != nil {
		return nil, err
	}
	if err := storageMigrationCheckHandle(ref, handle.Ref()); err != nil {
		return nil, err
	}
	log, err := handle.LogClient()
	if err != nil {
		return nil, err
	}
	initial, configRepoId, err := storageMigrationCheckGenesis(ctx, log, identity.NetworkId, genesis)
	if err != nil {
		return nil, err
	}
	scope := storageMigrationClientScope{
		instance: self.instance, networkId: identity.NetworkId, store: storageMigrationScopeDigest(ref),
	}
	release, err := holdStorageMigrationScope(ctx, scope, reads)
	if err != nil {
		return nil, err
	}
	clientCtx, cancel := context.WithCancel(ctx)
	opened, err := self.openStorageMigrationClients(clientCtx, ref, source, handle, log, initial, identity, genesis, configRepoId, scope.store, heldKey, recovery)
	if err != nil {
		cancel()
		release()
		return nil, err
	}
	opened.cancel, opened.release = cancel, release
	return opened, nil
}

// Initializes the selected endpoint's EVS and key clients, then follows its own authorization log.
func (self *Sidecar) openStorageMigrationClients(
	ctx context.Context,
	ref StorageStoreRef,
	source bool,
	handle *StorageStoreHandle,
	log ConfigLogClient,
	initial *ConfigProjection,
	identity *SidecarIdentity,
	genesis [sha256.Size]byte,
	configRepoId Id,
	scope [sha256.Size]byte,
	heldKey func(repoId Id, generation uint64) *EvsRepoKey,
	recovery *storageImportRecovery,
) (*StorageMigrationStoreClients, error) {
	driver := storageMigrationDriver{ctx: ctx, sidecar: self, expected: identity}
	store, err := self.instance.Store(&identity.NetworkId).Directory(storageMigrationClientsDirectoryName(scope), storageMigrationClientsClass)
	if err != nil {
		return nil, err
	}
	evsStore, err := store.Directory("evs", evsComponentName)
	if err != nil {
		return nil, err
	}
	configStore, err := store.Directory("authlog", sidecarAuthlogClass)
	if err != nil {
		return nil, err
	}
	var follower atomic.Pointer[ConfigClient]
	projection := &storageMigrationProjection{reader: log, genesis: genesis, first: initial}
	// a key made at an entry this device has yet to read in the selected store's log, not in the running network's
	awaitPin := func(ctx context.Context, n uint64) error {
		client := follower.Load()
		if client == nil || client.ctx.Err() != nil {
			return ErrEvsNoConfig
		}
		state, err := projection.refresh(ctx, client, driver)
		if err == nil && state.Pin().GetVersion() < n {
			err = fmt.Errorf("%w: the selected store's log ends at %d", ErrConfigClientWithheld, state.Pin().GetVersion())
		}
		return err
	}
	gkm, err := self.storageMigrationGroupClient(handle.Gkm(), driver, genesis, configRepoId, scope, heldKey, awaitPin, recovery)
	if err != nil {
		return nil, err
	}
	var sourceKeys *storageMigrationSourceKeys
	if source {
		if sourceKeys, err = self.storageMigrationSourceKeys(ref, identity, gkm.args.Secrets); err != nil {
			return nil, err
		}
	}
	configKeys := sourceKeys
	if configKeys == nil {
		if configKeys, err = self.storageMigrationConfigKeys(ref, identity, gkm.args.Secrets); err != nil {
			return nil, err
		}
	}
	// the follow opens the config's sealed rows, so its keys come first
	if err := configKeys.copyRepos(ctx, []Id{configRepoId}); err != nil {
		return nil, err
	}
	endpoint := handle.Evs()
	evsArgs := &EvsClientArgs{
		NetworkId: identity.NetworkId, EvsUrl: endpoint.Url, Transport: endpoint.Transport,
		ServiceToken: endpoint.Token, ForgetServiceToken: endpoint.ForgetToken, PeerAuthenticated: endpoint.PeerAuthenticated,
		Sign: driver.sign, Identity: driver.identity,
		Gkm: gkm, Store: evsStore, TemporaryDirectory: self.instance.temporaryDirectory(),
		Settings: self.settings.Evs, Clock: self.clock, Log: self.log,
		Config: func() GkmAuthView {
			if client := follower.Load(); client != nil && client.ctx.Err() == nil && client.Fork() == nil {
				if state := client.VerifiedState(); state != nil {
					return state
				}
			}
			return nil
		},
		ConfigFollow: func(ctx context.Context) error {
			client := follower.Load()
			if client == nil || client.ctx.Err() != nil {
				return ErrEvsNoConfig
			}
			_, err := projection.refresh(ctx, client, driver)
			return err
		},
	}
	evs, err := NewEvsClient(evsArgs)
	if err != nil {
		return nil, err
	}
	opened := false
	defer func() {
		if !opened {
			evs.Close()
		}
	}()
	heads, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: evs.Repo(configRepoId)})
	if err != nil {
		return nil, err
	}
	config, err := NewConfigClient(ctx, &ConfigClientArgs{
		NetworkId: identity.NetworkId, GenesisChain: genesis, Projection: projection.withSigningKeys(), Heads: heads,
		Store: configStore, Gkm: gkm, Joiner: gkm, Clock: self.clock,
		beforeWork: func(ctx context.Context) (func(), error) {
			// This scoped client refreshes synchronously with the migration.
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		return nil, err
	}
	follower.Store(config)
	if state := config.State(); state != nil {
		gkm.AuthAdvanced(state)
	}
	if recovery != nil {
		if err := recovery.anchor(ctx, config, gkm, evsArgs); err != nil {
			config.Close()
			return nil, err
		}
	}
	if err := storageMigrationFollowConfig(ctx, config, gkm, projection, driver, configRepoId); err != nil {
		config.Close()
		return nil, err
	}
	if recovery != nil {
		if err := recovery.open(ctx, config, gkm, evsArgs); err != nil {
			config.Close()
			return nil, err
		}
	}
	clients := &StorageMigrationStoreClients{
		Evs: evs, Gkm: gkm.GkmGroupClient, Config: config, Log: log,
		projection: projection, driver: driver, sourceKeys: sourceKeys, configKeys: configKeys, configRepoId: configRepoId,
	}
	if state := config.State(); state != nil {
		if err := clients.copySourceKeys(ctx, state); err != nil {
			config.Close()
			return nil, err
		}
	}
	opened = true
	return clients, nil
}

// Binds GKM calls and their caches to the same endpoint as the verified migration config.
func (self *Sidecar) storageMigrationGroupClient(
	endpoint StorageEndpoint,
	driver storageMigrationDriver,
	genesis [sha256.Size]byte,
	configRepoId Id,
	scope [sha256.Size]byte,
	heldKey func(repoId Id, generation uint64) *EvsRepoKey,
	awaitPin func(ctx context.Context, n uint64) error,
	recovery *storageImportRecovery,
) (*storageMigrationGkm, error) {
	identity := driver.identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	api, err := NewGkmApi(&GkmApiArgs{
		GkmUrl: endpoint.Url, Transport: endpoint.Transport, ServiceToken: GkmServiceTokenFunction(endpoint.Token),
		GrantedServiceToken: endpoint.GrantedToken, ForgetServiceToken: GkmForgetServiceTokenFunction(endpoint.ForgetToken),
		PeerAuthenticated: endpoint.PeerAuthenticated, Settings: self.settings.Gkm, Clock: self.clock,
	})
	if err != nil {
		return nil, err
	}
	groupArgs, err := self.GkmGroupClientArgs(api)
	if err != nil {
		return nil, err
	}
	if groupArgs.NetworkId != identity.NetworkId || groupArgs.SidecarId != identity.SidecarId {
		return nil, ErrSidecarNoIdentity
	}
	// The device's existing ReaderKeys can open its wraps. Repo generations and pins have their own namespace.
	reader := &GkmUpkeep{args: &GkmUpkeepArgs{Secrets: groupArgs.Secrets, Api: api, SidecarId: identity.SidecarId}, settings: api.settings, log: loggerOrDefault(self.log)}
	groupArgs.ReaderPrivateKey = reader.ReaderPrivateKey
	// and a generation the device made has no wrap for it
	groupArgs.HeldKey = heldKey
	if heldKey == nil {
		groupArgs.OwnKey = self.GkmHeldKey
	}
	// a scope's records are of its own store's log alone
	groupArgs.EnrolledLog = nil
	groupArgs.Sign = driver.sign
	groupArgs.Secrets = self.storageMigrationSecrets(identity.NetworkId, scope)
	groupArgs.RecoveryKeyAt = storageMigrationRecoveryKey(groupArgs.Secrets, configRepoId, genesis)
	groupArgs.OwnRecoveryKey = nil
	groupArgs.RecoveryOpensChanged = nil
	groupArgs.AwaitPin = awaitPin
	holdsState := groupArgs.HoldsState
	groupArgs.HoldsState = func() bool { return driver.identity() != nil && (holdsState == nil || holdsState()) }
	if recovery != nil {
		recovery.bind(groupArgs)
	}
	group, err := NewGkmGroupClient(groupArgs)
	if err != nil {
		return nil, err
	}
	api.SetUnconfirmedRepoScopes([]GkmRepoScope{{RepoId: configRepoId, Role: GkmScopeRoleRead}})
	return &storageMigrationGkm{GkmGroupClient: group, api: api, reader: reader, genesis: genesis, configRepoId: configRepoId}, nil
}

// Verifies a base and this device's standing, taking its normal config wrap if the initial follow needs it.
func storageMigrationFollowConfig(
	ctx context.Context,
	client *ConfigClient,
	gkm *storageMigrationGkm,
	projection *storageMigrationProjection,
	driver storageMigrationDriver,
	configRepoId Id,
) error {
	if driver.identity() == nil {
		return ErrSidecarNoIdentity
	}
	err := client.CatchUp(ctx)
	if client.Fork() == nil && client.State() == nil && client.UnconfirmedPin() != nil && ctx.Err() == nil {
		// CurrentRepoKey opens an already authorized delivery and performs no rotation.
		if _, openErr := gkm.CurrentRepoKey(ctx, configRepoId); openErr != nil {
			if errors.Is(openErr, ErrGkmKeyMissing) {
				openErr = errors.Join(openErr, gkm.bringReaderKey(ctx, clockOrReal(driver.sidecar.clock).Now()))
			}
			return errors.Join(err, openErr)
		}
		err = client.CatchUp(ctx)
	}
	if err != nil {
		return err
	}
	state, err := projection.verifiedState(client, driver.identity())
	if err != nil {
		return err
	}
	// A restored follower may already be at the tip when CatchUp runs.
	gkm.AuthAdvanced(state)
	return nil
}

// Only a matching store handle can carry the selected verified Genesis.
func storageMigrationCheckHandle(selected StorageStoreRef, handle StorageStoreRef) error {
	if storageMigrationEndpointMode(selected.Mode) != storageMigrationEndpointMode(handle.Mode) ||
		storageMigrateHolder(selected) != storageMigrateHolder(handle) ||
		len(handle.GenesisSha256) != 0 && !bytes.Equal(selected.GenesisSha256, handle.GenesisSha256) {
		return fmt.Errorf("%w: the selected store handle changed", ErrStorageMigrationIncomplete)
	}
	return nil
}

// Empty mode is the legacy spelling of hosted.
func storageMigrationEndpointMode(mode StorageMode) StorageMode {
	if mode == "" {
		return StorageModeHosted
	}
	return mode
}

// The keychain namespace of one store's migration clients.
func (self *Sidecar) storageMigrationSecrets(networkId Id, scope [sha256.Size]byte) SidecarSecrets {
	return self.instance.secrets(networkId, gkmMigrationSecretsNamespace(hex.EncodeToString(scope[:])))
}

// The file class of the migration clients' directories.
const storageMigrationClientsClass = "storage-migrate-client"

// The directory of one store's migration clients, their evs cache and authorization log.
func storageMigrationClientsDirectoryName(scope [sha256.Size]byte) string {
	return fmt.Sprintf("storage-migrate-clients/%x", scope)
}

// The namespace binds the holder and Genesis independently of its display name.
func storageMigrationScopeDigest(ref StorageStoreRef) [sha256.Size]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%s/%s/%x", storageMigrationEndpointMode(ref.Mode), storageMigrateHolder(ref), ref.GenesisSha256))
}

// Verifies the signed Genesis and network before any scoped GKM or EVS calls.
func storageMigrationCheckGenesis(ctx context.Context, reader ConfigProjectionReader, networkId Id, expected [sha256.Size]byte) (*ConfigProjection, Id, error) {
	projection, err := reader.ReadConfigProjection(ctx, 0)
	if err != nil {
		return nil, Id{}, err
	}
	if projection == nil || len(projection.SignedGenesis) == 0 || bridge.GenesisChain(projection.SignedGenesis) != expected {
		return nil, Id{}, ErrConfigClientGenesis
	}
	log, err := NewConfigLog(nil, projection.SignedGenesis)
	if err != nil {
		return nil, Id{}, err
	}
	state := log.State()
	if state.NetworkId() != networkId {
		return nil, Id{}, ErrConfigClientGenesis
	}
	repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	return projection, repoId, err
}

// Reuses the authenticated first page and checks every later Genesis the store offers.
type storageMigrationProjection struct {
	reader  ConfigProjectionReader
	genesis [sha256.Size]byte
	first   *ConfigProjection
	last    atomic.Pointer[ConfigProjection]
}

// An optional lookup for keys named by hash in the selected log's signed rows.
type storageMigrationSigningKeyFetcher interface {
	GetSigningKey(context.Context, [bridge.SigningKeyHashSize]byte) ([]byte, error)
}

// Preserves the selected log's optional lookup of keys named by hash in its signed rows.
func (self *storageMigrationProjection) withSigningKeys() ConfigProjectionReader {
	if fetcher, ok := self.reader.(storageMigrationSigningKeyFetcher); ok {
		return struct {
			*storageMigrationProjection
			storageMigrationSigningKeyFetcher
		}{storageMigrationProjection: self, storageMigrationSigningKeyFetcher: fetcher}
	}
	return self
}

// Reads only from the selected log and can serve the cached initial projection for a first read.
func (self *storageMigrationProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.first != nil {
		first := self.first
		self.first = nil
		if after == 0 {
			self.rememberTip(first)
			return first, nil
		}
	}
	for {
		projection, err := self.reader.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		if projection == nil || len(projection.SignedGenesis) != 0 && bridge.GenesisChain(projection.SignedGenesis) != self.genesis {
			return nil, ErrConfigClientGenesis
		}
		self.rememberTip(projection)
		if after == 0 || projection.Tip != nil || projection.More || projection.entryCount() != 0 {
			return projection, nil
		}
		// a hosted log names no tip where nothing follows the position asked: it shows the entry there instead
		held, err := self.reader.ReadConfigProjection(ctx, after-1)
		if err != nil {
			return nil, err
		}
		if held == nil || held.Tip.GetVersion() <= after {
			if held != nil {
				self.rememberTip(held)
			}
			return projection, nil
		}
		// the log moved on between the two reads
	}
}

// Keeps the most recent page's tip and continuation bit.
func (self *storageMigrationProjection) rememberTip(page *ConfigProjection) {
	self.last.Store(&ConfigProjection{Tip: page.Tip, More: page.More})
}

// Checks the local driver before following and again before returning the selected store's verified state.
func (self *storageMigrationProjection) refresh(ctx context.Context, client *ConfigClient, driver storageMigrationDriver) (*ConfigState, error) {
	if driver.identity() == nil {
		return nil, ErrSidecarNoIdentity
	}
	if err := client.CatchUp(ctx); err != nil {
		return nil, err
	}
	return self.verifiedState(client, driver.identity())
}

// Refuses an incomplete follow even when the ConfigClient reached its page limit without an error.
func (self *storageMigrationProjection) verifiedState(client *ConfigClient, identity *SidecarIdentity) (*ConfigState, error) {
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state := client.State()
	if state == nil || state.Base() == nil || state.genesisChain != self.genesis || client.Fork() != nil {
		return nil, fmt.Errorf("%w: the selected store has no verified config base", ErrStorageMigrationIncomplete)
	}
	last := self.last.Load()
	if last == nil || last.More || !equalConfigAdoptionPin(last.Tip, state.Pin()) {
		return nil, ErrConfigClientWithheld
	}
	if _, standing := state.standingSidecar(identity.SidecarId, client.clock.Now().UnixMilli()); !standing ||
		!storageMigrationIdentityMatches(state, identity) {
		return nil, ErrSidecarActNoAuthority
	}
	return state, nil
}

// A driver presenting its key can be matched against a verified hash-only admission without fetching the key.
func storageMigrationIdentityMatches(state *ConfigState, identity *SidecarIdentity) bool {
	if len(identity.IdentityPublicKey) == 0 {
		return false
	}
	if matcher, ok := any(state).(interface{ IdentityKeyMatches(Id, []byte) bool }); ok {
		return matcher.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey)
	}
	return bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey)
}

// Holds GKM authorization and batches only scopes this store's verified config grants.
type storageMigrationGkm struct {
	*GkmGroupClient
	api          *GkmApi
	reader       *GkmUpkeep
	genesis      [sha256.Size]byte
	configRepoId Id
}

// Puts this device's ReaderKey at the store, where it isn't there. The device's own upkeep keeps it at the store in use, and
// at a store with another log nobody can hand this device a key before.
func (self *storageMigrationGkm) bringReaderKey(ctx context.Context, now time.Time) error {
	return self.reader.keepHostedReaderKey(ctx, now)
}

// Updates group scopes from the same verified log as the EVS reader.
func (self *storageMigrationGkm) AuthAdvanced(view GkmAuthView) {
	state, ok := view.(*ConfigState)
	if !ok || state.Base() == nil || state.genesisChain != self.genesis {
		return
	}
	acl, err := state.Acl()
	if err != nil {
		return
	}
	subject, now := AclSidecarSubject(self.args.SidecarId), self.clock.Now()
	scopes := []GkmRepoScope{}
	for _, repoId := range acl.RepoIds() {
		rights := acl.EvsAccess(subject, repoId, AclTokenAudienceGkm, now).Rights
		var role string
		switch {
		case rights.Has(AclEvsAdmin):
			role = GkmScopeRoleAdmin
		case rights.Has(AclEvsWrite):
			role = GkmScopeRoleWrite
		case rights.Has(AclEvsRead):
			role = GkmScopeRoleRead
		case rights.Has(AclEvsDeposit):
			role = GkmScopeRoleDeposit
		default:
			continue
		}
		scopes = append(scopes, GkmRepoScope{RepoId: repoId, Role: role})
	}
	self.api.SetRepoScopes(scopes)
	self.GkmGroupClient.AuthAdvanced(state)
}

// Allows config-only joining for the expected Genesis and config repository.
func (self *storageMigrationGkm) AuthUnconfirmed(view GkmAuthView, repoId Id) {
	state, ok := view.(*ConfigState)
	if ok && state.genesisChain == self.genesis && repoId == self.configRepoId {
		self.GkmGroupClient.AuthUnconfirmed(view, repoId)
	}
}

// Recovery bindings use this store's held config generations.
func storageMigrationRecoveryKey(secrets SidecarSecrets, configRepoId Id, genesis [sha256.Size]byte) func(GkmAuthView, Id) (*GkmRecoveryKey, error) {
	return func(view GkmAuthView, memberId Id) (*GkmRecoveryKey, error) {
		state, ok := view.(*ConfigState)
		if !ok || state.genesisChain != genesis {
			return nil, ErrGkmKeyMissing
		}
		return state.recoveryKey(memberId, func(generation uint64) *EvsRepoKey {
			encoded, err := secrets.Get(gkmGenerationRecordName(configRepoId, generation))
			if err != nil {
				return nil
			}
			defer clear(encoded)
			held, err := decodeGkmHeldGeneration(encoded)
			if err != nil || held.poisoned {
				return nil
			}
			return held.key
		})
	}
}
