//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-133's vault case (§11.12's vault row, §11.13.1's boundary row, D-EVS-82; RECORD.md section 4.1, D-RECORD-16;
// owner decision 816; STORAGE-814 T47) on T2: an island's (Pixel's) vault meets the network store's vault of the same
// member, through sidecar.StorageMigrationEngine with the record's vault merge registered on it
// (sidecar.NewRecordVaultMerge), each store's lifecycle routes fs133.go's fakes and each vault's streams sidecartest's:
//
//   - detection offers the vault, a singleton, merge and skip, keep both absent, and refuses keep both;
//   - the person's merge runs after the source's cut-over: every source entry, two writers' and a deposit no ingester
//     took, deposited on the merge ref in time order and ingested into the driver's merge stream;
//   - the driver is killed between the merge stream's push and the merge ref's CONSUME: the stream stands open, so no
//     reader of the destination reads any of it, and the clash's answer stays recorded;
//   - a restarted engine resumes, and the merge, rerun, files nothing twice, consumes, and closes the stream with its
//     EvsMoved; a reader of the destination then holds every source entry once, in time order, with its source's
//     log_id, with no alarm, and the source is moved.
//
// The vault merge is a T2 clause of the main FS-133 case. FS-132 covers whole moves.
// The source's cut-over moves its lifecycle routes. Its record fake takes no further writes.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs133VaultMergeClause = RegisterClause("FS-133", "", "vault merge", Fs133VaultMerge)

// Build a fresh copy of the standalone schedule for each clause run.
// Builder has no error return, so a fixture setup error must stop the run here.
func Fs133VaultMerge(net *Net) *Schedule {
	schedule, err := fs133Vault(net)
	if err != nil {
		panic(fmt.Errorf("FS-133 vault merge setup: %w", err))
	}
	schedule.Id = "FS-133 vault merge"
	return schedule
}

// The vault case's world: two vaults of one member, their streams and states, the devices that wrote them, and the
// engine that moves Pixel's island up to the network store.
type fs133VaultWorld struct {
	clock       *sidecartest.FakeClock
	records     sidecar.SidecarStore
	source      *fs133Store
	destination *fs133Store
	migrationId sidecar.Id
	pixel       sidecar.Id
	memberId    sidecar.Id
	genesis     []byte

	sourceStreams      *sidecartest.FakeRecordStreams
	destinationStreams *sidecartest.FakeRecordStreams
	sourceAuth         *sidecartest.FakeRecordAuth
	destinationAuth    *sidecartest.FakeRecordAuth
	sourceVault        *sidecar.SidecarMigrationRepo
	destinationVault   *sidecar.SidecarMigrationRepo
	// the source's writers, a depositor no ingester took from, the merge's driver and a reader of the destination
	writers   []*sidecartest.FakeGkmSigner
	depositor *sidecartest.FakeGkmSigner
	driver    *sidecartest.FakeGkmSigner
	readerId  sidecar.Id

	stateLock sync.Mutex
	alarms    []*sidecar.RecordAlarm
	// every source entry's leaf, and its text, in time order
	written []string
	leaves  map[[32]byte]string

	engine  *sidecar.StorageMigrationEngine
	clients []*sidecar.EvsClient
	clashId sidecar.Id
}

func newFs133VaultWorld() (*fs133VaultWorld, error) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	world := &fs133VaultWorld{
		clock: clock, records: sidecartest.NewFakeStore().Root(), source: &fs133Store{}, destination: &fs133Store{},
		migrationId: sidecar.NewId(), pixel: sidecar.NewId(), memberId: sidecar.NewId(), genesis: make([]byte, 32),
		sourceStreams: sidecartest.NewFakeRecordStreams(clock, nil, nil), destinationStreams: sidecartest.NewFakeRecordStreams(clock, nil, nil),
		sourceAuth: sidecartest.NewFakeRecordAuth(), destinationAuth: sidecartest.NewFakeRecordAuth(),
		writers:   []*sidecartest.FakeGkmSigner{sidecartest.NewFakeGkmSigner(), sidecartest.NewFakeGkmSigner()},
		depositor: sidecartest.NewFakeGkmSigner(), driver: sidecartest.NewFakeGkmSigner(), readerId: sidecar.NewId(),
		leaves: map[[32]byte]string{},
	}
	ctx := context.Background()
	sourceVaultId, err := world.sourceStreams.NewRepo(ctx)
	if err != nil {
		return nil, err
	}
	destinationVaultId, err := world.destinationStreams.NewRepo(ctx)
	if err != nil {
		return nil, err
	}
	owner := world.memberId
	world.sourceVault = &sidecar.SidecarMigrationRepo{RepoId: sourceVaultId, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerId: &owner, Admin: true}
	world.destinationVault = &sidecar.SidecarMigrationRepo{RepoId: destinationVaultId, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerId: &owner}
	keys := map[sidecar.Id][]byte{world.depositor.SidecarId: world.depositor.PublicKey(), world.driver.SidecarId: world.driver.PublicKey()}
	members := map[sidecar.Id]sidecar.Id{world.depositor.SidecarId: owner, world.driver.SidecarId: owner}
	writerIds := []sidecar.Id{}
	for _, writer := range world.writers {
		keys[writer.SidecarId] = writer.PublicKey()
		members[writer.SidecarId] = owner
		writerIds = append(writerIds, writer.SidecarId)
	}
	world.sourceAuth.Append(&sidecartest.FakeRecordAuthFixture{
		IdentityKeys: keys, Members: members,
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{sourceVaultId: {
			Readers: append(slices.Clone(writerIds), world.driver.SidecarId), Writers: writerIds, Consented: writerIds,
			Depositors: []sidecar.Id{world.depositor.SidecarId},
		}},
		Vaults: map[sidecar.Id]sidecar.Id{owner: sourceVaultId}, TimeMillis: clock.Now().UnixMilli(),
	})
	world.destinationAuth.Append(&sidecartest.FakeRecordAuthFixture{
		IdentityKeys: keys, Members: members,
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{destinationVaultId: {
			Readers: []sidecar.Id{world.driver.SidecarId, world.readerId}, Writers: []sidecar.Id{world.driver.SidecarId},
			Consented: []sidecar.Id{world.driver.SidecarId}, Admins: []sidecar.Id{world.driver.SidecarId},
		}},
		Vaults: map[sidecar.Id]sidecar.Id{owner: destinationVaultId}, TimeMillis: clock.Now().UnixMilli(),
	})
	grants := []struct {
		streams *sidecartest.FakeRecordStreams
		repoId  sidecar.Id
		id      sidecar.Id
		scope   sidecartest.RecordStreamsScope
	}{
		{world.sourceStreams, sourceVaultId, world.writers[0].SidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}},
		{world.sourceStreams, sourceVaultId, world.writers[1].SidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}},
		{world.sourceStreams, sourceVaultId, world.depositor.SidecarId, sidecartest.RecordStreamsScope{Deposit: true}},
		{world.sourceStreams, sourceVaultId, world.driver.SidecarId, sidecartest.RecordStreamsScope{Read: true}},
		{world.destinationStreams, destinationVaultId, world.driver.SidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true}},
		{world.destinationStreams, destinationVaultId, world.readerId, sidecartest.RecordStreamsScope{Read: true}},
	}
	for _, grant := range grants {
		if err := grant.streams.Grant(grant.repoId, grant.id, grant.scope); err != nil {
			return nil, err
		}
	}
	return world, nil
}

// The mover's client of a store, as fs133.go's: its lifecycle routes, a signer that signs nothing.
func (self *fs133VaultWorld) client(store *fs133Store) (*sidecar.EvsClient, error) {
	identity := &sidecar.SidecarIdentity{NetworkId: sidecar.NewId(), SidecarId: sidecar.NewId(), ClientId: sidecar.NewId()}
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId: identity.NetworkId,
		EvsUrl:    "https://evs.example",
		Transport: store,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			return "a token the fake store takes", nil
		},
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
			return nil, errors.New("a clash's effect signs nothing here")
		},
		Identity: func() *sidecar.SidecarIdentity { return identity },
		Gkm:      &fs133Gkm{},
		Store:    sidecartest.NewFakeStore().Root(),
		Log:      sidecar.NewNoopLogger(),
		Settings: sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		return nil, err
	}
	self.clients = append(self.clients, client)
	return client, nil
}

func (self *fs133VaultWorld) alarm(alarm *sidecar.RecordAlarm) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.alarms = append(self.alarms, alarm)
}

func (self *fs133VaultWorld) alarmCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.alarms)
}

// An engine from the records alone, as a restarted device's, the record's vault merge registered on it.
func (self *fs133VaultWorld) restart() error {
	source, err := self.client(self.source)
	if err != nil {
		return err
	}
	destination, err := self.client(self.destination)
	if err != nil {
		return err
	}
	merges := sidecar.NewStorageMergeRegistry()
	merges.Register(protocol.RepoKind_REPO_KIND_VAULT, sidecar.NewRecordVaultMerge(&sidecar.RecordVaultMergeSeam{
		SidecarId: self.driver.SidecarId,
		Bind: func(ctx context.Context, args *sidecar.StorageMergeArgs) (*sidecar.RecordVaultMergeBinding, error) {
			if args.Source.RepoId() != self.sourceVault.RepoId || args.Destination.RepoId() != self.destinationVault.RepoId {
				return nil, fmt.Errorf("no record binding of %s into %s", args.Source.RepoId(), args.Destination.RepoId())
			}
			return &sidecar.RecordVaultMergeBinding{
				Source:              self.sourceStreams.For(self.driver.SidecarId),
				SourceAuth:          func() sidecar.RecordAuthView { return self.sourceAuth.Tip() },
				Destination:         self.destinationStreams.For(self.driver.SidecarId),
				DestinationAuth:     func() sidecar.RecordAuthView { return self.destinationAuth.Tip() },
				SourceGenesisSha256: self.genesis,
			}, nil
		},
		Sign:     self.driver.Sign,
		Settings: sidecar.DefaultSidecarSettings().Record,
		Clock:    self.clock,
		Alarm:    self.alarm,
	}))
	self.engine, err = sidecar.NewStorageMigrationEngine(&sidecar.StorageMigrationEngineArgs{
		Store: self.records,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			if ref.Mode == sidecar.StorageModeHosted {
				return destination, nil
			}
			return source, nil
		},
		Repos: func(ctx context.Context, ref sidecar.StorageStoreRef) ([]*sidecar.SidecarMigrationRepo, error) {
			return []*sidecar.SidecarMigrationRepo{self.destinationVault}, nil
		},
		Rename: func(ctx context.Context, migrationId sidecar.Id, destination sidecar.StorageStoreRef, repoId sidecar.Id, name string) error {
			return errors.New("a vault keeps no both")
		},
		Merges: merges,
	})
	return err
}

// Seals text as signer's next entry of the source vault, by hand: its chain is the store's own.
func (self *fs133VaultWorld) seal(env *sidecar.RecordSealEnv, text string) (*sidecar.RecordSealedEntry, error) {
	sealed, err := sidecar.RecordSeal(env, &sidecar.RecordSealArgs{
		LogId:         self.sourceVault.RepoId,
		Kind:          sidecar.RecordKindNote,
		Source:        sidecar.RecordSourceAgent,
		TimeMillis:    self.clock.Now().UnixMilli(),
		Tainted:       true,
		PolicyVersion: self.sourceAuth.Tip().Pin().GetVersion(),
		Body:          &protocol.CoordinationBody{Text: text},
	})
	if err != nil {
		return nil, err
	}
	self.written = append(self.written, text)
	self.leaves[sealed.Leaf] = text
	self.clock.Advance(time.Second)
	return sealed, nil
}

// Pixel's island before the move: the two writers' entries interleaved, each pushed to its own stream, and a deposit
// no ingester took.
func (self *fs133VaultWorld) write(ctx context.Context, net *Net) error {
	envs := []*sidecar.RecordSealEnv{}
	for _, writer := range append(slices.Clone(self.writers), self.depositor) {
		envs = append(envs, &sidecar.RecordSealEnv{Chain: sidecar.NewRecordChainStore(sidecartest.NewFakeStore().Root(), writer.SidecarId), Sign: writer.Sign})
	}
	counters := []uint64{0, 0}
	for round := range 3 {
		for index, writer := range self.writers {
			sealed, err := self.seal(envs[index], fmt.Sprintf("writer %d, %d", index+1, round+1))
			if err != nil {
				return err
			}
			counters[index] += 1
			path, err := sidecar.RecordStreamPath(counters[index])
			if err != nil {
				return err
			}
			push := &sidecar.RecordStreamPush{
				PushId: sidecar.NewEvsPushId(), WriterSidecarId: writer.SidecarId, SlotId: sidecar.NewEvsSlotId(), AuthPin: self.sourceAuth.Tip().Pin(),
			}
			push.SlotRows = []*sidecar.RecordSlotRow{{KeyIndex: 0, Row: sealed.SlotRow(0).Row}}
			push.Entries = []*sidecar.RecordStreamEntry{{Path: path, Entry: sidecar.BlobOf(sealed.EntryBytes(&push.SlotId, 0))}}
			if _, err := self.sourceStreams.For(writer.SidecarId).Append(ctx, self.sourceVault.RepoId, push); err != nil {
				return err
			}
		}
	}
	deposited, err := self.seal(envs[2], "deposited, never ingested")
	if err != nil {
		return err
	}
	batch, err := proto.Marshal(&protocol.RecordDepositBatch{Entries: []*protocol.RecordDeposit{deposited.Deposit()}})
	if err != nil {
		return err
	}
	_, err = self.sourceStreams.For(self.depositor.SidecarId).Deposit(ctx, self.sourceVault.RepoId, &sidecar.RecordStreamDeposit{
		PushId: sidecar.NewEvsPushId(), DepositorSidecarId: self.depositor.SidecarId, DepositId: sidecar.NewId(),
		Batch: sidecar.BlobOf(batch), AuthPin: self.sourceAuth.Tip().Pin(),
	})
	return err
}

// Proposes the move up and starts it: the vault's clash alone, merge and skip, keep both refused, nothing moved.
func (self *fs133VaultWorld) detect(ctx context.Context, net *Net) error {
	if err := self.restart(); err != nil {
		return err
	}
	pixel := self.pixel
	_, err := self.engine.Propose(ctx, &sidecar.StorageMigrationProposal{
		MigrationId: self.migrationId, Reason: sidecar.SidecarMigrationUpgrade,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &pixel, Name: "Pixel"},
		Destinations: []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeHosted}},
		Repos:        []*sidecar.SidecarMigrationRepo{self.sourceVault},
	})
	if err != nil {
		return err
	}
	migration, err := self.engine.Start(ctx, self.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) {
		return fmt.Errorf("the start: %v", err)
	}
	if len(migration.Clashes) != 1 {
		return fmt.Errorf("%d clashes", len(migration.Clashes))
	}
	clash := migration.Clashes[0]
	choices := []sidecar.SidecarMigrationResolution{sidecar.SidecarMigrationMerge, sidecar.SidecarMigrationSkip}
	if clash.RepoId != self.sourceVault.RepoId || clash.ClashId == nil || !slices.Equal(clash.Choices, choices) {
		return fmt.Errorf("the vault's clash: %+v", clash)
	}
	self.clashId = *clash.ClashId
	if _, err := self.engine.ResolveClash(ctx, self.clashId, string(sidecar.SidecarMigrationKeepBoth), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageClashChoice) {
		return fmt.Errorf("keep both of the vault: %v", err)
	}
	if calls := self.source.callsOf(self.sourceVault.RepoId); len(calls) != 0 {
		return fmt.Errorf("the source moved while its clash waited: %v", calls)
	}
	return nil
}

// The person's merge, which runs the move: the driver is held, and killed, before the merge ref's CONSUME.
func (self *fs133VaultWorld) answer(ctx context.Context, net *Net) error {
	_, err := self.engine.ResolveClash(ctx, self.clashId, string(sidecar.SidecarMigrationMerge), sidecar.SidecarActConfirmed)
	return err
}

// The merge stream's entries by leaf, each with how many copies it holds, its head, and the standing merge deposits.
func (self *fs133VaultWorld) merged(ctx context.Context) (map[[32]byte]int, *sidecar.RecordMergeHead, int, error) {
	streams := self.destinationStreams.For(self.readerId).(sidecar.RecordMergeStreams)
	repoId := self.destinationVault.RepoId
	heads, err := streams.MergedStreams(ctx, repoId)
	if err != nil {
		return nil, nil, 0, err
	}
	var head *sidecar.RecordMergeHead
	for _, candidate := range heads {
		if candidate.SidecarId == self.driver.SidecarId && candidate.MigrationId == self.migrationId {
			head = candidate
		}
	}
	standing := 0
	err = streams.ReadMergeDeposits(ctx, repoId, self.driver.SidecarId, self.migrationId, func(deposit *sidecar.RecordStreamDepositVersion) error {
		standing += 1
		return nil
	})
	if err != nil {
		return nil, nil, 0, err
	}
	leaves := map[[32]byte]int{}
	if head == nil {
		return leaves, nil, standing, nil
	}
	versions, err := streams.ReadMerged(ctx, repoId, self.driver.SidecarId, self.migrationId, 0)
	if err != nil {
		return nil, nil, 0, err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	for _, version := range versions {
		for _, streamEntry := range version.Entries {
			entryBytes, err := sidecar.RecordStreamBytes(streamEntry.Entry)
			if err != nil {
				return nil, nil, 0, err
			}
			entry := &protocol.RecordEntry{}
			if err := proto.Unmarshal(entryBytes, entry); err != nil {
				return nil, nil, 0, err
			}
			header, err := sidecar.ParseStoredRecordHeader(entry.GetHeader().GetBody())
			if err != nil {
				return nil, nil, 0, err
			}
			leaves[header.LeafHash()] += 1
		}
	}
	return leaves, head, standing, nil
}

// A reader of the destination, synced: its entries merged from the source, in its order, and its alarms.
func (self *fs133VaultWorld) read(ctx context.Context) ([]*sidecar.RecordReadEntry, []*sidecar.RecordAlarm, error) {
	alarms := []*sidecar.RecordAlarm{}
	alarmLock := sync.Mutex{}
	reader := sidecar.NewRecordReader(&sidecar.RecordReaderArgs{
		SidecarId: self.readerId,
		Store:     sidecartest.NewFakeStore().Root(),
		Streams: func() sidecar.RecordStreams {
			return self.destinationStreams.For(self.readerId)
		},
		Auth: func() sidecar.RecordAuthView { return self.destinationAuth.Tip() },
		Alarm: func(alarm *sidecar.RecordAlarm) {
			alarmLock.Lock()
			defer alarmLock.Unlock()
			alarms = append(alarms, alarm)
		},
		Clock:    self.clock,
		Settings: sidecar.DefaultSidecarSettings().Record,
	})
	if err := reader.Sync(ctx, self.destinationVault.RepoId); err != nil {
		return nil, nil, err
	}
	merged := []*sidecar.RecordReadEntry{}
	for _, entry := range reader.Entries(self.destinationVault.RepoId) {
		if logId, other := entry.SourceLogId(); other && logId == self.sourceVault.RepoId {
			merged = append(merged, entry)
		}
	}
	alarmLock.Lock()
	defer alarmLock.Unlock()
	return merged, slices.Clone(alarms), nil
}

// After the kill: every source entry filed once in the open merge stream, its deposits standing, no reader reading any
// of it, and the answer recorded with the vault at its cut.
func (self *fs133VaultWorld) expectFiled(ctx context.Context, net *Net) error {
	leaves, head, standing, err := self.merged(ctx)
	if err != nil {
		return err
	}
	if head == nil || head.Moved != nil || len(leaves) != len(self.leaves) || standing == 0 {
		return fmt.Errorf("the kill left %d entries filed, the stream at %+v, %d deposits standing", len(leaves), head, standing)
	}
	merged, alarms, err := self.read(ctx)
	if err != nil {
		return err
	}
	if len(merged) != 0 || len(alarms) != 0 {
		return fmt.Errorf("an open merge stream read %d entries, %d alarms", len(merged), len(alarms))
	}
	if err := self.restart(); err != nil {
		return err
	}
	migration, err := self.engine.Get(self.migrationId)
	if err != nil {
		return err
	}
	if len(migration.Clashes) != 1 || migration.Clashes[0].Choice != sidecar.SidecarMigrationMerge {
		return errors.New("the kill lost the vault's answer")
	}
	if len(migration.Repos) != 1 || migration.Repos[0].Step != sidecar.SidecarMigrationStepCut {
		return fmt.Errorf("the vault's steps after the kill: %+v", migration.Repos)
	}
	return nil
}

// The restarted engine's resume, which runs the merge again.
func (self *fs133VaultWorld) resume(ctx context.Context, net *Net) error {
	migration, err := self.engine.Resume(ctx, self.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		return err
	}
	if migration.State != sidecar.SidecarMigrationDone {
		return fmt.Errorf("the resumed migration ended %s", migration.State)
	}
	return nil
}

// The end: the vault freed and its source moved, the merge stream closed with every source entry once, no deposit
// standing, and a reader of the destination holding each in time order with its source's log_id and no alarm.
func (self *fs133VaultWorld) expectMerged(ctx context.Context, net *Net) error {
	migration, err := self.engine.Get(self.migrationId)
	if err != nil {
		return err
	}
	if migration.State != sidecar.SidecarMigrationDone || len(migration.Repos) != 1 || migration.Repos[0].Step != sidecar.SidecarMigrationStepFreed {
		return fmt.Errorf("the migration ended %s, its repos %+v", migration.State, migration.Repos)
	}
	if calls := self.source.callsOf(self.sourceVault.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		return fmt.Errorf("the vault's source: %v", calls)
	}
	leaves, head, standing, err := self.merged(ctx)
	if err != nil {
		return err
	}
	if head == nil || head.Moved == nil || len(leaves) != len(self.leaves) || standing != 0 {
		return fmt.Errorf("the merge left %d entries filed, the stream at %+v, %d deposits standing", len(leaves), head, standing)
	}
	merged, alarms, err := self.read(ctx)
	if err != nil {
		return err
	}
	if len(alarms) != 0 || self.alarmCount() != 0 {
		return fmt.Errorf("the merge alarmed: a reader %d times, the merge %d", len(alarms), self.alarmCount())
	}
	texts := []string{}
	for _, entry := range merged {
		if entry.State != sidecar.RecordEntryLive {
			return fmt.Errorf("a merged entry reads %s", entry.State)
		}
		texts = append(texts, self.leaves[entry.Leaf])
	}
	if !slices.Equal(texts, self.written) {
		return fmt.Errorf("the destination reads %v, written %v", texts, self.written)
	}
	for _, client := range self.clients {
		client.Close()
	}
	return nil
}

// FI-33's part the case needs: no source entry filed twice, and the source unmoved while its clash waits.
func (self *fs133VaultWorld) filedOnce() Invariant {
	return NewInvariant("FS-133 vault: each source entry filed once", func(ctx context.Context, oracle *Oracle) error {
		leaves, _, _, err := self.merged(ctx)
		if err != nil {
			return err
		}
		for leaf, count := range leaves {
			if 1 < count {
				return fmt.Errorf("%q filed %d times", self.leaves[leaf], count)
			}
			if _, ok := self.leaves[leaf]; !ok {
				return errors.New("the merge filed an entry the source never held")
			}
		}
		return nil
	})
}

// See the file header.
func fs133Vault(net *Net) (*Schedule, error) {
	world, err := newFs133VaultWorld()
	if err != nil {
		return nil, err
	}
	steps := []*Step{
		{Actor: "writers", Action: world.write},
		{Actor: "driver", Action: world.detect},
		{Actor: "driver", Action: world.answer, Await: "record.merge.consume.before"},
		{Actor: "driver", Kill: true},
		{Actor: "check", Action: world.expectFiled},
		{Actor: "driver", Action: world.resume},
		{Actor: "check", Action: world.expectMerged},
	}
	return &Schedule{Id: "FS-133", Steps: steps, Check: []Invariant{world.filedOnce()}, Tiers: []Tier{TierT2}}, nil
}
