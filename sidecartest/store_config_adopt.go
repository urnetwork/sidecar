// The conformance suite for the authorization log's adoption (§7.9's handoff, upgrade, downgrade and restore rows;
// FS-135 and FS-136's log clauses): run on a bare core over FakeBlobs here, and on api's wrapper at T3 once
// storage-log-server delegates to the same core, so an adoption relies only on what both do.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A control store that survives replacement of the sequencer. Backend-specific
// power loss tests can pass the backend's actual control implementation.
type ConfigLogMemoryControl struct {
	stateLock sync.Mutex
	records   map[string][]byte
}

// A copy of the named control file, ErrBlobNotFound when none was written.
func (self *ConfigLogMemoryControl) ReadControl(_ context.Context, name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body, ok := self.records[name]
	if !ok {
		return nil, sidecar.ErrBlobNotFound
	}
	return bytes.Clone(body), nil
}

// Replaces the named control file with a copy of body.
func (self *ConfigLogMemoryControl) WriteControl(_ context.Context, name string, body []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.records == nil {
		self.records = make(map[string][]byte)
	}
	self.records[name] = bytes.Clone(body)
	return nil
}

// Removes the named control file; removing an absent one is no error.
func (self *ConfigLogMemoryControl) DeleteControl(_ context.Context, name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.records, name)
	return nil
}

// Makes a tier's sequencer core over a cluster, with its control files and hooks, nil for none: the suite reopens one
// over the same cluster and control to stand in for a restarted holder.
type ConfigLogAdoptFactory func(Clock, sidecar.BlobCluster, sidecar.ConfigSequencerControl, *sidecar.ConfigSequencerHooks) *sidecar.ConfigSequencer

// A core on the default settings with clock, control and hooks, and a silent verifier log: T2's ConfigLogAdoptFactory.
func NewConfigLogFixtureSequencer(clock Clock, cluster sidecar.BlobCluster, control sidecar.ConfigSequencerControl, hooks *sidecar.ConfigSequencerHooks) *sidecar.ConfigSequencer {
	settings := sidecar.DefaultConfigSequencerSettings()
	settings.Clock = clock
	settings.Control = control
	settings.Verifier.Log = sidecar.NewNoopLogger()
	return sidecar.NewConfigSequencer(cluster, settings, hooks)
}

// A source log to adopt: its world, the whole log read from 0 and the config pushes from version 1.
type ConfigLogAdoptFixture struct {
	World      *ConfigLogSuiteWorld
	Projection *sidecar.ConfigProjection
	Pushes     [][]byte
}

// Starts a network on a core the factory makes over cluster, admits one member, and reads the log back whole.
func NewConfigLogAdoptFixture(ctx context.Context, cluster sidecar.BlobCluster, factory ConfigLogAdoptFactory) (*ConfigLogAdoptFixture, error) {
	world := NewConfigLogSuiteWorld(ctx, cluster)
	source := ConfigSequencerAdmission{Core: factory(world.Clock(), cluster, &ConfigLogMemoryControl{}, nil)}
	if err := world.Start(source); err != nil {
		return nil, err
	}
	if _, err := world.PostMemberAdmit(source); err != nil {
		return nil, err
	}
	projection, err := source.ReadConfigProjection(ctx, world.NetworkId(), 0)
	if err != nil {
		return nil, err
	}
	return &ConfigLogAdoptFixture{World: world, Projection: projection, Pushes: world.ConfigPushes(0, 1)}, nil
}

// The source log checked as a handoff's destination checks it (VerifyConfigHandoff).
func (self *ConfigLogAdoptFixture) Handoff() (*sidecar.ConfigAdoptedRun, error) {
	return sidecar.VerifyConfigHandoff(self.Projection.SignedGenesis, self.Projection.Entries, self.Projection.Rows, self.Pushes)
}

// The source log as its owner's device uploads it for a restore or a site loss.
func (self *ConfigLogAdoptFixture) RestoreUpload() sidecar.ConfigAdoptUpload {
	return sidecar.ConfigAdoptUpload{SidecarId: self.World.OwnerSidecarId(), Upload: &sidecar.ConfigReseedUpload{
		SignedGenesis: self.Projection.SignedGenesis, Entries: self.Projection.Entries, Rows: self.Projection.Rows,
		ConfigPushes: self.Pushes,
	}}
}

// The same signed-run and retry witnesses from FS-135 and FS-136 at either
// store tier. source and destination represent separate stores.
func RunConfigLogAdoptSuite(t testing.TB, source, destination sidecar.BlobCluster, factory ConfigLogAdoptFactory) {
	t.Helper()
	if factory == nil {
		factory = NewConfigLogFixtureSequencer
	}
	for _, stop := range []string{"adopt.verified", "adopt.written", "adopt.published", "entry put"} {
		if err := configLogAdoptRetry(t.Context(), source, destination, factory, stop); err != nil {
			t.Errorf("%s: %v", stop, err)
		}
	}
	if err := configLogAdoptRefusals(t.Context(), source, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptRestores(t.Context(), source, destination, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptHistoricalDescent(t.Context(), source, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptContinuationDescent(t.Context(), source, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptLongDescent(t.Context(), source, destination, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptKeepsOrphan(t.Context(), source, destination, factory); err != nil {
		t.Error(err)
	}
	if err := configLogAdoptBindsVerifierRules(t.Context(), source, destination); err != nil {
		t.Error(err)
	}
}

var errConfigLogAdoptInterrupted = errors.New("the fixture stopped the writer")

type configLogAdoptInterruptCluster struct {
	sidecar.BlobCluster
	key string
}

func (self configLogAdoptInterruptCluster) PutIfNoneMatch(ctx context.Context, key string, body []byte, options *sidecar.BlobPutOptions) (string, error) {
	if key == self.key {
		return "", errConfigLogAdoptInterrupted
	}
	return self.BlobCluster.PutIfNoneMatch(ctx, key, body, options)
}

func configLogAdoptRetry(ctx context.Context, source, destination sidecar.BlobCluster, factory ConfigLogAdoptFactory, stop string) error {
	fixture, err := NewConfigLogAdoptFixture(ctx, source, factory)
	if err != nil {
		return err
	}
	id := fixture.World.NetworkId()
	run, err := fixture.Handoff()
	if err != nil {
		return err
	}
	control := &ConfigLogMemoryControl{}
	answers := 0
	hooks := &sidecar.ConfigSequencerHooks{
		Barrier: func(_ context.Context, step string, _ sidecar.Id, _ uint64) error {
			if step == stop {
				return errConfigLogAdoptInterrupted
			}
			return nil
		},
		Answered: func(context.Context, sidecar.Id, *bridge.AuthPin, *sidecar.ConfigState, bool) error {
			answers++
			return nil
		},
	}
	interruptedStore := destination
	if stop == "entry put" {
		interruptedStore = configLogAdoptInterruptCluster{destination, sidecar.ConfigEntryKey(id, 2)}
	}
	writer := factory(fixture.World.Clock(), interruptedStore, control, hooks)
	if err := writer.WriteRun(ctx, id, run); !errors.Is(err, errConfigLogAdoptInterrupted) {
		return fmt.Errorf("interrupted adoption: %w", err)
	}
	hooks.Barrier = nil
	restarted := factory(fixture.World.Clock(), destination, control, hooks)
	before, readErr := restarted.Read(ctx, id, 0)
	if stop == "adopt.verified" {
		if readErr != nil || before.Tip != nil {
			return fmt.Errorf("an unstarted adoption has a visible tip: %v", readErr)
		}
	} else if !errors.Is(readErr, sidecar.ErrConfigRestoreRequired) {
		return fmt.Errorf("interrupted adoption exposed a partial log: %v", readErr)
	}
	rowsDigest := sha256.Sum256(fixture.Projection.Rows[0])
	if stop != "adopt.verified" {
		if _, err := restarted.ReadRows(ctx, id, rowsDigest[:]); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
			return fmt.Errorf("interrupted adoption exposed its projection rows: %v", err)
		}
	}
	for range 2 {
		if err := restarted.WriteRun(ctx, id, run); err != nil {
			return err
		}
	}
	after, err := restarted.Read(ctx, id, 0)
	if err != nil {
		return err
	}
	if answers != 1 || !slices.EqualFunc(after.Entries, fixture.Projection.Entries, bytes.Equal) ||
		!proto.Equal(after.Tip, fixture.Projection.Tip) {
		return fmt.Errorf("retry published %d times with %d entries at %v", answers, len(after.Entries), after.Tip)
	}
	rows, err := restarted.ReadRows(ctx, id, rowsDigest[:])
	if err != nil || !bytes.Equal(rows, fixture.Projection.Rows[0]) {
		return fmt.Errorf("adoption did not publish its projection rows: %v", err)
	}
	return nil
}

func configLogAdoptRefusals(ctx context.Context, source sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	fixture, err := NewConfigLogAdoptFixture(ctx, source, factory)
	if err != nil {
		return err
	}
	read := fixture.Projection
	invalidGenesis := &bridge.Signed{}
	if err := proto.Unmarshal(read.SignedGenesis, invalidGenesis); err != nil {
		return err
	}
	invalidGenesis.Signature[0] ^= 1
	forgedGenesis, err := proto.Marshal(invalidGenesis)
	if err != nil {
		return err
	}
	if _, err := sidecar.VerifyConfigHandoff(forgedGenesis, read.Entries, read.Rows, fixture.Pushes); err == nil {
		return errors.New("a Genesis without its owner's signature verified")
	}

	entries := slices.Clone(read.Entries)
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entries[0], entry); err != nil {
		return err
	}
	entry.PrevChain[0] ^= 1
	entries[0], err = proto.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, entries, read.Rows, fixture.Pushes); err == nil {
		return errors.New("a run detached from the Genesis verified")
	}

	entries = slices.Clone(read.Entries)
	if err := proto.Unmarshal(entries[1], entry); err != nil {
		return err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return err
	}
	signed.Signature[0] ^= 1
	entry.Body, err = proto.Marshal(signed)
	if err != nil {
		return err
	}
	entries[1], err = proto.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, entries, read.Rows, fixture.Pushes); err == nil {
		return errors.New("a statement with a forged signature verified")
	}
	fork := proto.Clone(read.Tip).(*bridge.AuthPin)
	fork.Chain[0] ^= 1
	if _, err := sidecar.AdoptConfigUploads(fork, []sidecar.ConfigAdoptUpload{fixture.RestoreUpload()}); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		return fmt.Errorf("a run diverging from the trusted pin: %v", err)
	}
	return nil
}

func configLogAdoptRestores(ctx context.Context, source, destination sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	fixture, err := NewConfigLogAdoptFixture(ctx, source, factory)
	if err != nil {
		return err
	}
	read := fixture.Projection
	id := fixture.World.NetworkId()
	prefix, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries[:1], read.Rows, fixture.Pushes)
	if err != nil {
		return err
	}
	control := &ConfigLogMemoryControl{}
	holder := factory(fixture.World.Clock(), destination, control, nil)
	if err := holder.WriteRun(ctx, id, prefix); err != nil {
		return err
	}
	if err := holder.WithNetwork(ctx, id, func(log *sidecar.ConfigLog) error {
		continuation, err := log.VerifyContinuation(read.Entries, read.Rows, nil)
		if err != nil {
			return err
		}
		if !proto.Equal(continuation.Tip(), read.Tip) || !proto.Equal(log.Pin(), prefix.Tip()) {
			return errors.New("continuation verification changed or missed the original pin")
		}
		return nil
	}); err != nil {
		return err
	}
	signed := fixture.World.MemberAdmit()
	if _, err := holder.AppendStatement(ctx, id, signed); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		return fmt.Errorf("a newer device's pin did not stop the holder: %v", err)
	}
	holder = factory(fixture.World.Clock(), destination, control, nil)
	if _, err := holder.AppendTick(ctx, id, &bridge.ApiTick{}); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		return fmt.Errorf("a restarted holder ignored restore mode: %v", err)
	}
	run, err := sidecar.AdoptConfigUploads(read.Tip, []sidecar.ConfigAdoptUpload{fixture.RestoreUpload()})
	if err != nil {
		return err
	}
	if err := holder.Restore(ctx, id, run); err != nil {
		return err
	}
	pin, err := holder.AppendStatement(ctx, id, signed)
	if err != nil || pin.GetVersion() != read.Tip.GetVersion()+1 {
		return fmt.Errorf("restored holder did not resume at the original next position: %v %v", pin, err)
	}

	newHolder := sidecar.NewId()
	moved := factory(fixture.World.Clock(), destination, control, &sidecar.ConfigSequencerHooks{
		Moved: func(sidecar.Id) (sidecar.Id, bool) { return newHolder, true },
	})
	_, err = moved.AppendStatement(ctx, id, signed)
	var refused *sidecar.ConfigSequencerError
	if !errors.As(err, &refused) || refused.Code != "local_store_moved" || refused.Holder != newHolder {
		return fmt.Errorf("the old holder did not name the new holder: %v", err)
	}
	return nil
}

func configLogAdoptHistoricalDescent(ctx context.Context, cluster sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	world := NewConfigLogSuiteWorld(ctx, cluster)
	env := world.env
	core := factory(world.Clock(), cluster, nil, nil)
	sequencer := ConfigSequencerAdmission{Core: core}
	if err := env.start(sequencer); err != nil {
		return err
	}
	writer := env.device(world.OwnerMemberId())
	if _, err := env.post(sequencer, env.sidecarAdmit(writer)); err != nil {
		return err
	}
	state, err := core.State(ctx, world.NetworkId())
	if err != nil {
		return err
	}
	writerKey := state.IdentityKey(writer.sidecarId)
	env.configRepo.signer = writer
	pushes := env.configRepo.pushes(0, 2)
	historical := &bridge.Signed{}
	if err := proto.Unmarshal(pushes[1], historical); err != nil {
		return err
	}
	if err := bridge.VerifySigned(historical, "evs-push", bridge.SignedType_SIGNED_EVS_PUSH, bridge.SignedKeyAlgSigning, writerKey); err != nil {
		return fmt.Errorf("the historical writer's push did not verify at its own state: %w", err)
	}
	postBase := func(rows *bridge.ProjectionRows, configPushes [][]byte) error {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
		if err != nil {
			return err
		}
		header := env.base(env.owner, env.tip, body, env.tip.GetVersion(), 2)
		pin, err := sequencer.AppendBase(ctx, world.NetworkId(), header, body, nil, configPushes)
		if err == nil {
			world.SetTip(pin)
		}
		return err
	}
	if err := postBase(state.Rows(), pushes[1:]); err != nil {
		return err
	}
	revoked := env.sign(env.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: env.header(), SidecarId: writer.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if _, err := env.post(sequencer, revoked); err != nil {
		return err
	}
	state, err = core.State(ctx, world.NetworkId())
	if err != nil {
		return err
	}
	if err := postBase(state.Rows(), nil); err != nil {
		return err
	}
	read, err := core.Read(ctx, world.NetworkId(), 0)
	if err != nil {
		return err
	}
	adopted, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, pushes)
	if err != nil {
		return fmt.Errorf("adoption did not accept the same history as the hosted descent check: %w", err)
	}
	if adopted.State().SidecarRow(writer.sidecarId).GetRevokedAt() == 0 || !proto.Equal(adopted.Tip(), read.Tip) {
		return errors.New("the historical writer stands at the adopted tip")
	}
	historical.Signature[0] ^= 1
	forged, err := proto.MarshalOptions{Deterministic: true}.Marshal(historical)
	if err != nil {
		return err
	}
	if _, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, [][]byte{pushes[0], forged}); !errors.Is(err, sidecar.ErrConfigRule) {
		return fmt.Errorf("changed push bytes matched the signed base's head: %v", err)
	}
	return nil
}

func configLogAdoptContinuationDescent(ctx context.Context, cluster sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	world := NewConfigLogSuiteWorld(ctx, cluster)
	env := world.env
	core := factory(world.Clock(), cluster, nil, nil)
	if err := world.Start(ConfigSequencerAdmission{Core: core}); err != nil {
		return err
	}
	rows := env.baseOneRows(env.owner, env.signedGenesis)
	entryFor := func(head [sha256.Size]byte) ([]byte, error) {
		return proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
			NetworkId: world.NetworkId().Bytes(), N: 2, PrevChain: env.tip.GetChain(),
			TimeMs: env.clock.Now().UnixMilli(), Kind: bridge.AuthEntryKindBase,
			Body: env.baseNaming(env.owner, env.tip, rows, 1, 2, head),
		})
	}
	pushes := world.ConfigPushes(0, 2)
	valid, err := entryFor(env.configRepo.head(2))
	if err != nil {
		return err
	}
	repoId, refId := env.configRepo.repoId, env.configRepo.refId
	fork := &configLogSuiteConfigRepo{
		repoId: repoId, refId: refId, signer: env.owner, newId: configLogSuiteId,
		chains: [][sha256.Size]byte{sidecar.EvsChainStart(repoId, refId)},
	}
	forked, err := entryFor(fork.head(2))
	if err != nil {
		return err
	}
	return core.WithNetwork(ctx, world.NetworkId(), func(log *sidecar.ConfigLog) error {
		for _, walk := range [][][]byte{pushes, pushes[1:]} {
			run, err := log.VerifyContinuation([][]byte{valid}, [][]byte{rows}, walk)
			if err != nil || run.Tip().GetVersion() != 2 {
				return fmt.Errorf("continuation from the known head failed: %v", err)
			}
		}
		if _, err := log.VerifyContinuation([][]byte{forked}, [][]byte{rows}, fork.pushes(0, 2)); !errors.Is(err, sidecar.ErrConfigRule) {
			return fmt.Errorf("a complete walk on another config head passed: %v", err)
		}
		return nil
	})
}

// A config repo of more versions than one base may add is handed over by the versions of each base in turn: all of them
// where the log still has base 1, and else those after its first base, or all of them. A renewal's holder may send all of
// them or those the receiving log lacks. A walk with a version left out, or past another head than a base's, is refused.
// A lost store takes its log back from a device's upload of the whole of them.
func configLogAdoptLongDescent(ctx context.Context, cluster, destination sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	world := NewConfigLogSuiteWorld(ctx, cluster)
	env := world.env
	core := factory(world.Clock(), cluster, nil, nil)
	sequencer := ConfigSequencerAdmission{Core: core}
	if err := world.Start(sequencer); err != nil {
		return err
	}
	const most = sidecar.ConfigPushesMaxCount
	versions := []uint64{1, 2500, 5000, 5000 + most}
	postBase := func(from uint64, to uint64) error {
		rows, err := world.FoldRows()
		if err != nil {
			return err
		}
		pin, err := sequencer.AppendBase(ctx, world.NetworkId(), env.base(env.owner, env.tip, rows, env.tip.GetVersion(), to), rows, nil, world.ConfigPushes(from, to))
		if err == nil {
			world.SetTip(pin)
		}
		return err
	}
	for i := 1; i < len(versions); i += 1 {
		if err := postBase(versions[i-1], versions[i]); err != nil {
			return fmt.Errorf("the base at config version %d: %w", versions[i], err)
		}
	}
	read, err := core.Read(ctx, world.NetworkId(), 0)
	if err != nil {
		return err
	}
	if len(read.Entries) != len(versions) {
		return fmt.Errorf("%d entries for %d bases", len(read.Entries), len(versions))
	}
	newest := versions[len(versions)-1]
	verify := func(entries [][]byte, from uint64) error {
		run, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, entries, read.Rows, world.ConfigPushes(from, newest))
		if err == nil && !proto.Equal(run.Tip(), read.Tip) {
			return errors.New("the run ends at another tip")
		}
		return err
	}
	for kept, want := range []uint64{0, versions[1], versions[2], versions[3]} {
		after, err := sidecar.ConfigHandoffPushesAfter(world.NetworkId(), read.Entries[kept:])
		if err != nil || after != want {
			return fmt.Errorf("without its first %d bases the pushes start after %d, want %d: %v", kept, after, want, err)
		}
		if err := verify(read.Entries[kept:], after); err != nil {
			return fmt.Errorf("a handoff without the log's first %d bases: %w", kept, err)
		}
		if err := verify(read.Entries[kept:], 0); err != nil {
			return fmt.Errorf("a handoff without the log's first %d bases, with every push: %w", kept, err)
		}
		for _, wrong := range []uint64{after + 1, 1} {
			if wrong < newest {
				if err := verify(read.Entries[kept:], wrong); !errors.Is(err, sidecar.ErrConfigRule) {
					return fmt.Errorf("a handoff without the log's first %d bases, its pushes from after %d: %v", kept, wrong, err)
				}
			}
		}
	}
	pushes := world.ConfigPushes(0, newest)
	pushes[3000] = pushes[3001]
	for _, kept := range []int{0, 2} {
		if _, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries[kept:], read.Rows, pushes); !errors.Is(err, sidecar.ErrConfigRule) {
			return fmt.Errorf("a push out of its place, without the log's first %d bases: %v", kept, err)
		}
	}

	// a lost store, whose new one has no base to go on from
	restore := func(entries [][]byte, configPushes [][]byte) error {
		run, err := sidecar.AdoptConfigUploads(read.Tip, []sidecar.ConfigAdoptUpload{{
			SidecarId: world.OwnerSidecarId(), Upload: &sidecar.ConfigReseedUpload{
				SignedGenesis: read.SignedGenesis, Entries: entries, Rows: read.Rows, ConfigPushes: configPushes,
			},
		}})
		if err != nil {
			return err
		}
		return factory(world.Clock(), destination, &ConfigLogMemoryControl{}, nil).Restore(ctx, world.NetworkId(), run)
	}
	for _, wrong := range [][][]byte{pushes, world.ConfigPushes(versions[2], newest)} {
		if err := restore(read.Entries[2:], wrong); err == nil {
			return fmt.Errorf("a lost store took its log back on %d pushes that prove no descent", len(wrong))
		}
	}
	if err := restore(read.Entries[2:], world.ConfigPushes(0, newest)); err != nil {
		return fmt.Errorf("a lost store did not take its log back: %w", err)
	}

	// the renewal: a log past 4,096 versions takes the holder's next bases
	rows, err := world.FoldRows()
	if err != nil {
		return err
	}
	header := env.base(env.owner, env.tip, rows, env.tip.GetVersion(), newest+2)
	next, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
		NetworkId: world.NetworkId().Bytes(), N: env.tip.GetVersion() + 1, PrevChain: env.tip.GetChain(),
		TimeMs: env.clock.Now().UnixMilli(), Kind: bridge.AuthEntryKindBase, Body: header,
	})
	if err != nil {
		return err
	}
	return core.WithNetwork(ctx, world.NetworkId(), func(log *sidecar.ConfigLog) error {
		for _, from := range []uint64{0, newest} {
			run, err := log.VerifyContinuation([][]byte{next}, [][]byte{rows}, world.ConfigPushes(from, newest+2))
			if err != nil || run.Tip().GetVersion() != env.tip.GetVersion()+1 {
				return fmt.Errorf("a renewal with the pushes after %d: %v", from, err)
			}
		}
		if _, err := log.VerifyContinuation([][]byte{next}, [][]byte{rows}, world.ConfigPushes(newest+1, newest+2)); !errors.Is(err, sidecar.ErrConfigRule) {
			return fmt.Errorf("a renewal with a push left out: %v", err)
		}
		return nil
	})
}

func configLogAdoptKeepsOrphan(ctx context.Context, source, destination sidecar.BlobCluster, factory ConfigLogAdoptFactory) error {
	world := NewConfigLogSuiteWorld(ctx, source)
	env := world.env
	id := world.NetworkId()
	core := factory(world.Clock(), source, nil, nil)
	sequencer := ConfigSequencerAdmission{Core: core}
	if err := world.Start(sequencer); err != nil {
		return err
	}
	initial, err := core.Read(ctx, id, 0)
	if err != nil {
		return err
	}
	for range 2 {
		pin, err := core.AppendTick(ctx, id, &bridge.ApiTick{})
		if err != nil {
			return err
		}
		world.SetTip(pin)
	}
	// Bases 4 and 5 retain a suffix from 4. It shares the true Genesis
	// with the orphan, so preflight has to compare the stored positions.
	for range 2 {
		header := env.base(env.owner, env.tip, initial.Rows[0], 3, 1)
		pin, err := sequencer.AppendBase(ctx, id, header, initial.Rows[0], nil, nil)
		if err != nil {
			return err
		}
		world.SetTip(pin)
	}
	suffix, err := core.Read(ctx, id, 3)
	if err != nil {
		return err
	}
	run, err := sidecar.VerifyConfigHandoff(initial.SignedGenesis, suffix.Entries, suffix.Rows, world.ConfigPushes(0, 1))
	if err != nil {
		return err
	}
	rowsDigest := sha256.Sum256(initial.Rows[0])
	if _, err := destination.PutIfNoneMatch(ctx, sidecar.ConfigRowsKey(id, rowsDigest[:]), initial.Rows[0], nil); err != nil {
		return err
	}
	if _, err := destination.PutIfNoneMatch(ctx, sidecar.ConfigEntryKey(id, 1), initial.Entries[0], nil); err != nil {
		return err
	}
	control := &ConfigLogMemoryControl{}
	holder := factory(world.Clock(), destination, control, nil)
	if err := holder.WriteRun(ctx, id, run); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		return fmt.Errorf("a retained run ignored the existing orphan: %v", err)
	}
	if _, err := holder.Read(ctx, id, 0); !errors.Is(err, sidecar.ErrConfigSequencerGenesisMissing) {
		return fmt.Errorf("refusal fenced the recoverable orphan: %v", err)
	}
	reopened := factory(world.Clock(), destination, control, nil)
	if err := world.Start(ConfigSequencerAdmission{Core: reopened}); err != nil {
		return fmt.Errorf("the original base could not finish: %w", err)
	}
	read, err := reopened.Read(ctx, id, 0)
	if err != nil || len(read.Entries) != 1 || !proto.Equal(read.Tip, initial.Tip) {
		return fmt.Errorf("the resumed base has a different log: %v", err)
	}
	return nil
}

func configLogAdoptBindsVerifierRules(ctx context.Context, source, destination sidecar.BlobCluster) error {
	world := NewConfigLogSuiteWorld(ctx, source)
	env := world.env
	id := world.NetworkId()
	configured := func(cluster sidecar.BlobCluster) *sidecar.ConfigSequencer {
		settings := sidecar.DefaultConfigSequencerSettings()
		settings.Clock = world.Clock()
		settings.Control = &ConfigLogMemoryControl{}
		settings.Verifier.Recovery.Window = time.Hour
		settings.Verifier.Log = sidecar.NewNoopLogger()
		return sidecar.NewConfigSequencer(cluster, settings, nil)
	}
	sourceCore := configured(source)
	sequencer := ConfigSequencerAdmission{Core: sourceCore}
	if err := world.Start(sequencer); err != nil {
		return err
	}
	recoveryEntropy := sha256.Sum256([]byte("config adoption test recovery " + id.String()))
	code, err := sidecar.NewRecoveryCode(bytes.NewReader(recoveryEntropy[:]))
	if err != nil {
		return err
	}
	recoveryKeys, err := code.Keys()
	if err != nil {
		return err
	}
	defer recoveryKeys.Erase()
	bind := world.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: env.header(), MemberId: env.ownerMemberId.Bytes(), SigningKeySha256: recoveryKeys.KeySha256(),
		SealedBody: []byte("fixture recovery binding"),
	})
	if _, err := env.post(sequencer, bind); err != nil {
		return err
	}
	phone := env.device(env.ownerMemberId)
	now := env.clock.Now()
	header := env.header()
	header.NotAfterMs = now.Add(24 * time.Hour).UnixMilli()
	admit, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SidecarAdmit{
		Header: header, NetworkId: id.Bytes(), SidecarId: phone.sidecarId.Bytes(),
		IdentityPublicKey: IdentityPublicKeyOf(phone.key), IdentityAlg: "mldsa65-ed25519", MemberId: env.ownerMemberId.Bytes(),
	})
	if err != nil {
		return err
	}
	proposalHeader := env.header()
	proposalHeader.NotAfterMs = header.GetNotAfterMs()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AuthorityProposal{
		Header: proposalHeader, StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT), Statement: admit,
	})
	if err != nil {
		return err
	}
	kind := bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
	signed, err := recoveryKeys.Sign(env.ownerMemberId, bridge.SignedPurposeAuthority, kind, body)
	if err != nil {
		return err
	}
	message, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	if _, err := env.post(sequencer, message); err != nil {
		return err
	}
	env.clock.Advance(time.Hour)
	proposalId := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, kind, body)
	if _, err := sourceCore.AppendTick(ctx, id, &bridge.ApiTick{ActivatedProposalIds: [][]byte{proposalId[:]}}); err != nil {
		return err
	}
	read, err := sourceCore.Read(ctx, id, 0)
	if err != nil {
		return err
	}

	pushes := world.ConfigPushes(0, 1)
	target := configured(destination)
	run, err := target.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, pushes)
	if err != nil {
		return fmt.Errorf("the configured destination refused its own recovery window: %w", err)
	}
	if _, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, pushes); err == nil {
		return errors.New("the default verifier took the one-hour activation")
	}
	incompatible := NewConfigLogFixtureSequencer(world.Clock(), destination, &ConfigLogMemoryControl{}, nil)
	if err := incompatible.WriteRun(ctx, id, run); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		return fmt.Errorf("a different verifier's evidence was accepted: %v", err)
	}
	if empty, err := incompatible.Read(ctx, id, 0); err != nil || empty.SignedGenesis != nil || empty.Tip != nil {
		return fmt.Errorf("the mismatched verifier changed the destination: %v", err)
	}
	for _, body := range read.Rows {
		digest := sha256.Sum256(body)
		if _, err := incompatible.ReadRows(ctx, id, digest[:]); !errors.Is(err, sidecar.ErrBlobNotFound) {
			return fmt.Errorf("the mismatched verifier staged projection rows: %v", err)
		}
	}
	if err := target.WriteRun(ctx, id, run); err != nil {
		return err
	}
	if admitted, err := target.Admitted(ctx, id, phone.sidecarId); err != nil || !admitted {
		return fmt.Errorf("the configured adopter lost the activated admission: %v", err)
	}
	return nil
}
