package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A control store that survives replacement of the sequencer. Backend-specific
// power loss tests can pass the backend's actual control implementation.
type ConfigLogMemoryControl struct {
	stateLock sync.Mutex
	records   map[string][]byte
}

func (self *ConfigLogMemoryControl) ReadControl(_ context.Context, name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body, ok := self.records[name]
	if !ok {
		return nil, sidecar.ErrBlobNotFound
	}
	return bytes.Clone(body), nil
}

func (self *ConfigLogMemoryControl) WriteControl(_ context.Context, name string, body []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.records == nil {
		self.records = make(map[string][]byte)
	}
	self.records[name] = bytes.Clone(body)
	return nil
}

func (self *ConfigLogMemoryControl) DeleteControl(_ context.Context, name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.records, name)
	return nil
}

type ConfigLogAdoptFactory func(Clock, sidecar.BlobCluster, sidecar.ConfigSequencerControl, *sidecar.ConfigSequencerHooks) *sidecar.ConfigSequencer

func NewConfigLogFixtureSequencer(clock Clock, cluster sidecar.BlobCluster, control sidecar.ConfigSequencerControl, hooks *sidecar.ConfigSequencerHooks) *sidecar.ConfigSequencer {
	settings := sidecar.DefaultConfigSequencerSettings()
	settings.Clock = clock
	settings.Control = control
	settings.Verifier.Log = sidecar.NewNoopLogger()
	return sidecar.NewConfigSequencer(cluster, settings, hooks)
}

type ConfigLogAdoptFixture struct {
	World      *ConfigLogSuiteWorld
	Projection *sidecar.ConfigProjection
	Pushes     [][]byte
}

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

func (self *ConfigLogAdoptFixture) Handoff() (*sidecar.ConfigAdoptedRun, error) {
	return sidecar.VerifyConfigHandoff(self.Projection.SignedGenesis, self.Projection.Entries, self.Projection.Rows, self.Pushes)
}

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
