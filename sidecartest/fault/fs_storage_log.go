// The authorization-log clauses of FS-128, FS-135 and FS-136. The held
// store is the real local backend over a fake filesystem on T2.

package fault

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs128LogParity = RegisterClause("FS-128", "", "log parity", Twin(Fs128LogParityRefused, Fs128LogParityLanded))
	Fs135LogCut    = RegisterClause("FS-135", "", "log cut", Fs135LogHandoff)
	Fs136LogCut    = RegisterClause("FS-136", "", "log cut", Fs136LogContinuation)
)

const (
	fsLogHosted = iota
	fsLogLocal
)

type fsStorageLogWorld struct {
	fi34Witness
	signer       *sidecartest.ConfigLogSuiteWorld
	stores       [2]*sidecar.ConfigSequencer
	disk         *sidecartest.FakeFs
	moved        [2]bool
	holderId     sidecar.Id
	interruption bool
}

var errFsLogInterrupted = errors.New("holder stopped before publishing its adopted log")

func (self *fsStorageLogWorld) openLocal(ctx context.Context) error {
	backend, err := sidecar.OpenStorageBackend(self.disk.Process(ctx), "network", self.signer.Clock(), nil)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = backend.Close() })
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	self.stores[fsLogLocal] = sidecartest.NewConfigLogFixtureSequencer(self.signer.Clock(), cluster, backend, &sidecar.ConfigSequencerHooks{
		Moved:  func(sidecar.Id) (sidecar.Id, bool) { return self.holderId, self.moved[fsLogLocal] },
		Landed: self.landed(fsLogLocal),
		Barrier: func(_ context.Context, step string, _ sidecar.Id, _ uint64) error {
			if self.interruption && step == "adopt.written" {
				return errFsLogInterrupted
			}
			return nil
		},
	})
	self.copies[fsLogLocal].reader = self.projectionReader(cluster, backend)
	return nil
}

func (self *fsStorageLogWorld) projectionReader(cluster sidecar.BlobCluster, control sidecar.ConfigSequencerControl) *sidecar.ConfigSequencer {
	settings := sidecar.DefaultConfigSequencerSettings()
	settings.Clock = self.signer.Clock()
	settings.Control = control
	settings.ReadPageCount = 1
	settings.Verifier.Log = sidecar.NewNoopLogger()
	return sidecar.NewConfigSequencer(cluster, settings, nil)
}

func (self *fsStorageLogWorld) setup(_ context.Context, net *Net) error {
	hosted, err := net.Host().Blobs.FirstCluster()
	if err != nil {
		return err
	}
	self.signer = sidecartest.NewConfigLogReplayWorld(net.Context(), hosted)
	self.networkId = self.signer.NetworkId()
	self.pushes = self.signer.ConfigPushes(0, 1)
	self.holderId = sidecar.Id{1}
	self.stores[fsLogHosted] = sidecartest.NewConfigLogFixtureSequencer(self.signer.Clock(), hosted, nil, &sidecar.ConfigSequencerHooks{
		Moved:  func(sidecar.Id) (sidecar.Id, bool) { return sidecar.Id{}, self.moved[fsLogHosted] },
		Landed: self.landed(fsLogHosted),
	})
	self.copies[fsLogHosted].reader = self.projectionReader(hosted, nil)
	self.disk = sidecartest.NewFakeFs(net.Faults(), nil)
	if err := self.openLocal(net.Context()); err != nil {
		return err
	}
	_, err = net.AddProcess(fi34WitnessName, func(context.Context, string) (any, error) {
		return &self.fi34Witness, nil
	})
	return err
}

func (self *fsStorageLogWorld) bootstrap(source int) []*Step {
	self.allowWriter(source)
	return []*Step{
		{Actor: "setup", Action: self.setup},
		{
			Actor: "first-writer", Await: "config_sequencer.put.before",
			Action: func(ctx context.Context, _ *Net) error {
				header, rows, genesis, pushes := self.signer.BaseOne()
				pin, err := self.stores[source].AppendBase(ctx, self.networkId, &sidecar.ConfigLogBase{
					SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes,
				})
				if err != nil {
					return err
				}
				self.copies[source].want = pin
				self.signer.SetTip(pin)
				return nil
			},
		},
		{Actor: "first-writer", Release: []string{"config_sequencer.put.before"}, Join: true},
	}
}

func Fs128LogParityRefused(_ *Net) *Schedule {
	return fs128LogParity(true)
}

func Fs128LogParityLanded(_ *Net) *Schedule {
	return fs128LogParity(false)
}

func fs128LogParity(refuse bool) *Schedule {
	world := &fsStorageLogWorld{}
	// Each backend here is an independent reference run of the same input.
	parity := NewInvariant("log parity", func(ctx context.Context, _ *Oracle) error { return world.checkCopies(ctx) })
	schedule := &Schedule{Id: "FS-128", Steps: world.bootstrap(fsLogHosted), Check: []Invariant{parity}}
	if refuse {
		schedule.Refuses = "an invalid signed statement on either backend"
	}
	schedule.Steps = append(schedule.Steps, &Step{
		Actor: "parity", Action: func(ctx context.Context, _ *Net) error {
			run, err := world.verifiedRun(ctx, fsLogHosted)
			if err != nil {
				return err
			}
			if err := world.stores[fsLogLocal].WriteRun(ctx, world.networkId, run); err != nil {
				return err
			}
			world.copies[fsLogLocal].want = run.Tip()
			statement := world.signer.MemberAdmit()
			if refuse {
				signed := &bridge.Signed{}
				if err := proto.Unmarshal(statement, signed); err != nil {
					return err
				}
				signed.Signature[0] ^= 1
				statement, err = proto.Marshal(signed)
				if err != nil {
					return err
				}
			}
			for i, store := range world.stores {
				pin, err := store.AppendStatement(ctx, world.networkId, statement)
				if refuse {
					var refusal *sidecar.ConfigSequencerError
					if !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden ||
						refusal.Code != "config_refused" || !proto.Equal(refusal.Tip, run.Tip()) {
						return fmt.Errorf("store %d answered %v", i, err)
					}
				} else {
					if err != nil {
						return err
					}
					world.copies[i].want = pin
				}
			}
			return nil
		},
	})
	return schedule
}

func Fs135LogHandoff(_ *Net) *Schedule {
	return fsStorageLogCut(fsLogLocal, fsLogHosted)
}

func Fs136LogContinuation(_ *Net) *Schedule {
	return fsStorageLogCut(fsLogHosted, fsLogLocal)
}

func fsStorageLogCut(source, destination int) *Schedule {
	world := &fsStorageLogWorld{}
	schedule := &Schedule{Id: "FS-135", Steps: world.bootstrap(source), Check: []Invariant{FI(34)}}
	if destination == fsLogLocal {
		schedule.Id = "FS-136"
		schedule.Steps = append(schedule.Steps, &Step{Actor: "incoming-holder", Action: world.interruptAdoption})
	}
	schedule.Steps = append(schedule.Steps,
		&Step{Actor: "handoff", Action: func(ctx context.Context, _ *Net) error {
			return world.copyLog(ctx, source, destination)
		}},
		&Step{Actor: "new-writer", Action: func(ctx context.Context, _ *Net) error {
			statement := world.signer.MemberAdmit()
			if err := world.refuseOutgoing(ctx, source, statement); err != nil {
				return err
			}
			pin, err := world.stores[destination].AppendStatement(ctx, world.networkId, statement)
			if err != nil {
				return err
			}
			if pin.GetVersion() != world.copies[source].want.GetVersion()+1 {
				return fmt.Errorf("the new holder appended at %d", pin.GetVersion())
			}
			world.copies[destination].want = pin
			world.signer.SetTip(pin)
			return nil
		}},
	)
	if destination == fsLogLocal {
		schedule.Steps = append(schedule.Steps, &Step{Actor: "returning-writer", Action: world.returnLog})
	}
	return schedule
}

func (self *fsStorageLogWorld) verifiedRun(ctx context.Context, source int) (*sidecar.ConfigAdoptedRun, error) {
	read, err := readFi34Projection(ctx, self.copies[source].reader, self.networkId)
	if err != nil {
		return nil, err
	}
	return sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, self.pushes)
}

func (self *fsStorageLogWorld) interruptAdoption(ctx context.Context, net *Net) error {
	run, err := self.verifiedRun(ctx, fsLogHosted)
	if err != nil {
		return err
	}
	self.moved[fsLogHosted] = true
	self.allowWriter(fi34NoWriter)
	self.interruption = true
	err = self.stores[fsLogLocal].WriteRun(ctx, self.networkId, run)
	self.interruption = false
	if !errors.Is(err, errFsLogInterrupted) {
		return fmt.Errorf("the incoming holder did not stop at the checkpoint: %v", err)
	}
	self.disk.PowerLoss()
	self.copies[fsLogLocal].interrupted = true
	if err := self.openLocal(net.Context()); err != nil {
		return err
	}
	_, err = self.stores[fsLogLocal].AppendStatement(ctx, self.networkId, self.signer.MemberAdmit())
	var refusal *sidecar.ConfigSequencerError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusConflict || refusal.Code != "restore_required" {
		return fmt.Errorf("the interrupted holder did not refuse its append: %v", err)
	}
	return nil
}

func (self *fsStorageLogWorld) copyLog(ctx context.Context, source, destination int) error {
	run, err := self.verifiedRun(ctx, source)
	if err != nil {
		return err
	}
	self.moved[source] = true
	self.allowWriter(fi34NoWriter)
	if err := self.refuseOutgoing(ctx, source, self.signer.MemberAdmit()); err != nil {
		return err
	}
	for range 2 {
		if err := self.stores[destination].WriteRun(ctx, self.networkId, run); err != nil {
			return err
		}
	}
	self.copies[destination].want = run.Tip()
	self.copies[destination].interrupted = false
	self.allowWriter(destination)
	return nil
}

func (self *fsStorageLogWorld) refuseOutgoing(ctx context.Context, source int, statement []byte) error {
	_, err := self.stores[source].AppendStatement(ctx, self.networkId, statement)
	var refusal *sidecar.ConfigSequencerError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusConflict ||
		(source == fsLogLocal && (refusal.Code != "local_store_moved" || refusal.Holder != self.holderId)) ||
		(source == fsLogHosted && refusal.Code != "local_store") {
		return fmt.Errorf("the outgoing writer did not refuse its append: %v", err)
	}
	return nil
}

func (self *fsStorageLogWorld) returnLog(ctx context.Context, _ *Net) error {
	hosted := self.stores[fsLogHosted]
	read, err := readFi34Projection(ctx, self.copies[fsLogLocal].reader, self.networkId)
	if err != nil {
		return err
	}
	var continuation *sidecar.ConfigAdoptedRun
	if err := hosted.WithNetwork(ctx, self.networkId, func(log *sidecar.ConfigLog) error {
		var err error
		continuation, err = log.VerifyContinuation(read.Entries, read.Rows, nil)
		return err
	}); err != nil {
		return err
	}
	self.moved[fsLogLocal] = true
	self.allowWriter(fi34NoWriter)
	self.moved[fsLogHosted] = false
	if err := hosted.WriteRun(ctx, self.networkId, continuation); err != nil {
		return err
	}
	self.allowWriter(fsLogHosted)
	statement := self.signer.MemberAdmit()
	if err := self.refuseOutgoing(ctx, fsLogLocal, statement); err != nil {
		return err
	}
	pin, err := hosted.AppendStatement(ctx, self.networkId, statement)
	if err != nil || pin.GetVersion() != continuation.Tip().GetVersion()+1 {
		return fmt.Errorf("the hosted writer returned at %v: %v", pin, err)
	}
	self.copies[fsLogHosted].want = pin
	return nil
}
