//go:build !ios_extension && !sidecar_http

package tuning

// program_serve.go -- the program's side (program.go): a Tuner whose models, runs and files are the page's.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
)

// How a call of a run is asked for (sidecar.HarnessTrialArgs), and how it is settled.
type (
	programAdmitFunc  func(ctx context.Context, worstNanoUsd uint64) (func(usage *sidecar.InferUsage), error)
	programSettleFunc func(usage *sidecar.InferUsage)
)

type program struct {
	settings *Settings

	stateLock sync.Mutex
	// nil until the page said what it is
	tuner *Tuner
	next  uint64
	// of the runs that play now, and of the calls being made
	trials     map[uint64]programAdmitFunc
	admissions map[uint64]programSettleFunc
}

// Has the tunings for the page at the other end of port, until ctx ends or the page is gone. settings nil is the
// default.
func ServeProgram(ctx context.Context, port ProgramPort, settings *Settings) {
	self := &program{settings: settings, trials: map[uint64]programAdmitFunc{}, admissions: map[uint64]programSettleFunc{}}
	peer := newProgramPeer(ctx, port, self.serve)
	<-peer.ctx.Done()
	if tuner := self.current(); tuner != nil {
		tuner.Cancel()
	}
}

func (self *program) current() *Tuner {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tuner
}

func (self *program) start(peer *programPeer, open *programOpen) error {
	tasks, err := bench.Tuning()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tuner != nil {
		return ErrState
	}
	self.tuner, err = NewTuner(&TunerArgs{Models: &programModels{program: self, peer: peer}, Store: &programStore{peer: peer}, WatchWait: open.WatchWait,
		Folder: programFolder, Tasks: tasks, Version: open.Version, Settings: self.settings, Slot: &Slot{}})
	return err
}

// Answers the page.
func (self *program) serve(ctx context.Context, peer *programPeer, call string, body json.RawMessage) (any, error) {
	if call == programStart {
		open, err := programArgs[programOpen](body)
		if err != nil {
			return nil, err
		}
		return nil, self.start(peer, open)
	}
	tuner := self.current()
	if tuner == nil {
		return nil, ErrState
	}
	switch call {
	case programAdmit:
		args, err := programArgs[programAdmitArgs](body)
		if err != nil {
			return nil, err
		}
		return self.admit(ctx, args)
	case programSettle:
		args, err := programArgs[programSettleArgs](body)
		if err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		settle := self.admissions[args.Admission]
		delete(self.admissions, args.Admission)
		self.stateLock.Unlock()
		if settle == nil {
			return nil, ErrState
		}
		settle(args.Usage)
		return nil, nil
	case programIdle:
		return tuner.idle(), nil
	case programStop:
		tuner.Close()
		return nil, nil
	}
	params, err := programArgs[Params](body)
	if err != nil {
		return nil, err
	}
	return tuner.answer(ctx, call, params, nil)
}

// The number of a call that may be made now, whose most is reserved in the ledger.
func (self *program) admit(ctx context.Context, args *programAdmitArgs) (uint64, error) {
	self.stateLock.Lock()
	admit := self.trials[args.Trial]
	self.stateLock.Unlock()
	if admit == nil {
		return 0, ErrState
	}
	settle, err := admit(ctx, args.WorstNanoUsd)
	if err != nil {
		return 0, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.next++
	self.admissions[self.next] = settle
	return self.next, nil
}

// The page's models and its Harness.
type programModels struct {
	program *program
	peer    *programPeer
}

// See Models.
func (self *programModels) Subject(ctx context.Context, model string) (*Subject, error) {
	subject := &Subject{}
	if err := self.peer.ask(ctx, programSubject, model, subject); err != nil {
		return nil, err
	}
	return subject, nil
}

// See Models.
func (self *programModels) HarnessListedModel(ctx context.Context, name string) (string, error) {
	listed := ""
	err := self.peer.ask(ctx, programListed, name, &listed)
	return listed, err
}

// See Models.
func (self *programModels) RunHarnessTrial(ctx context.Context, args *sidecar.HarnessTrialArgs) (*sidecar.HarnessTrialResult, error) {
	program := self.program
	program.stateLock.Lock()
	program.next++
	trial := program.next
	program.trials[trial] = args.Admit
	program.stateLock.Unlock()
	defer func() {
		program.stateLock.Lock()
		defer program.stateLock.Unlock()
		delete(program.trials, trial)
	}()
	result := &programTrialResult{}
	if err := self.peer.ask(ctx, programTrial, &programTrialArgs{Trial: trial, Model: args.Model, Settings: args.Settings, Prompt: args.Prompt, Files: args.Files,
		ByteCount: args.ByteCount, MaxTurnCount: args.MaxTurnCount, Timeout: args.Timeout}, result); err != nil {
		return nil, err
	}
	return &sidecar.HarnessTrialResult{End: result.End, Files: result.Files, Turns: result.Turns, Elapsed: result.Elapsed, Usage: result.Usage, Failure: result.Failure.failure()}, nil
}

// The tunings' files, which the page keeps in the person's store. A write is on their disk once it is committed.
type programStore struct {
	peer   *programPeer
	prefix string
}

// See sidecar.SidecarStore.
func (self *programStore) Open(name string) (io.ReadCloser, error) {
	data := []byte{}
	if err := self.peer.ask(self.peer.ctx, programRead, &programFile{Name: self.prefix + name}, &data); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// See sidecar.SidecarStore.
func (self *programStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	return &programStoreWriter{store: self, name: self.prefix + name}, nil
}

// See sidecar.SidecarStore.
func (self *programStore) Remove(name string) error {
	return self.peer.ask(self.peer.ctx, programRemove, &programFile{Name: self.prefix + name}, nil)
}

// See sidecar.SidecarStore. The sizes stay the page's.
func (self *programStore) List(prefix string) ([]sidecar.SidecarStoreEntry, error) {
	names := []string{}
	if err := self.peer.ask(self.peer.ctx, programList, &programFile{Name: self.prefix + prefix}, &names); err != nil {
		return nil, err
	}
	entries := []sidecar.SidecarStoreEntry{}
	for _, name := range names {
		entries = append(entries, sidecar.SidecarStoreEntry{Name: strings.TrimPrefix(name, self.prefix)})
	}
	return entries, nil
}

// See sidecar.SidecarStore. The page has opened the tunings' own directory, which is the root here.
func (self *programStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	if self.prefix == "" && name == storeName {
		return self, nil
	}
	return &programStore{peer: self.peer, prefix: self.prefix + name + "/"}, nil
}

type programStoreWriter struct {
	bytes.Buffer
	store *programStore
	name  string
}

// See sidecar.SidecarStoreWriter.
func (self *programStoreWriter) Commit() error {
	return self.store.peer.ask(self.store.peer.ctx, programWrite, &programFile{Name: self.name, Data: self.Bytes()}, nil)
}

// See sidecar.SidecarStoreWriter.
func (self *programStoreWriter) Close() error {
	return nil
}
