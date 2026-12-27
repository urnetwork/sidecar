//go:build !ios_extension && !sidecar_http

package tuning

// program_page.go -- the page's side of the tuning's program (program.go). It loads the program the first time there is
// something for it, and lets it end once nothing runs in it and nobody looks.

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	// How long the program stays with nothing to do.
	programIdleTimeout = time.Minute
	// How long it may take to stop what runs, before it is ended with it.
	programStopTimeout = 10 * time.Second
	// The runs' folders are in the page's memory, so this names none.
	programFolder = "memory"
	// The bits of a revision that are the program's own. The rest number the program, whose count starts anew with it.
	programRevisionBits = 32
)

type programTuningsArgs struct {
	Models Models
	// the tunings' own directory (openStore), all that the program reaches of the person's store
	Store sidecar.SidecarStore
	Open  func(ctx context.Context) (ProgramPort, error)
	// see TunerArgs
	Version     string
	WatchWait   time.Duration
	IdleTimeout time.Duration
	Clock       sidecar.Clock
}

// One Sidecar's tunings in their program. Safe for concurrent use.
type programTunings struct {
	args *programTuningsArgs
	// ends as the tunings close
	ctx    context.Context
	cancel context.CancelFunc
	// held by whoever starts or ends the program
	turn chan struct{}

	stateLock sync.Mutex
	// nil while the program doesn't run
	peer *programPeer
	// the programs started so far
	generation uint64
	// closed and replaced as one starts
	started chan struct{}
	// the asks under way, and all so far
	open, asks int
}

func newProgramTunings(args *programTuningsArgs) *programTunings {
	self := &programTunings{args: args, turn: make(chan struct{}, 1), started: make(chan struct{})}
	self.ctx, self.cancel = context.WithCancel(context.Background())
	return self
}

// The program that runs, nil for none, and what closes as the next one starts.
func (self *programTunings) current() (*programPeer, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.peer != nil && self.peer.ctx.Err() != nil {
		self.peer = nil
	}
	return self.peer, self.started
}

// Ends the program that runs. The caller has the turn.
func (self *programTunings) end(peer *programPeer) {
	self.stateLock.Lock()
	if self.peer == peer {
		self.peer = nil
	}
	self.stateLock.Unlock()
	peer.port.Close()
}

// The program, started where none runs, and its number. The caller calls used after its last ask.
func (self *programTunings) use(ctx context.Context) (peer *programPeer, generation uint64, used func(), err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	select {
	case self.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, 0, nil, ctx.Err()
	}
	defer func() { <-self.turn }()
	if self.ctx.Err() != nil {
		return nil, 0, nil, ErrProgramGone
	}
	peer, _ = self.current()
	if peer == nil {
		port, err := self.args.Open(ctx)
		if err != nil {
			return nil, 0, nil, err
		}
		peer = newProgramPeer(context.Background(), port, self.serve)
		if err := peer.ask(ctx, programStart, &programOpen{Version: self.args.Version, WatchWait: self.args.WatchWait}, nil); err != nil {
			port.Close()
			return nil, 0, nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.peer != peer {
		self.peer = peer
		self.generation++
		close(self.started)
		self.started = make(chan struct{})
	}
	self.open++
	self.asks++
	return peer, self.generation, self.used, nil
}

func (self *programTunings) used() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open--
	if self.open == 0 {
		self.endWhenIdle(self.asks)
	}
}

// Ends the program after a while with nothing to do, unless it was asked more than asks by then.
func (self *programTunings) endWhenIdle(asks int) {
	self.args.Clock.AfterFunc(self.args.IdleTimeout, func() {
		self.turn <- struct{}{}
		defer func() { <-self.turn }()
		peer, _ := self.current()
		self.stateLock.Lock()
		asked := 0 < self.open || self.asks != asks
		self.stateLock.Unlock()
		if peer == nil || asked {
			return
		}
		idle := false
		if err := peer.ask(peer.ctx, programIdle, nil, &idle); err == nil && !idle {
			// a tuning runs, or waits for its plan
			self.endWhenIdle(asks)
			return
		}
		self.end(peer)
	})
}

// See tunings.
func (self *programTunings) answer(ctx context.Context, method string, params *Params, done <-chan struct{}) (any, error) {
	var answer any
	switch method {
	case MethodStatus:
		return self.status(ctx, params, done)
	case MethodEstimate:
		answer = &EstimateView{}
	case MethodStart, MethodStop, MethodGo:
		answer = &View{}
	case MethodRow:
		answer = &RowView{}
	case MethodFile:
		answer = &FileView{}
	case methodSent, MethodForget:
	default:
		return nil, errParams
	}
	peer, _, used, err := self.use(ctx)
	if err != nil {
		return nil, err
	}
	defer used()
	if err := peer.ask(ctx, method, params, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// The tunings as the program has them. While there are none, no program is loaded to say so.
func (self *programTunings) status(ctx context.Context, params *Params, done <-chan struct{}) (*StatusView, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-self.ctx.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	for waited := false; ; waited = true {
		peer, started := self.current()
		if peer != nil {
			break
		}
		ids, err := listLedgers(self.args.Store)
		if err != nil {
			return nil, err
		}
		if 0 < len(ids) {
			break
		}
		if params.Id != "" {
			return nil, ErrUnknown
		}
		if waited || params.After == nil || *params.After != 0 || self.args.WatchWait <= 0 {
			return &StatusView{Tunings: []*View{}, Summaries: map[string]string{}}, nil
		}
		timeout := make(chan struct{})
		stop := self.args.Clock.AfterFunc(self.args.WatchWait, func() { close(timeout) })
		select {
		case <-started:
		case <-timeout:
		case <-ctx.Done():
		}
		stop()
	}
	peer, generation, used, err := self.use(ctx)
	if err != nil {
		return nil, err
	}
	defer used()
	asked := *params
	if after := params.After; after != nil {
		asked.After = nil
		if own := *after & (1<<programRevisionBits - 1); *after>>programRevisionBits == generation {
			asked.After = &own
		}
	}
	view := &StatusView{}
	if err := peer.ask(ctx, MethodStatus, &asked, view); err != nil {
		return nil, err
	}
	view.Revision |= generation << programRevisionBits
	return view, nil
}

// See Tuner.Cancel.
func (self *programTunings) Cancel() {
	self.cancel()
	go self.Close()
}

// See Tuner.Close.
func (self *programTunings) Close() {
	self.cancel()
	self.turn <- struct{}{}
	defer func() { <-self.turn }()
	peer, _ := self.current()
	if peer == nil {
		return
	}
	stop := self.args.Clock.AfterFunc(programStopTimeout, peer.port.Close)
	defer stop()
	_ = peer.ask(peer.ctx, programStop, nil, nil)
	self.end(peer)
}

// Not told of these: a page goes on while nobody looks, as an app on a computer does.
func (self *programTunings) Leave() {}

// See Leave.
func (self *programTunings) Return() {}

// Answers the program.
func (self *programTunings) serve(ctx context.Context, peer *programPeer, call string, body json.RawMessage) (any, error) {
	switch call {
	case programSubject, programListed:
		name, err := programArgs[string](body)
		if err != nil {
			return nil, err
		}
		if call == programListed {
			return self.args.Models.HarnessListedModel(ctx, *name)
		}
		return self.args.Models.Subject(ctx, *name)
	case programTrial:
		args, err := programArgs[programTrialArgs](body)
		if err != nil {
			return nil, err
		}
		return self.trial(ctx, peer, args)
	case programList, programRead, programWrite, programRemove:
		file, err := programArgs[programFile](body)
		if err != nil {
			return nil, err
		}
		return programStoreCall(self.args.Store, call, file)
	}
	return nil, errParams
}

// Plays one run here. Each of its calls waits for the program, which holds the limit.
func (self *programTunings) trial(ctx context.Context, peer *programPeer, args *programTrialArgs) (*programTrialResult, error) {
	result, err := self.args.Models.RunHarnessTrial(ctx, &sidecar.HarnessTrialArgs{Model: args.Model, Settings: args.Settings, Prompt: args.Prompt, Files: args.Files,
		Parent: programFolder, ByteCount: args.ByteCount, MaxTurnCount: args.MaxTurnCount, Timeout: args.Timeout,
		Admit: func(callCtx context.Context, worst uint64) (func(usage *sidecar.InferUsage), error) {
			admission := uint64(0)
			if err := peer.ask(callCtx, programAdmit, &programAdmitArgs{Trial: args.Trial, WorstNanoUsd: worst}, &admission); err != nil {
				return nil, err
			}
			return func(usage *sidecar.InferUsage) {
				// where the program is gone, its ledger has the call at its most
				_ = peer.ask(context.WithoutCancel(callCtx), programSettle, &programSettleArgs{Admission: admission, Usage: usage}, nil)
			}, nil
		}})
	if err != nil {
		return nil, err
	}
	return &programTrialResult{End: result.End, Files: result.Files, Turns: result.Turns, Elapsed: result.Elapsed, Usage: result.Usage, Failure: newProgramFailure(result.Failure)}, nil
}

// The files a ledger has (ledger.go), and what names one of them, a tuning's runs or all.
var (
	programFileName = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[0-9a-f-]{36}/(record|runs/[0-9]{6})\.json$`)
	})
	programFilePrefix = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^([0-9a-f-]{36}/(runs/)?)?$`)
	})
)

// One call on the tunings' files.
func programStoreCall(store sidecar.SidecarStore, call string, file *programFile) (any, error) {
	if call == programList {
		if !programFilePrefix().MatchString(file.Name) {
			return nil, errParams
		}
		entries, err := store.List(file.Name)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name)
		}
		return names, nil
	}
	if !programFileName().MatchString(file.Name) {
		return nil, errParams
	}
	switch call {
	case programRead:
		reader, err := store.Open(file.Name)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(reader)
	case programWrite:
		writer, err := store.Create(file.Name)
		if err != nil {
			return nil, err
		}
		defer writer.Close()
		if _, err := writer.Write(file.Data); err != nil {
			return nil, err
		}
		return nil, writer.Commit()
	}
	return nil, store.Remove(file.Name)
}
