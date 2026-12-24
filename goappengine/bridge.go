//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/experimental/sysfs"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"github.com/urnetwork/sidecar"
)

// The code by which the host answers a call that the app never saw: too much is open. The app's own codes are positive.
const codeOverLimit = -1

// An answer on its way to the file.
type bridgeAnswer struct {
	id      uint32
	code    int32
	content []byte
}

// One run's side of the bridge. Everything but answer happens on the run's own goroutine.
type bridge struct {
	ctx      context.Context
	settings *Settings
	request  *sidecar.GoAppEngineRun
	started  time.Time

	// the open calls with their requests' sizes
	idByteCounts  map[uint32]int64
	openByteCount int64
	// refused since the file last waited
	refusedCount int
	// what the runtime last said of its next timer, -1 for none
	due int64
	// the answer that the ur_done that runs may take
	taking *bridgeAnswer
	// why the file ends, where it broke a rule
	failure error
	// tells that an interpreted file computes for long; nil for one that is compiled
	slow func()

	outputByteCount int64

	// signaled when answers has one
	answered  chan struct{}
	stateLock sync.Mutex
	answers   []*bridgeAnswer
	closed    bool
}

func newBridge(ctx context.Context, settings *Settings, run *sidecar.GoAppEngineRun) *bridge {
	return &bridge{ctx: ctx, settings: settings, request: run, started: time.Now(), idByteCounts: map[uint32]int64{}, due: -1, answered: make(chan struct{}, 1)}
}

// After it no answer is kept.
func (self *bridge) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed, self.answers = true, nil
}

// Puts the modules that the file may import into its runtime.
func (self *bridge) offer(ctx context.Context, host wazero.Runtime, modules []string) error {
	wasi := host.NewHostModuleBuilder(wasiModule)
	wasi_snapshot_preview1.NewFunctionExporter().ExportFunctions(wasi)
	for name, paramCount := range socketParamCounts {
		params := slices.Repeat([]api.ValueType{api.ValueTypeI32}, paramCount)
		wasi.NewFunctionBuilder().WithGoFunction(api.GoFunc(func(ctx context.Context, stack []uint64) {
			stack[0] = wasiNotSupported
		}), params, []api.ValueType{api.ValueTypeI32}).Export(name)
	}
	if _, err := wasi.Instantiate(ctx); err != nil {
		return err
	}
	_, err := host.NewHostModuleBuilder(runtimeModule).
		NewFunctionBuilder().WithGoFunction(api.GoFunc(func(ctx context.Context, stack []uint64) {
		self.due = int64(stack[0])
	}), []api.ValueType{api.ValueTypeI64}, nil).Export("idle").
		NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, instance api.Module, stack []uint64) {
		stack[0] = uint64(self.take(instance, uint32(stack[0]), uint32(stack[1]), uint32(stack[2])))
	}), callParams, []api.ValueType{api.ValueTypeI32}).Export("take").
		Instantiate(ctx)
	if err != nil {
		return err
	}
	for _, module := range modules {
		builder := host.NewHostModuleBuilder(module)
		for _, name := range self.request.Modules[module] {
			builder.NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, instance api.Module, stack []uint64) {
				self.call(instance, module, name, uint32(stack[0]), uint32(stack[1]), uint32(stack[2]))
			}), callParams, nil).Export(name)
		}
		if _, err := builder.Instantiate(ctx); err != nil {
			return err
		}
	}
	return nil
}

// What the file gets of the computer: the time, random numbers, its arguments, its files and where it prints.
func (self *bridge) module(files *memoryFiles) wazero.ModuleConfig {
	return wazero.NewModuleConfig().WithName("").WithStartFunctions().
		WithArgs(self.request.Args...).
		WithStdout(&bridgeOutput{bridge: self}).WithStderr(&bridgeOutput{bridge: self, isErr: true}).
		WithRandSource(rand.Reader).
		WithSysWalltime().WithSysNanotime().
		WithNanosleep(self.sleep).
		WithFSConfig(wazero.NewFSConfig().(sysfs.FSConfig).WithSysFSMount(files, "/"))
}

// An ordinary program's sleep, which ends with the run. A Go app's own runtime waits outside of its file.
func (self *bridge) sleep(nanos int64) {
	timer := time.NewTimer(time.Duration(nanos))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-self.ctx.Done():
	}
}

// Ends the file from inside one of its calls, which returns by a panic alone.
func (self *bridge) fail(err error) {
	self.failure = err
	panic(err)
}

func (self *bridge) call(instance api.Module, module string, name string, id uint32, pointer uint32, byteCount uint32) {
	if _, open := self.idByteCounts[id]; id == 0 || open {
		self.fail(broken("call %d is not a new one", id))
	}
	content, ok := instance.Memory().Read(pointer, byteCount)
	if !ok {
		self.fail(broken("a request lies outside of its memory"))
	}
	if self.settings.OpenCallCount <= len(self.idByteCounts) || self.settings.OpenByteCount < self.openByteCount+int64(byteCount) {
		self.refusedCount += 1
		if self.settings.OpenCallCount < self.refusedCount {
			self.fail(broken("it went on calling and never waited for an answer"))
		}
		self.idByteCounts[id] = 0
		self.answer(&bridgeAnswer{id: id, code: codeOverLimit})
		return
	}
	self.idByteCounts[id] = int64(byteCount)
	self.openByteCount += int64(byteCount)
	once := sync.Once{}
	self.request.Call(module, name, slices.Clone(content), func(code int32, response []byte) {
		once.Do(func() { self.answer(&bridgeAnswer{id: id, code: code, content: response}) })
	})
}

func (self *bridge) answer(answer *bridgeAnswer) {
	self.stateLock.Lock()
	if !self.closed {
		self.answers = append(self.answers, answer)
	}
	self.stateLock.Unlock()
	select {
	case self.answered <- struct{}{}:
	default:
	}
}

// The next answer, and whether more wait.
func (self *bridge) nextAnswer() *bridgeAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.answers) == 0 {
		return nil
	}
	answer := self.answers[0]
	self.answers[0] = nil
	self.answers = self.answers[1:]
	return answer
}

func (self *bridge) take(instance api.Module, id uint32, pointer uint32, byteCount uint32) uint32 {
	taking := self.taking
	if taking == nil || taking.id != id {
		return 0
	}
	self.taking = nil
	if memory, ok := instance.Memory().Read(pointer, byteCount); ok {
		return uint32(copy(memory, taking.content))
	}
	self.fail(broken("an answer's place lies outside of its memory"))
	return 0
}

// Runs the instance until it ends: one export at a time, and between them it waits for an answer or for its timer.
func (self *bridge) run(instance api.Module) *sidecar.GoAppEnd {
	enter := func(name string, params ...uint64) error {
		function := instance.ExportedFunction(name)
		if function == nil {
			return broken("it has no %s", name)
		}
		self.due = -1
		if self.slow != nil {
			defer time.AfterFunc(self.settings.SlowTurnTimeout, self.slow).Stop()
		}
		_, err := function.Call(self.ctx, params...)
		if err == nil && self.failure != nil {
			err = self.failure
		}
		return err
	}
	start := []string{"_start"}
	program := instance.ExportedFunction("ur_start") == nil
	if !program {
		start = []string{"_initialize", "ur_start"}
	}
	for _, name := range start {
		if name == "_initialize" && instance.ExportedFunction(name) == nil {
			continue
		}
		if err := enter(name); err != nil {
			return self.ended(err)
		}
	}
	if program {
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndExited}
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		self.refusedCount = 0
		var due <-chan time.Time
		if 0 <= self.due {
			timer.Reset(time.Duration(self.due))
			due = timer.C
		} else if len(self.idByteCounts) == 0 {
			return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndDeadlock}
		}
		answer := self.nextAnswer()
		for answer == nil {
			select {
			case <-self.ctx.Done():
				return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndStopped}
			case <-self.answered:
				answer = self.nextAnswer()
				continue
			case <-due:
			}
			break
		}
		var err error
		if answer == nil {
			err = enter("ur_wake")
		} else {
			self.openByteCount -= self.idByteCounts[answer.id]
			delete(self.idByteCounts, answer.id)
			self.taking = answer
			err = enter("ur_done", api.EncodeU32(answer.id), api.EncodeI32(answer.code), api.EncodeU32(uint32(len(answer.content))))
			self.taking = nil
		}
		if err != nil {
			return self.ended(err)
		}
	}
}

// How the file ended, by what its last call came to.
func (self *bridge) ended(err error) *sidecar.GoAppEnd {
	exit := &sys.ExitError{}
	switch {
	case self.failure != nil:
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndFailed, Message: self.failure.Error()}
	case self.ctx.Err() != nil:
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndStopped}
	case errors.As(err, &exit):
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndExited, ExitCode: int(int32(exit.ExitCode()))}
	}
	return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndFailed, Message: firstLine(err)}
}

// Where a file prints, within what a file may print.
type bridgeOutput struct {
	bridge *bridge
	isErr  bool
}

var _ io.Writer = (*bridgeOutput)(nil)

func (self *bridgeOutput) Write(content []byte) (int, error) {
	bridge := self.bridge
	allowed := bridge.settings.OutputByteCount + int64(time.Since(bridge.started).Seconds()*float64(bridge.settings.OutputSecondByteCount))
	kept := min(int64(len(content)), max(0, allowed-bridge.outputByteCount))
	bridge.outputByteCount += kept
	if bridge.request.Output != nil && 0 < len(content) {
		bridge.request.Output(self.isErr, slices.Clone(content[:kept]), int64(len(content))-kept)
	}
	return len(content), nil
}
