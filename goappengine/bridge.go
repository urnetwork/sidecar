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
	"github.com/urnetwork/sidecar/protocol/wire"
)

// One run's side of the pipe (§58.5). Everything but send happens on the run's own goroutine.
type bridge struct {
	ctx      context.Context
	settings *Settings
	request  *sidecar.GoAppEngineRun
	started  time.Time

	// what is open on the pipe, and whether the file holds to its rules
	check *wire.Check
	// what the runtime last said of its next timer, -1 for none
	due int64
	// what the ur_data that runs has to read
	reading []byte
	// why the file ends, where it broke a rule
	failure error
	// tells that an interpreted file computes for long; nil for one that is compiled
	slow func()

	outputByteCount int64

	// signaled when waiting has something
	arrived   chan struct{}
	stateLock sync.Mutex
	// the app's frames that the file doesn't have yet, as they were sent
	waiting [][]byte
	closed  bool
}

func newBridge(ctx context.Context, settings *Settings, run *sidecar.GoAppEngineRun) *bridge {
	return &bridge{ctx: ctx, settings: settings, request: run, started: time.Now(), check: wire.NewCheck(settings.OpenStreamCount), due: -1, arrived: make(chan struct{}, 1)}
}

// After it nothing is kept.
func (self *bridge) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed, self.waiting = true, nil
}

// Puts the modules that the file may import into its runtime.
func (self *bridge) offer(ctx context.Context, host wazero.Runtime, areas []string) error {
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
		Instantiate(ctx)
	if err != nil {
		return err
	}
	_, err = host.NewHostModuleBuilder(pipeModule).
		NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, instance api.Module, stack []uint64) {
		stack[0] = uint64(self.read(instance, uint32(stack[0]), uint32(stack[1])))
	}), placeParams, []api.ValueType{api.ValueTypeI32}).Export("read").
		NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, instance api.Module, stack []uint64) {
		self.write(instance, uint32(stack[0]), uint32(stack[1]))
	}), placeParams, nil).Export("write").
		Instantiate(ctx)
	if err != nil {
		return err
	}
	for _, area := range areas {
		_, err := host.NewHostModuleBuilder(area).
			NewFunctionBuilder().WithGoFunction(api.GoFunc(func(ctx context.Context, stack []uint64) {
			self.open(area, uint32(stack[0]))
		}), []api.ValueType{api.ValueTypeI32}, nil).Export("open").
			Instantiate(ctx)
		if err != nil {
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

func (self *bridge) open(area string, stream uint32) {
	if err := self.check.Opened(stream); err != nil {
		self.fail(err)
	}
	self.request.Pipe.Open(area, stream)
}

func (self *bridge) write(instance api.Module, pointer uint32, byteCount uint32) {
	content, ok := instance.Memory().Read(pointer, byteCount)
	if !ok {
		self.fail(broken("what it writes lies outside of its memory"))
	}
	if err := self.check.FromFile(content); err != nil {
		self.fail(err)
	}
	if self.request.Pipe != nil {
		self.request.Pipe.Write(slices.Clone(content))
	}
}

func (self *bridge) read(instance api.Module, pointer uint32, byteCount uint32) uint32 {
	memory, ok := instance.Memory().Read(pointer, byteCount)
	if !ok {
		self.fail(broken("the place for what it reads lies outside of its memory"))
	}
	count := copy(memory, self.reading)
	self.reading = self.reading[count:]
	return uint32(count)
}

// Takes the app's frames for the file. It never waits; the app sends no more than the file gave room for.
func (self *bridge) send(frames []byte) {
	self.stateLock.Lock()
	if !self.closed && 0 < len(frames) {
		self.waiting = append(self.waiting, slices.Clone(frames))
	}
	self.stateLock.Unlock()
	select {
	case self.arrived <- struct{}{}:
	default:
	}
}

// What the file gets next, nil for nothing.
func (self *bridge) next() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count, byteCount := 0, 0
	for count < len(self.waiting) && (count == 0 || byteCount+len(self.waiting[count]) <= self.settings.TurnByteCount) {
		byteCount += len(self.waiting[count])
		count += 1
	}
	frames := slices.Concat(self.waiting[:count]...)
	clear(self.waiting[:count])
	self.waiting = self.waiting[count:]
	return frames
}

// Runs the instance until it ends: one export at a time, and between them it waits for the app's frames or for its
// timer.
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
		self.check.Waited()
		var due <-chan time.Time
		if 0 <= self.due {
			timer.Reset(time.Duration(self.due))
			due = timer.C
		}
		frames := self.next()
		for len(frames) == 0 {
			// its last streams are over only once it has heard so, which is why this is asked with nothing left to tell it
			if due == nil && self.check.OpenCount() == 0 {
				return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndDeadlock}
			}
			select {
			case <-self.ctx.Done():
				return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndStopped}
			case <-self.arrived:
				frames = self.next()
				continue
			case <-due:
			}
			break
		}
		var err error
		if len(frames) == 0 {
			err = enter("ur_wake")
		} else {
			if err := self.check.FromHost(frames); err != nil {
				// the app's own fault, which no file can make good
				return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndFailed, Message: "the app: " + err.Error()}
			}
			self.reading = frames
			err = enter("ur_data", api.EncodeU32(uint32(len(frames))))
			if err == nil && 0 < len(self.reading) {
				self.failure = broken("it left %d bytes unread", len(self.reading))
				err = self.failure
			}
			self.reading = nil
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
