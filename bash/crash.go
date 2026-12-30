package bash

import (
	"context"
	"fmt"
	"path"
	"runtime"
	"strings"
	"sync/atomic"
)

// What a script ends with where ur bash itself fails at it, by a fault of ours and not of the script's. Such a fault is
// a panic, which would end the whole program that runs the script, the harness or the daemon among them. It ends the
// script alone: everything here that runs for one does so inside Guard. In the goroutines of a pipe or a background job,
// where a caller can't catch what fails, the interpreter itself gives it to caught (interp.WithPanicHandler).
type CrashError struct {
	// What failed and where, for a log: the kind of the panic and the functions and lines that led to it. It has nothing
	// of the script, its words or its files.
	Report string
}

func (*CrashError) Error() string {
	return "the script ended here by a fault in ur bash itself, not in the script. What it did before stands"
}

// How many functions a report names.
const crashFrameCount = 48

func newCrashError(value any) *CrashError {
	report := &strings.Builder{}
	fmt.Fprintf(report, "%T", value)
	if fault, ok := value.(runtime.Error); ok {
		// Go's own words, which name types and numbers. Any other text may have some of the script in it
		fmt.Fprintf(report, ": %s", fault)
	}
	// without Callers, this function, caught and the one that recovered
	callers := make([]uintptr, crashFrameCount)
	frames := runtime.CallersFrames(callers[:runtime.Callers(4, callers)])
	for more := true; more; {
		var frame runtime.Frame
		if frame, more = frames.Next(); frame.Function != "" {
			fmt.Fprintf(report, "\n\t%s %s:%d", frame.Function, path.Base(frame.File), frame.Line)
		}
	}
	return &CrashError{Report: report.String()}
}

// The first crash of a run, which ends all of it.
type runCrash struct {
	first atomic.Pointer[CrashError]
	stop  context.CancelCauseFunc
}

type runCrashKey struct{}

// Makes the crash of a panic that was recovered, and ends the run of ctx with it.
func caught(ctx context.Context, value any) *CrashError {
	crash := newCrashError(value)
	if run, ok := ctx.Value(runCrashKey{}).(*runCrash); ok && run.first.CompareAndSwap(nil, crash) {
		run.stop(crash)
	}
	return crash
}

// Runs a part of a script's work. Where it panics, the script of ctx ends, and the answer is a *CrashError.
func Guard(ctx context.Context, work func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			err = caught(ctx, value)
		}
	}()
	return work()
}

func guarded[T any](ctx context.Context, work func() (T, error)) (T, error) {
	var made, none T
	if err := Guard(ctx, func() (err error) {
		made, err = work()
		return err
	}); err != nil {
		if _, ok := err.(*CrashError); ok {
			return none, err
		}
		return made, err
	}
	return made, nil
}
