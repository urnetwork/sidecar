// sidecar's own file, which upstream doesn't have. See ../URNETWORK.md

package interp

import (
	"context"
)

type panicHandlerKey struct{}

// WithPanicHandler returns a context for [Runner.Run] under which a panic in a goroutine that the interpreter starts for a
// part of the script, in a pipe, in the background or for <( ) and >( ), is given to caught. Its error then ends the script.
// caught is called while the goroutine's stack still stands. No recover of a caller's own reaches such a panic, and without
// a handler it ends the whole program, as upstream's does.
func WithPanicHandler(ctx context.Context, caught func(value any) error) context.Context {
	return context.WithValue(ctx, panicHandlerKey{}, caught)
}

// Runs work, which is all that a goroutine does of the script. What the goroutine does after it goes on after a panic too,
// so that nobody waits for it forever.
func (r *Runner) guarded(ctx context.Context, work func()) {
	n := len(r.holds)
	defer func() {
		value := recover()
		if value == nil {
			return
		}
		caught, ok := ctx.Value(panicHandlerKey{}).(func(value any) error)
		if !ok {
			panic(value)
		}
		err := caught(value)
		// an end of a pipe among them, whose other end is read until it closes
		r.releaseHolds(n)
		r.exit.fatal(err)
	}()
	work()
}
