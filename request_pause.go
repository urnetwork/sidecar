// What a wait inside a request asks of the request's own bound, on every leg: a request that somebody bounds, as the
// daemon does a call at its socket (daemon_request_bound.go) and its caller the same call (request_timeout.go), carries
// here what stands that bound still, so that a wait with an end of its own, as for a held base
// (ConfigWriterSettings.HeldBaseWait), is not answered as a request that hung.

package sidecar

import "context"

// The context key of what stands a request's bound still.
type requestPauseKey struct{}

// ctx, whose request's bound pause stands still until the function it answers is called.
func withRequestPause(ctx context.Context, pause func() func()) context.Context {
	return context.WithValue(ctx, requestPauseKey{}, pause)
}

// Stands the bound of the request ctx carries still until the returned function is called. A context with no bounded
// request has nothing to stop.
func pauseRequest(ctx context.Context) func() {
	if pause, ok := ctx.Value(requestPauseKey{}).(func() func()); ok && pause != nil {
		return pause()
	}
	return func() {}
}
