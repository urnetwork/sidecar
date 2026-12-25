//go:build !ios_extension && !sidecar_http

// A request's client trace (httptrace) ends at the request. A refresh token's presentation, a service call and a push over
// git each ask their trace whether a connection was ever there to carry them, which decides whether a token is spent and
// whether a write may be tried again. http.Transport dials on the request's own context, so a request the dial makes on the
// way, as the write of a chosen exit to evs before its first use, would show the trace its own connection, and a request
// that never left would read as one that may have. A dial therefore does its own work under withoutClientTrace.

package sidecar

import (
	"context"
	"net/http/httptrace"
)

// ctx without the client trace it carries, if any: its other values, its deadline and its end are ctx's. A trace set under
// it works as usual.
func withoutClientTrace(ctx context.Context) context.Context {
	if httptrace.ContextClientTrace(ctx) == nil {
		return ctx
	}
	return &clientTraceHidingContext{Context: ctx}
}

// Hides its parent's client trace by the value's type, since the key is httptrace's own.
type clientTraceHidingContext struct {
	context.Context
}

// See context.Context.
func (self *clientTraceHidingContext) Value(key any) any {
	value := self.Context.Value(key)
	if _, traced := value.(*httptrace.ClientTrace); traced {
		return nil
	}
	return value
}
