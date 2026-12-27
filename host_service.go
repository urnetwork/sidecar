//go:build !sidecar_http && !ios_extension

// What a hosting process supplies to a server engine, and what the engine gives back (§4.5). Engines
// are the <svc>service child packages. server hosts them, and they never import it, so go-redis,
// minio-go and prometheus stay out of this module, and a host other than URnetwork's could supply
// these same interfaces.
//
// The interfaces and the engine contract are operator-core's (owner decision 251), whose Env is the
// root factory of these services; the host_ files keep Go type aliases of them, and ServiceHost stays
// a struct of those types, so every engine compiles unchanged until the build's review phase moves
// the call sites to the Env (§4.18). Each ServiceHost.<member> names the Env accessor of that name.
//
// Every host_ file carries !sidecar_http, since no engine runs in the extension's Worker (§4.4), and
// so may name connect types, connect.Id included: §20.7 declares Quota in them.
//
// Every interface a ServiceHost holds is safe for concurrent use, and a call that does I/O takes a ctx
// that bounds it. None of those may be called with a state lock held.

package sidecar

import (
	operator "github.com/urnetwork/operator-core"
)

// Built by the hosting process and passed to each engine's constructor. An engine needs only some of
// these, and a host may leave the rest nil.
type ServiceHost struct {
	// jwt to Principal (server/session). Engines call Authenticate, which holds this to its rules.
	Authenticator Authenticator
	// Reserve, commit, release (§20).
	Quota Quota
	// prometheus in server.
	Metrics Metrics
	// Once-keyed jobs (taskworker).
	Tasks Tasks
	// Soft state only: evs and gkm keep only what they rebuild here (owner decision 136).
	Redis Redis
	// The segment bucket and each metadata cluster's bucket, by cluster id (X13).
	Blobs BlobStore
	// How far this process's clock may be from true time (§19.6).
	ClockCheck ClockCheck
	// The view of that clock evs's request paths read, where it is not ClockCheck's: a held store's, whose one process
	// orders every fence and deadline by one clock and so serves a push whatever its clock's state, while ClockCheck
	// still holds its deletions (storage_clock.go). Nil, as every hosted host leaves it, is ClockCheck.
	RequestClockCheck ClockCheck
	// Server to client (X8).
	Push Push
	// jwt and urls for the engine's connect client.
	ServiceClient ServiceClientSource
	// The time this engine reads and waits on (clock.go). Nil is real time; a test gives each host its
	// own view of one fake clock.
	Clock Clock
	// §19.11's gates, reread by the host every 60 s (host_gates.go). Nil answers every gate closed, so a
	// host that forgets them opens nothing.
	Gates ServiceGates
	// What the engines say where they are given no log of their own: a held store's, which takes their warnings and errors
	// (storage_engines.go). Nil says nothing.
	Log Logger
	// §11.13's write budget, one per process (host_budget.go).
	Budget WriteBudget
	// The absolute directory for an engine's own temporary files, "" for the system's. A phone's system has none that an app
	// may write, so a device's store has one in the app's own files (SidecarInstance.temporaryDirectory).
	TemporaryDirectory string
	// §21.7's standing and network_verified, from memory the host fills off the path (host_abuse.go).
	// Nil has loaded no network, so a host that forgets it has every gate that reads it refuse.
	Abuse AbuseGate
}

// The clock check a request path reads: RequestClockCheck, or ClockCheck when the host set none, which may be nil. Nothing
// that deletes may read it.
func (self *ServiceHost) RequestClock() ClockCheck {
	if self.RequestClockCheck != nil {
		return self.RequestClockCheck
	}
	return self.ClockCheck
}

// The clock a host gave its engines: Clock, or real time when the host set none.
func (self *ServiceHost) ClockOrReal() Clock {
	return clockOrReal(self.Clock)
}

// The gates a host gave its engines: Gates, or every gate closed when the host set none.
func (self *ServiceHost) GatesOrClosed() ServiceGates {
	if self.Gates == nil {
		return ClosedServiceGates{}
	}
	return self.Gates
}

// The abuse gate a host gave its engines: Abuse, or one that has loaded no network when the host set
// none.
func (self *ServiceHost) AbuseOrUnloaded() AbuseGate {
	if self.Abuse == nil {
		return UnloadedAbuseGate{}
	}
	return self.Abuse
}

// What every engine a server/cli/<svc> hosts gives its host, which wraps it with readiness, /status,
// stats and PROXY-unwrapped listeners: operator-core's engine contract. An engine serves through
// HttpEngine, StreamEngine or both, and one that listens on nothing, as smtpedge, is an Engine alone, so
// each engine package says what it is, as var _ sidecar.HttpEngine = (*EvsEngine)(nil).
type Engine = operator.Engine

// An engine served over HTTP.
type HttpEngine = operator.HttpEngine

// An engine that serves raw connections, as tlsedge and mxedge do.
type StreamEngine = operator.StreamEngine
