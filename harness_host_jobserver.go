//go:build !ios_extension && !sidecar_http

// One GNU make jobserver per local enclave host. A shell holds its
// implicit token until all descendants have exited. A device never
// receives a shell, a FIFO or a command through this path.
package sidecar

import (
	"context"
	"errors"
	"os"
	"sync"
)

// The authenticated container exposes a duplicate handle, never the
// daemon's own root. A test provider can supply the equivalent interface.
type harnessJobRoot interface {
	RootHandle() (*os.File, error)
}

// A nonblocking protocol endpoint. Paths are always container-local.
type harnessJobPipe interface {
	take() (bool, error)
	give() error
	path() string
	close() error
}

// A command holds one implicit token. Child builds take and return
// further tokens through the same pipe without talking to the daemon.
type harnessJobTokens struct {
	stateLock sync.Mutex
	pipe      harnessJobPipe
	// The tokens the pipe was opened with.
	cores  int
	held   int
	closed bool
}

// First initialize the protocol on the already authorized local enclave.
// Once opened it stays bound to that host, never to a command argument.
func (self *harnessJobTokens) acquire(root harnessJobRoot, cores int) (string, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return "", false, errors.New("jobserver closed")
	}
	if self.pipe == nil {
		pipe, err := newHarnessJobPipe(root, cores)
		if err != nil {
			return "", false, err
		}
		self.pipe, self.cores = pipe, cores
	}
	if self.held >= cores {
		return "", false, nil
	}
	ok, err := self.pipe.take()
	if err != nil || !ok {
		return "", false, err
	}
	self.held++
	return self.pipe.path(), true, nil
}

// The last shell returns its token before the container can be closed.
func (self *harnessJobTokens) release() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.held == 0 || self.pipe == nil {
		return errors.New("no jobserver token")
	}
	self.held--
	if self.closed && self.held == 0 {
		return self.pipe.close()
	}
	if err := self.pipe.give(); err != nil || self.held > 0 {
		return err
	}
	return self.refillWithLock()
}

// A build that was killed can't return what it borrowed. While no shell
// runs, every token belongs in the pipe, so put exactly that many back.
func (self *harnessJobTokens) refillWithLock() error {
	for {
		ok, err := self.pipe.take()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
	}
	for range self.cores {
		if err := self.pipe.give(); err != nil {
			return err
		}
	}
	return nil
}

// A closing Harness never starts another build.
func (self *harnessJobTokens) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	if self.held == 0 && self.pipe != nil {
		_ = self.pipe.close()
	}
}

// Non-participating tools get a single worker per held token. GNU make
// and Ninja can borrow from the host-wide jobserver instead.
func harnessBuildEnvironment(path string) []string {
	env := []string{harnessBashHome, AgentMarkEnvironment, "GOMAXPROCS=1", "GOFLAGS=-p=1", "CMAKE_BUILD_PARALLEL_LEVEL=1", "CARGO_BUILD_JOBS=1", "OMP_NUM_THREADS=1"}
	if path != "" {
		env = append(env, "MAKEFLAGS= -j --jobserver-auth=fifo:"+path)
	}
	return env
}

// Wait for protocol tokens on K-97 as well. The next sample wakes a
// command when another tool returned tokens directly through the FIFO.
func (self *HarnessCall) buildEnvironment(ctx context.Context, container HarnessContainer) ([]string, func(), error) {
	noop := func() {}
	if self == nil || self.agent == nil || self.agent.harness.hostPool() == nil {
		return []string{harnessBashHome, AgentMarkEnvironment}, noop, nil
	}
	if self.profile != HarnessProfileEnclave || self.run == nil || container == nil {
		return nil, noop, ErrHarnessToolOutsideProfile
	}
	root, ok := container.(harnessJobRoot)
	if !ok {
		return harnessBuildEnvironment(""), noop, nil
	}
	h := self.agent.harness
	pool := h.hostPool()
	for {
		if err := ctx.Err(); err != nil {
			return nil, noop, err
		}
		pool.stateLock.Lock()
		ready := pool.changed
		cores := 0
		var source HarnessHostSource
		for _, host := range pool.hosts {
			if host.source.Local && host.source.Enclave {
				source = host.source
				cores = host.sample.Logical
				break
			}
		}
		pool.stateLock.Unlock()
		if source.Allowed == nil || !source.Allowed(ctx) {
			if err := ctx.Err(); err != nil {
				// Stopped while it asked, which says nothing about the host. A
				// command that gave its room to the first pass is queued again.
				return nil, noop, err
			}
			return nil, noop, errors.New("enclave host unavailable")
		}
		if cores < 1 {
			// Counters that never answered give no tokens to share.
			return harnessBuildEnvironment(""), noop, nil
		}
		path, acquired, err := h.tokens.acquire(root, cores)
		if err != nil {
			return nil, noop, err
		}
		if acquired {
			return harnessBuildEnvironment(path), func() {
				if err := h.tokens.release(); err != nil {
					h.log.Warningf("[harness] jobserver token was not returned")
				}
				pool.stateLock.Lock()
				pool.changedWithLock()
				pool.stateLock.Unlock()
			}, nil
		}
		wait := &HarnessWait{Row: "K-97", Cause: HarnessWaitHost, Holds: HarnessWaitHoldsCall, RunId: self.run.Id(), AgentId: self.agent.id, CallId: self.toolCallId, On: "host " + source.SidecarId.String() + ": CPU jobserver token"}
		if err := h.Wait(ctx, wait, ready, nil); err != nil {
			return nil, noop, err
		}
	}
}
