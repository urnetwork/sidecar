//go:build !ios_extension && !sidecar_http

// DUE-21. While an authorized Go build is running, use otherwise idle
// capacity to ask the kernel for cached build objects. There is no second
// command, billable call, scratch output, model context or workspace key.
package sidecar

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Restrict the hint to the actual build command after the syntax check.
// No argument is ever used as a pathname or executed by this helper.
func harnessGoBuild(argv []string) bool {
	if len(argv) != 3 || argv[0] != harnessBashShellPath || argv[1] != harnessBashShellFlag {
		return false
	}
	fields := strings.Fields(argv[2])
	return len(fields) >= 2 && fields[0] == "go" && (fields[1] == "build" || fields[1] == "test")
}

// Check the live stop boundaries again before each read-ahead request.
func (self *harnessAgent) canPrefetch(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	return reading.Phase == "first pass" || reading.Phase == "later"
}

// Start only after the container has accepted this exact command and
// its durable taint is in force. Teardown is scoped to this invocation.
func (self *HarnessCall) prefetchBuild(ctx context.Context, container HarnessContainer, argv []string) func() {
	noop := func() {}
	root, ok := container.(harnessJobRoot)
	if !ok || runtime.GOOS != "linux" || self.profile != HarnessProfileEnclave || self.planFirst ||
		self.agent == nil || self.agent.profile != HarnessProfileEnclave || self.run == nil || self.agent.run != self.run ||
		self.toolName != harnessToolBash || !harnessGoBuild(argv) || self.agent.harness.hostPool() == nil {
		return noop
	}
	settings := self.agent.harness.hostPool().settings
	if settings.PrefetchEntries <= 0 || settings.PrefetchBytes <= 0 || !self.agent.canPrefetch(ctx) ||
		!slices.Contains(self.run.TaintReasons(), harnessContainerTaint) {
		return noop
	}
	help, cancel := context.WithCancel(ctx)
	var worker sync.WaitGroup
	worker.Go(func() {
		harnessPriorityWorker(harnessBackground, func() {
			work := harnessHostWork{kind: "build cache", rank: harnessHostHelp, short: true, restartable: true,
				threads: 1, bandwidth: settings.PrefetchBytes, readAhead: settings.PrefetchBytes,
				on: HarnessWait{CallId: self.toolCallId}}
			lease, err := self.agent.localLease(help, work)
			if err != nil || lease == nil {
				return
			}
			defer lease.completed(false)
			if !lease.host.source.Enclave {
				return
			}
			allowed := func() bool {
				return self.agent.canPrefetch(lease.ctx) && lease.host.source.Allowed(lease.ctx)
			}
			if allowed() {
				harnessWarmBuildCache(root, settings, byte(lease.request.ordinal), allowed)
			}
		})
	})
	return func() {
		cancel()
		worker.Wait()
	}
}
