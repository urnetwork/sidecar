//go:build !ios_extension && !sidecar_http

// Helping work on a person's own device (DESIGN-COMPUTE §35.18, §35.19).
// While an agent waits for its model, a thread at the lowest priority reads
// the agent's own workspace ahead, so its next search finds the files in
// memory. It reads and nothing else: no bytes leave it, it writes nothing,
// holds no key, makes no call, and runs only where there is room now.
package sidecar

import (
	"context"
	"io"
	"path"
	"runtime"
	"slices"
	"sync"
)

// How far an agent's helper has read. The tree is read once.
type harnessReadAhead struct {
	stateLock sync.Mutex
	started   bool
	// The folders and files still to visit, the next one last.
	pending []harnessReadAheadPath
}

// A path beneath the workspace, as its folder listed it.
type harnessReadAheadPath struct {
	name   string
	folder bool
}

// Whether nothing is left to read.
func (self *harnessReadAhead) over() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.started && len(self.pending) == 0
}

// The next path, the workspace itself first.
func (self *harnessReadAhead) next() (harnessReadAheadPath, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.started {
		self.started = true
		return harnessReadAheadPath{name: ".", folder: true}, true
	}
	if len(self.pending) == 0 {
		return harnessReadAheadPath{}, false
	}
	last := len(self.pending) - 1
	found := self.pending[last]
	self.pending = self.pending[:last]
	return found, true
}

// Queues what a folder lists, to be visited in the folder's own order.
func (self *harnessReadAhead) list(paths []harnessReadAheadPath) {
	slices.Reverse(paths)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pending = append(self.pending, paths...)
}

// Reads on from where the last helper stopped, within the settings' entries
// and bytes, and answers how much it read. Links, devices and git's own
// folders are left alone, and allowed is asked before every block.
func (self *harnessReadAhead) read(workspace *harnessWorkspace, settings HarnessHostSettings, allowed func() bool) int64 {
	block := make([]byte, settings.PrefetchBlockBytes)
	defer clear(block)
	total := int64(0)
	for range settings.PrefetchEntries {
		if settings.PrefetchBytes <= total || !allowed() {
			break
		}
		found, ok := self.next()
		if !ok {
			break
		}
		if !found.folder {
			total += harnessReadBlocks(workspace, found.name, settings.PrefetchBytes-total, block, allowed)
			continue
		}
		entries, _, err := workspace.ReadDir(found.name)
		if err != nil {
			continue
		}
		var paths []harnessReadAheadPath
		for _, entry := range entries[:min(len(entries), settings.PrefetchEntries)] {
			if entry.IsDir() || entry.Type().IsRegular() {
				paths = append(paths, harnessReadAheadPath{name: path.Join(found.name, entry.Name()), folder: entry.IsDir()})
			}
		}
		self.list(paths)
	}
	return total
}

// Reads one file through block, at most limit of it.
func harnessReadBlocks(workspace *harnessWorkspace, name string, limit int64, block []byte, allowed func() bool) int64 {
	file, _, err := workspace.Open(name)
	if err != nil {
		return 0
	}
	defer file.Close()
	total := int64(0)
	for total < limit && allowed() {
		n, err := io.LimitReader(file, limit-total).Read(block)
		total += int64(n)
		if err != nil {
			break
		}
	}
	return total
}

// The person's device this Harness runs on. An enclave warms its build
// cache instead, and a phone runs only what its app is in front for.
func (self *harnessAgent) helpedDevice() bool {
	pool := self.harness.hostPool()
	if pool == nil || runtime.GOOS == "js" {
		return false
	}
	for _, source := range pool.sourceSnapshot() {
		if source.Local {
			return !source.Enclave && !source.Phone
		}
	}
	return false
}

// Whether the agent holds a tool that reads the files a helper would.
func (self *harnessAgent) readsFiles() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.toolSet != nil && slices.ContainsFunc([]string{"read", "grep", "find", HarnessToolRg}, func(name string) bool {
		_, _, held := self.toolSet.tool(name)
		return held
	})
}

// Whether a helper has something to do here now.
func (self *harnessAgent) helps(ctx context.Context) bool {
	if self.workspace == nil || self.workspace.inContainer() || !self.helpedDevice() || !self.readsFiles() || self.readAhead.over() {
		return false
	}
	settings := self.harness.hostPool().settings
	return settings.PrefetchBytes > 0 && settings.PrefetchEntries > 0 && self.canPrefetch(ctx)
}

// Reads ahead once where the device has room for helping work now, and
// answers how much. It takes no room from other work, stops at serious heat
// (§35.19) and never waits.
func (self *harnessAgent) help(ctx context.Context) int64 {
	settings := self.harness.hostPool().settings
	lease, err := self.localLease(ctx, harnessHostWork{kind: "read ahead", rank: harnessHostHelp, short: true, restartable: true, bounded: true, optional: true,
		threads: 1, bandwidth: settings.PrefetchBytes, readAhead: settings.PrefetchBytes})
	if err != nil || lease == nil {
		return 0
	}
	defer lease.completed(false)
	return self.readAhead.read(self.workspace, settings, func() bool {
		return self.canPrefetch(lease.ctx) && lease.host.source.Allowed(lease.ctx)
	})
}

// Runs one helper beside a call to a model elsewhere, and answers what
// stops and joins it. The turn goes on only once it has stopped, so what is
// left of its read then runs at the turn's own priority.
func (self *harnessAgent) helpWhileWaiting(ctx context.Context) func() {
	if !self.helps(ctx) {
		return func() {}
	}
	help, cancel := context.WithCancel(ctx)
	thread := &harnessPriorityLift{}
	var worker sync.WaitGroup
	worker.Go(func() {
		thread.run(harnessBackground, func() { self.help(help) })
	})
	return func() {
		cancel()
		thread.lift()
		worker.Wait()
	}
}
