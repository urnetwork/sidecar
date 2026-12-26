//go:build !sidecar_http && !js

package sidecar

import (
	"context"
	"sync"
)

// The writer's gkm client with EnsureWritable answering ensureErr while it is set, counted. Safe for concurrent use.
type evsTestEnsureRefusedGkm struct {
	GkmClient

	stateLock   sync.Mutex
	ensureErr   error
	ensureCount int
}

func (self *evsTestEnsureRefusedGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ensureCount += 1
		return self.ensureErr
	}()
	if err != nil {
		return nil, err
	}
	return self.GkmClient.EnsureWritable(ctx, repoId)
}

func (self *evsTestEnsureRefusedGkm) set(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ensureErr = err
}

func (self *evsTestEnsureRefusedGkm) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ensureCount
}
