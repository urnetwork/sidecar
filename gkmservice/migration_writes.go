package gkmservice

import (
	"context"
	"errors"
	"sync"

	"github.com/urnetwork/sidecar"
)

var errGkmMigrationWritesFrozen = errors.New("gkm: local migration is capturing the source")

type gkmMigrationWriteState struct {
	writes int
	holds  int
}

type gkmMigrationWrites struct {
	state *sidecar.MonitorValue[gkmMigrationWriteState]
}

func newGkmMigrationWrites() *gkmMigrationWrites {
	return &gkmMigrationWrites{state: sidecar.NewMonitorValue(gkmMigrationWriteState{})}
}

func (self *gkmMigrationWrites) enter() bool {
	return self.state.Update(func(state gkmMigrationWriteState) gkmMigrationWriteState {
		if state.holds == 0 {
			state.writes += 1
		}
		return state
	})
}

func (self *gkmMigrationWrites) leave() {
	self.state.Update(func(state gkmMigrationWriteState) gkmMigrationWriteState {
		state.writes -= 1
		return state
	})
}

// Refuses new writers before draining the ones already admitted. The repo cache is cleared before writers can
// resume, so they read the persisted MOVING state even on the same process.
func (self *gkmMigrationWrites) freeze(ctx context.Context, holderCtx context.Context, clearRepoStates func()) (func(), error) {
	self.state.Update(func(state gkmMigrationWriteState) gkmMigrationWriteState {
		state.holds += 1
		return state
	})
	release := sync.OnceFunc(func() {
		self.state.Update(func(state gkmMigrationWriteState) gkmMigrationWriteState {
			state.holds -= 1
			return state
		})
	})
	for {
		state, next := self.state.Get()
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		if err := holderCtx.Err(); err != nil {
			release()
			return nil, err
		}
		if state.writes == 0 {
			return sync.OnceFunc(func() {
				clearRepoStates()
				release()
			}), nil
		}
		select {
		case <-next:
		case <-ctx.Done():
		case <-holderCtx.Done():
		}
	}
}
