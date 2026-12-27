package gkmservice

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The holder's shared authorization state and the network this store serves.
type LocalGkmDeps struct {
	NetworkId   sidecar.Id
	Gate        *sidecar.AclGateCache
	Revocations GkmRevocationReader
	Reconciler  *GkmReconcilerSettings
	// nil is the host's
	Log sidecar.Logger
}

// Gkm and its maintenance reconciler on a holder.
type LocalGkm struct {
	*GkmEngine
	reconciler *GkmReconciler
}

var _ sidecar.HttpEngine = (*LocalGkm)(nil)

// Starts gkm on the cache and write order it shares with evs, and schedules its retention sweep.
func NewLocalGkm(ctx context.Context, host *sidecar.ServiceHost, settings *GkmServiceSettings, deps LocalGkmDeps) (*LocalGkm, error) {
	if host == nil || host.Tasks == nil || host.Redis == nil || deps.Gate == nil || deps.Revocations == nil || deps.NetworkId == (sidecar.Id{}) {
		return nil, errors.New("local gkm needs tasks, soft state, a verified gate cache, state revocations, and one network")
	}
	if deps.Log == nil {
		deps.Log = host.Log
	}
	engine, err := NewGkmEngine(ctx, host, settings, &GkmEngineDeps{
		AuthState:       NewAclGkmAuthState(deps.Gate, deps.Revocations, host.ClockOrReal()),
		Log:             deps.Log,
		migrationWrites: newGkmMigrationWrites(),
	})
	if err != nil {
		return nil, err
	}
	reconcilerSettings := deps.Reconciler
	if reconcilerSettings == nil {
		reconcilerSettings = DefaultGkmReconcilerSettings()
	}
	localSettings := *reconcilerSettings
	localSettings.Service = engine.Settings()
	reconciler, err := NewGkmReconciler(ctx, host, &localSettings, &GkmReconcilerDeps{
		State: NewAclGkmReconcilerState(deps.Gate),
		Log:   deps.Log,
		Networks: func(ctx context.Context, after *sidecar.Id, limit int) ([]sidecar.Id, *sidecar.Id, error) {
			if after != nil || limit <= 0 {
				return nil, nil, nil
			}
			return []sidecar.Id{deps.NetworkId}, nil, nil
		},
	})
	if err != nil {
		engine.Close()
		return nil, err
	}
	self := &LocalGkm{GkmEngine: engine, reconciler: reconciler}
	if err := reconciler.StartSweep(ctx); err != nil {
		self.Close()
		return nil, err
	}
	host.Tasks.Register(GkmReconcilerSweepTaskName, func(ctx context.Context, args []byte) error {
		if reconciler.ctx.Err() != nil {
			return nil
		}
		writes := engine.deps.migrationWrites
		if !writes.enter() {
			return errGkmMigrationWritesFrozen
		}
		defer writes.leave()
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(reconciler.ctx, cancel)
		defer stop()
		return reconciler.RunSweepTask(runCtx, args)
	})
	return self, nil
}

// Quiesces GKM writes and retention until the move captures the source. The caller releases it.
func (self *LocalGkm) FreezeMigrationWrites(ctx context.Context) (func(), error) {
	return self.deps.migrationWrites.freeze(ctx, self.ctx, self.repos.forgetAll)
}

// Closes the engine and withdraws the reconciler's authorization watch.
func (self *LocalGkm) Close() {
	self.GkmEngine.Close()
	self.reconciler.Close()
}
