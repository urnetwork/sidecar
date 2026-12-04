package evsservice

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// Bounds local deferred work while client writes are in flight.
type LocalWriteOrderSettings struct {
	P2Wait           time.Duration
	CopyOpsPerSecond int
}

// A holder's wait for active foreground writes and its path-epoch copy rate.
func DefaultLocalWriteOrderSettings() *LocalWriteOrderSettings {
	return &LocalWriteOrderSettings{
		P2Wait:           5 * time.Second,
		CopyOpsPerSecond: DefaultWriteBudgetSettings().CopyOpsPerSecond,
	}
}

// Orders writes on one holder. P0 and P1 enter immediately. Background writes wait for foreground writes to drain.
type LocalWriteOrder struct {
	clock    sidecar.Clock
	settings LocalWriteOrderSettings
	p1Count  *sidecar.MonitorValue[int]
}

var _ sidecar.WriteBudget = (*LocalWriteOrder)(nil)

// Builds the write order shared by a local store's engines and jobs.
func NewLocalWriteOrder(clock sidecar.Clock, settings *LocalWriteOrderSettings) (*LocalWriteOrder, error) {
	if settings == nil {
		settings = DefaultLocalWriteOrderSettings()
	}
	if settings.P2Wait <= 0 || settings.CopyOpsPerSecond <= 0 {
		return nil, errors.New("evs local write order needs a positive P2 wait and copy rate")
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return &LocalWriteOrder{clock: clock, settings: *settings, p1Count: sidecar.NewMonitorValue(0)}, nil
}

// Marks a safety write eligible to proceed.
func (self *LocalWriteOrder) IssueP0(ctx context.Context, clusterId string, kind sidecar.WriteP0Kind, byteCount int64) context.Context {
	return sidecar.WithWriteClass(ctx, sidecar.WriteClassP0)
}

// Admits a foreground write and tracks it until its grant closes.
func (self *LocalWriteOrder) AdmitP1(ctx context.Context, clusterId string, networkId connect.Id, cost sidecar.WriteCost) (sidecar.WriteGrant, error) {
	if err := cost.Validate(); err != nil {
		return nil, err
	}
	if networkId == (connect.Id{}) {
		return nil, ErrWriteBudgetNetwork
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	grant := &localWriteGrant{order: self}
	grant.ctx = context.WithValue(sidecar.WithWriteClass(ctx, sidecar.WriteClassP1), localForegroundGrantKey{}, grant)
	self.p1Count.Update(func(count int) int { return count + 1 })
	return grant, nil
}

// Waits for foreground writes before taking a deferred write.
func (self *LocalWriteOrder) AcquireP2(ctx context.Context, clusterId string, work *sidecar.WriteP2Work) (sidecar.WriteGrant, error) {
	if err := validateWriteP2Work(work); err != nil {
		return nil, err
	}
	waitCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	deadline := self.clock.Now().Add(self.settings.P2Wait)
	stop := self.clock.AfterFunc(self.settings.P2Wait, func() { cancel(context.DeadlineExceeded) })
	defer stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := context.Cause(waitCtx); err != nil {
			return nil, err
		}
		if !self.clock.Now().Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		count, changed := self.p1Count.Get()
		if self.canIssueP2(ctx, work, count) {
			return issueLocalP2(ctx, work)
		}
		select {
		case <-changed:
		case <-waitCtx.Done():
		}
	}
}

// Takes a deferred write if foreground work is idle.
func (self *LocalWriteOrder) TryAcquireP2(ctx context.Context, clusterId string, work *sidecar.WriteP2Work) (sidecar.WriteGrant, bool, error) {
	if err := validateWriteP2Work(work); err != nil {
		return nil, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if !self.canIssueP2(ctx, work, self.p1Count.Value()) {
		return nil, false, nil
	}
	grant, err := issueLocalP2(ctx, work)
	return grant, err == nil, err
}

type localForegroundGrantKey struct{}

// A push uses P2 for the page-out or fold its own commit requires. Count every other foreground write against it.
func (self *LocalWriteOrder) canIssueP2(ctx context.Context, work *sidecar.WriteP2Work, count int) bool {
	if count == 0 {
		return true
	}
	if count != 1 || work.Rank != sidecar.WriteP2RankPageOutFold {
		return false
	}
	grant, _ := ctx.Value(localForegroundGrantKey{}).(*localWriteGrant)
	return grant != nil && grant.order == self && !grant.closed.Load()
}

// Checks the deferred work at admission and gives it its write class.
func issueLocalP2(ctx context.Context, work *sidecar.WriteP2Work) (sidecar.WriteGrant, error) {
	if work.Recheck != nil {
		if err := work.Recheck(ctx); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &localWriteGrant{ctx: sidecar.WithWriteClass(ctx, sidecar.WriteClassP2)}, nil
}

// Local jobs are admitted against foreground activity alone.
func (self *LocalWriteOrder) DeclareP2Backlog(clusterId string, owner string, rank sidecar.WriteP2Rank, funded bool, byteCount int64) {
}

// Returns the holder's configured path-epoch copy rate.
func (self *LocalWriteOrder) CopyOpsPerSecond(clusterId string) int {
	return self.settings.CopyOpsPerSecond
}

// A local write's permission and, for P1, its place in flight.
type localWriteGrant struct {
	ctx    context.Context
	order  *LocalWriteOrder
	closed atomic.Bool
}

func (self *localWriteGrant) Context() context.Context {
	return self.ctx
}

func (self *localWriteGrant) Close() {
	if self.order != nil && self.closed.CompareAndSwap(false, true) {
		self.order.p1Count.Update(func(count int) int { return count - 1 })
	}
}
