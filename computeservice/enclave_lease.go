// A Redis lease elects one broker owner. Postgres fences that owner's writes and provider dispatch
// across lease takeover, including a restart that lost Redis.
package computeservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
)

type enclaveLease struct {
	ref   EnclaveIncarnation
	redis sidecar.Redis
	key   string
	value [sha256.Size]byte
	ttl   time.Duration
	fence int64
}

// Renews only this lease, never the current owner's if it has changed.
func (self *enclaveLease) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	held, err := self.redis.CompareAndSet(ctx, self.key, self.value[:], self.value[:], self.ttl)
	if err != nil || !held {
		return errors.Join(ErrEnclaveLease, err)
	}
	return nil
}

// Takes ownership for an operation. Its provider calls and database work stop on failed renewal.
func (self *EnclaveOrchestrator) own(ctx context.Context, ref EnclaveIncarnation, run func(context.Context, *enclaveLease) (*EnclaveRecord, error)) (*EnclaveRecord, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	lease := &enclaveLease{
		ref: ref, redis: self.redis, key: ComputeEnclaveRedisKey(ref.EnclaveId) + ":lease",
		ttl: self.settings.LeaseLifetime,
	}
	if _, err := rand.Read(lease.value[:]); err != nil {
		return nil, err
	}
	acquired, err := self.redis.SetIfAbsent(ctx, lease.key, lease.value[:], lease.ttl)
	if err != nil || !acquired {
		return nil, errors.Join(ErrEnclaveLease, err)
	}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.LeaseRenewInterval)
		defer cancel()
		// If Redis is unavailable, the key expires on its own.
		_, _ = self.redis.CompareAndDelete(releaseCtx, lease.key, lease.value[:])
	}()
	if err := self.store.claimFence(ctx, lease); err != nil {
		return nil, err
	}

	leaseCtx, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			tick := make(chan struct{})
			stop := self.clock.AfterFunc(self.settings.LeaseRenewInterval, func() { close(tick) })
			select {
			case <-leaseCtx.Done():
				stop()
				return
			case <-tick:
				if err := lease.check(leaseCtx); err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	defer func() {
		cancel(nil)
		<-done
	}()
	record, err := run(leaseCtx, lease)
	return record, errors.Join(err, context.Cause(leaseCtx))
}
