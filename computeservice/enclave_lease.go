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
	ref EnclaveIncarnation
	*enclaveRedisLease
	fence int64
}

type enclaveRedisLease struct {
	redis sidecar.Redis
	key   string
	value [sha256.Size]byte
	ttl   time.Duration
}

// Renews only this lease, never the current owner's if it has changed.
func (self *enclaveRedisLease) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	held, err := self.redis.CompareAndSet(ctx, self.key, self.value[:], self.value[:], self.ttl)
	if err != nil || !held {
		return errors.Join(ErrEnclaveLease, err)
	}
	return nil
}

// A nil lease with no error means another owner holds the key.
func (self *EnclaveOrchestrator) tryLease(ctx context.Context, enclaveId sidecar.Id) (*enclaveRedisLease, error) {
	lease := &enclaveRedisLease{
		redis: self.redis, key: ComputeEnclaveRedisKey(enclaveId) + ":lease",
		ttl: self.settings.LeaseLifetime,
	}
	if _, err := rand.Read(lease.value[:]); err != nil {
		return nil, err
	}
	acquired, err := self.redis.SetIfAbsent(ctx, lease.key, lease.value[:], lease.ttl)
	if err != nil {
		return nil, errors.Join(ErrEnclaveLease, err)
	}
	if !acquired {
		return nil, nil
	}
	return lease, nil
}

func (self *EnclaveOrchestrator) releaseLease(ctx context.Context, lease *enclaveRedisLease) {
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.LeaseRenewInterval)
	defer cancel()
	// If Redis is unavailable, the key expires on its own.
	_, _ = lease.redis.CompareAndDelete(releaseCtx, lease.key, lease.value[:])
}

func (self *EnclaveOrchestrator) renewLease(ctx context.Context, lease *enclaveRedisLease) (context.Context, func()) {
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
	return leaseCtx, func() {
		cancel(nil)
		<-done
	}
}

// Takes ownership for an operation. Its provider calls and database work stop on failed renewal.
func (self *EnclaveOrchestrator) own(ctx context.Context, ref EnclaveIncarnation, run func(context.Context, *enclaveLease) (*EnclaveRecord, error)) (*EnclaveRecord, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	redisLease, err := self.tryLease(ctx, ref.EnclaveId)
	if err != nil {
		return nil, err
	}
	if redisLease == nil {
		return nil, ErrEnclaveLease
	}
	defer self.releaseLease(ctx, redisLease)
	lease := &enclaveLease{ref: ref, enclaveRedisLease: redisLease}
	if err := self.store.claimFence(ctx, lease); err != nil {
		return nil, err
	}
	leaseCtx, stop := self.renewLease(ctx, redisLease)
	defer stop()
	record, err := run(leaseCtx, lease)
	return record, errors.Join(err, context.Cause(leaseCtx))
}

type enclaveAccountingLease struct {
	ref EnclaveIncarnation
	*enclaveRedisLease
	fence int64
}

// Runs an idempotent accounting operation using the committed window of a retained incarnation.
// The callback can recheck the lease immediately before it calls BAL.
// Lease loss can leave a BAL operation committed, so a retry needs the same operation identity.
func (self *EnclaveOrchestrator) withRetainedAccounting(ctx context.Context, ref EnclaveIncarnation, run func(context.Context, EnclaveRunWindow, func() error) error) error {
	if !ref.valid() || run == nil {
		return ErrEnclaveInvalid
	}
	if _, err := self.retention.readRetainedFence(ctx, ref); err != nil {
		return err
	}
	redisLease, err := self.tryLease(ctx, ref.EnclaveId)
	if err != nil {
		return err
	}
	if redisLease == nil {
		return ErrEnclaveLease
	}
	defer self.releaseLease(ctx, redisLease)
	lease := &enclaveAccountingLease{ref: ref, enclaveRedisLease: redisLease}
	window, err := self.retention.claimAccountingFence(ctx, lease)
	if err != nil {
		return err
	}
	leaseCtx, stop := self.renewLease(ctx, redisLease)
	defer stop()
	check := func() error { return self.checkAccountingLease(leaseCtx, lease) }
	if err := check(); err != nil {
		return errors.Join(err, context.Cause(leaseCtx))
	}
	err = run(leaseCtx, window, check)
	return errors.Join(err, check(), context.Cause(leaseCtx))
}

func (self *EnclaveOrchestrator) checkAccountingLease(ctx context.Context, lease *enclaveAccountingLease) error {
	fence, err := self.retention.readRetainedFence(ctx, lease.ref)
	if err != nil || fence <= 0 || fence != lease.fence {
		return errors.Join(ErrEnclaveLease, err)
	}
	return lease.check(ctx)
}
