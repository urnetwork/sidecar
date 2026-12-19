// Compare each Bittensor payment wallet at a common finalized head with this platform's recorded signatures
// (QD-1774). The watcher cannot sign or clear. An unreadable source alone is not evidence of a payment.
package computeservice

import (
	"context"
	"errors"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/model"
)

// The broker and taskworker emit the same bounded alarm kinds.
const (
	ComputeAlarmChainStopped    = "compute_chain_stopped"
	ComputeAlarmChainUnreadable = "compute_chain_watch_unreadable"
)

// Read all counts from one finalized state. The values correspond to wallets in the given order.
type ComputeChainCounts func(ctx context.Context, wallets [][32]byte) (head int64, counts []uint32, err error)

// Only the public wallet names belong in the reader. Neither a provider service hotkey nor the payer's
// signing authority belongs to this job.
type ComputeChainWatch struct {
	wallets  [][32]byte
	attempts int
	read     ComputeChainCounts
	recorded func(ctx context.Context, wallet [32]byte, head int64) (int64, error)
	stop     computeChainStopControl
	page     func(kind string)
}

// The mint coldkey signs mints and cap changes. Each provider's API hotkey signs its own spends.
func NewComputeChainWatch(db operator.Db, config *GammaTreasuryConfig, read ComputeChainCounts, attempts int, page func(kind string)) (*ComputeChainWatch, error) {
	if config == nil || read == nil || attempts <= 0 || page == nil || db == nil {
		return nil, errors.New("wallet watch needs a primary, public accounts, a bounded reader and a page")
	}
	wallets := [][32]byte{}
	if key, ok := config.MintColdkey(); ok {
		wallets = append(wallets, key)
	}
	for _, provider := range config.Providers() {
		if triple := config.Provider(provider).Triple; triple != nil {
			wallets = append(wallets, triple.ApiKeyHotkey)
		}
	}
	return &ComputeChainWatch{wallets: wallets, attempts: attempts, read: read, page: page,
		stop: NewComputeChainStop(db),
		recorded: func(ctx context.Context, wallet [32]byte, head int64) (int64, error) {
			return model.ComputeGammaRecordedCount(ctx, db, wallet, head)
		},
	}, nil
}

// A set is idempotent. A read failure pages and leaves the decision untouched. Keep checking after
// a missing recorded count so an unrelated store failure cannot hide an unexplained payment.
func (self *ComputeChainWatch) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state, err := self.stop.Status(ctx)
	if err != nil {
		self.page(ComputeAlarmChainUnreadable)
		return err
	}
	if state.Revision%2 != 0 {
		self.page(ComputeAlarmChainStopped)
	}
	if len(self.wallets) == 0 {
		return nil
	}
	var counts []uint32
	var head int64
	for range self.attempts {
		head, counts, err = self.read(ctx, self.wallets)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && head >= 0 && len(counts) == len(self.wallets) {
			break
		}
		if err == nil {
			err = errors.New("incomplete finalized wallet counts")
		}
	}
	if err != nil {
		self.page(ComputeAlarmChainUnreadable)
		return err
	}
	var firstErr error
	for i, wallet := range self.wallets {
		recorded, err := self.recorded(ctx, wallet, head)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if recorded != int64(counts[i]) {
			self.page(ComputeAlarmChainStopped)
			_, err = self.stop.Set(ctx, "compute_chain_stop_watch", "unexplained finalized wallet transaction count")
			return err
		}
	}
	if firstErr != nil {
		self.page(ComputeAlarmChainUnreadable)
	}
	return firstErr
}
