// SearchSigner.Watch, compute_search_watch (DESIGN-COMPUTE §21.5's The payer key, §14.5, §14.7, D-SRCH-12;
// SRCH-M13-04): one pass over each block at Base's latest head, on every source apart, which CSRV-M13-01's runner runs
// every WatchInterval. It reads USDC's AuthorizationUsed and Transfer logs naming the payer, at most
// WatchBlockBatchMaxCount blocks a pass and WatchLogsBlockRangeMaxCount a call, and stops signing and refills, paging
// at once, at the first USDC transfer from the payer that settles no authorization the signer issued to its payee and
// value, or the first used nonce the signer did not issue: the judgment compute_search_settle makes at finality
// (settle.go), made here at the head, minutes sooner. A stop a source shows is taken whatever the other shows, since
// stopping fails closed.
//
// The watcher counts nothing and moves no cursor of settlement's, so a reorg of the unsafe head moves nothing the
// cursor counted: a block it replaces was read for stops alone, and finality reads its replacement again. Its
// position on each source is in memory, starting at settlement's cursor, so a restart reads the unfinalized blocks
// again, and a source whose head goes back reads on once it passes the position again.

package searchsigner

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// What one pass did.
type SearchWatchResult struct {
	// Blocks read, summed over the sources.
	BlockCount int
	// Whether the pass raised a stop.
	Stopped bool
}

// The watcher's position on each source, by its name.
type searchSignerWatchPositions struct {
	stateLock sync.Mutex
	positions map[string]uint64
}

// The last block read on source, false where none was read yet.
func (self *searchSignerWatchPositions) get(source string) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	position, ok := self.positions[source]
	return position, ok
}

// Sets the last block read on source.
func (self *searchSignerWatchPositions) set(source string, position uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.positions == nil {
		self.positions = map[string]uint64{}
	}
	self.positions[source] = position
}

// One pass (see the file header). Each source is read whatever another answered; the first source's error is the
// pass's, after every source was read.
func (self *SearchSigner) Watch(ctx context.Context) (*SearchWatchResult, error) {
	result := &SearchWatchResult{}
	line := self.settleLine()
	if line == nil {
		return result, nil
	}
	if len(self.base.sources) == 0 {
		return nil, ErrSearchBaseSources
	}
	var firstErr error
	for _, source := range self.base.sources {
		if err := self.watchSource(ctx, source, line.Asset, result); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return result, firstErr
}

// Reads source's latest blocks past its position, raising the first stop they show.
func (self *SearchSigner) watchSource(ctx context.Context, source SearchBaseSource, asset sidecar.WebSearchAddress, result *SearchWatchResult) error {
	latest, err := source.Block(ctx, SearchBaseBlockRef{Tag: SearchBaseTagLatest})
	if err != nil {
		return err
	}
	position, ok := self.watch.get(source.Name())
	if !ok {
		cursor, err := self.store.position(ctx, searchSignerCursorFinalized)
		if err != nil {
			return err
		}
		switch {
		case cursor != nil:
			position = cursor.blockNumber
		case 0 < latest.Number:
			position = latest.Number - 1
		}
	}
	if latest.Number <= position {
		return nil
	}
	end := min(latest.Number, position+uint64(self.settings.WatchBlockBatchMaxCount))
	for from := position + 1; from <= end; {
		to := min(end, from+uint64(self.settings.WatchLogsBlockRangeMaxCount)-1)
		filter := self.payerFilter(asset)
		filter.FromBlock, filter.ToBlock = from, to
		logs, err := source.Logs(ctx, filter)
		if err != nil {
			return err
		}
		transactions, err := searchSignerPayerTransactions(logs, self.payerAddress)
		if err != nil {
			return err
		}
		judgment, err := self.judge(ctx, transactions)
		if err != nil {
			return err
		}
		if judgment.stop != searchSignerStopNone {
			// where it was found: the range's last block, its hash and time as this source answers them
			block, err := source.Block(ctx, SearchBaseBlockRef{Number: to})
			if err != nil && !errors.Is(err, ErrSearchBaseNoBlock) {
				return err
			}
			stop := &searchSignerPosition{blockNumber: to, blockTime: self.clock.Now().UTC()}
			if block != nil {
				stop.blockHash, stop.blockTime = block.Hash, time.Unix(block.TimeS, 0).UTC()
			}
			self.raiseStop(ctx, judgment.stop, stop)
			result.Stopped = true
		}
		result.BlockCount += int(to - from + 1)
		self.watch.set(source.Name(), to)
		from = to + 1
	}
	return nil
}
