// SearchSigner.Settle, compute_search_settle (DESIGN-COMPUTE §21.5's Billing, Base read twice, Finality and
// attribution and Submitted around the facilitator, §14.5, D-SRCH-11, D-SRCH-12, D-SRCH-13; SRCH-M13-04): one pass of
// the finality cursor, which CSRV-M13-01's runner runs every SettleInterval under its advisory lock.
//
// The cursor, in search_signer_cursor, is the last finalized block every source agrees on by hash, moved one block at
// a time, each block's effect and the cursor's move one transaction conditional on the cursor standing at the block's
// parent, so a block read twice changes nothing. For each block past the cursor up to the highest every source has
// finalized, at most SettleBlockBatchMaxCount a pass:
//
//  1. the block from every source, the same hash, parent and time, its parent the cursor's hash; else signing and
//     settlement pause and page (search_base_disagree), nothing counted, until a pass finds them agreeing
//  2. USDC's AuthorizationUsed and Transfer logs naming the payer, by the block's hash, the same from every source
//  3. each AuthorizationUsed matched by nonce to search_signer_nonce, then to its Transfer in the same transaction,
//     from the payer to the payee the signer signed (where its Redis still holds it) and the value it signed; its
//     transaction's sender read from every source and checked against search_signer_facilitator: settled, or
//     out_of_band with its transaction kept for the broker's sanctions record. One that pays a search engine at an
//     address the policy named when it was signed is settled whoever sent it: that engine settles its own payments
//     from addresses it doesn't publish, and nothing else can be paid by it. A used nonce the signer did not issue,
//     a transfer to another payee or value, or a transfer from the payer that settles no authorization the signer
//     issued, is charged to no one and stops signing and refills until an operator restarts the signer (stop.go)
//  4. every open authorization whose window the block's time has passed is final, lapsed, since FiatToken refuses an
//     authorization at or past its validBefore
//
// Each final authorization is reported by its ticket through the broker's pull (reports.go), which counts it into
// its day. A pass also deletes answered nonces a day past their window and day rows past their seven years.

package searchsigner

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
)

// The kinds urnetwork_compute_signer_final_total counts.
const (
	searchSignerFinalSettled   = "settled"
	searchSignerFinalLapsed    = "lapsed"
	searchSignerFinalOutOfBand = "out_of_band"
)

// What one pass did.
type SearchSettleResult struct {
	// Blocks the cursor moved, and where it stands after.
	BlockCount int
	Cursor     uint64
	// Authorizations the pass made final.
	SettledCount   int
	OutOfBandCount int
	LapsedCount    int
	// Whether the sources disagreed, pausing signing and settlement.
	Paused bool
	// Whether the pass raised a stop.
	Stopped bool
	// Rows the retention deleted.
	PrunedCount int64
}

// A transfer from the payer in one transaction.
type searchSignerTransfer struct {
	to      sidecar.WebSearchAddress
	value   *big.Int
	matched bool
}

// What one transaction's logs show of the payer: the nonces it used and its transfers from the payer.
type searchSignerPayerTransaction struct {
	hash      [32]byte
	nonces    [][]byte
	transfers []*searchSignerTransfer
}

// A log that is neither of USDC's two events in their indexed shapes.
var errSearchSignerLogShape = errors.New("searchsigner: a log not of its event's shape")

// The payer's transactions in logs, in the order they first appear: every AuthorizationUsed whose authorizer is the
// payer and every Transfer from it.
func searchSignerPayerTransactions(logs []*SearchBaseLog, payer sidecar.WebSearchAddress) ([]*searchSignerPayerTransaction, error) {
	transactions := []*searchSignerPayerTransaction{}
	byHash := map[[32]byte]*searchSignerPayerTransaction{}
	transactionOf := func(hash [32]byte) *searchSignerPayerTransaction {
		transaction, ok := byHash[hash]
		if !ok {
			transaction = &searchSignerPayerTransaction{hash: hash}
			byHash[hash] = transaction
			transactions = append(transactions, transaction)
		}
		return transaction
	}
	for _, log := range logs {
		if len(log.Topics) == 0 {
			return nil, errSearchSignerLogShape
		}
		switch log.Topics[0] {
		case searchBaseAuthorizationUsedTopic:
			if len(log.Topics) != 3 || len(log.Data) != 0 {
				return nil, errSearchSignerLogShape
			}
			authorizer, ok := searchBaseTopicAddress(log.Topics[1])
			if !ok {
				return nil, errSearchSignerLogShape
			}
			if authorizer != payer {
				continue
			}
			nonce := log.Topics[2]
			transaction := transactionOf(log.TransactionHash)
			transaction.nonces = append(transaction.nonces, bytes.Clone(nonce[:]))
		case searchBaseTransferTopic:
			if len(log.Topics) != 3 || len(log.Data) != 32 {
				return nil, errSearchSignerLogShape
			}
			from, okFrom := searchBaseTopicAddress(log.Topics[1])
			to, okTo := searchBaseTopicAddress(log.Topics[2])
			if !okFrom || !okTo {
				return nil, errSearchSignerLogShape
			}
			if from != payer {
				continue
			}
			transaction := transactionOf(log.TransactionHash)
			transaction.transfers = append(transaction.transfers, &searchSignerTransfer{to: to, value: new(big.Int).SetBytes(log.Data)})
		default:
			return nil, errSearchSignerLogShape
		}
	}
	return transactions, nil
}

// The filter for the payer's logs of USDC: AuthorizationUsed or Transfer, its first indexed argument the payer.
func (self *SearchSigner) payerFilter(asset sidecar.WebSearchAddress) *SearchBaseLogFilter {
	return &SearchBaseLogFilter{
		Address: asset,
		Topics: [][][32]byte{
			{searchBaseAuthorizationUsedTopic, searchBaseTransferTopic},
			{searchBaseAddressTopic(self.payerAddress)},
		},
	}
}

// One authorization a transaction used, as the signer judges it.
type searchSignerJudged struct {
	nonce []byte
	row   *searchSignerNonce
	// the record its Redis holds, nil where lost
	record *searchSignerTicketRecord
}

// The judgment of a block's or a range's payer transactions: what they used of the signer's own, and the first stop
// they raise, none where none.
type searchSignerJudgment struct {
	used []*searchSignerJudged
	stop searchSignerStopReason
}

// Judges transactions against what the signer issued (see the file header's step 3): each used nonce issued, each
// matched to a transfer to its payee and value, and no transfer from the payer left unmatched.
func (self *SearchSigner) judge(ctx context.Context, transactions []*searchSignerPayerTransaction) (*searchSignerJudgment, error) {
	judgment := &searchSignerJudgment{}
	raise := func(reason searchSignerStopReason) {
		if judgment.stop == searchSignerStopNone {
			judgment.stop = reason
		}
	}
	for _, transaction := range transactions {
		for _, nonce := range transaction.nonces {
			row, err := self.store.nonce(ctx, nonce)
			if err != nil {
				return nil, err
			}
			if row == nil {
				raise(searchSignerStopUnknownNonce)
				continue
			}
			record, err := self.tickets.byNonce(ctx, nonce)
			if err != nil {
				return nil, err
			}
			value := new(big.Int).SetUint64(row.value)
			index := slices.IndexFunc(transaction.transfers, func(transfer *searchSignerTransfer) bool {
				return !transfer.matched && transfer.value.Cmp(value) == 0 && (record == nil || transfer.to == record.payee)
			})
			if index < 0 {
				// the nonce settled no transfer the signer signed: a key that signed it to another payee or value
				raise(searchSignerStopForeignTransfer)
				continue
			}
			transaction.transfers[index].matched = true
			judgment.used = append(judgment.used, &searchSignerJudged{nonce: nonce, row: row, record: record})
		}
		for _, transfer := range transaction.transfers {
			if !transfer.matched {
				raise(searchSignerStopForeignTransfer)
			}
		}
	}
	return judgment, nil
}

// Records a facilitator's settlement address (§21.5's Submitted around the facilitator), through the operator's command
// (`sidecarctl searchsigner facilitator <env> add <address>`), which a review extends when the facilitator adds one. A
// settlement whose sender is no recorded address is out of band, and with none recorded no search is signed on an engine
// that makes an address for each (sign.go).
func (self *SearchSigner) AddFacilitator(ctx context.Context, address sidecar.WebSearchAddress) error {
	return self.store.addFacilitator(ctx, address, self.clock.Now())
}

// The line settlement reads the asset from: the newest policy's, else the last this signer held, so authorizations in
// flight settle across a policy that drops its search line. nil where it never held one, when nothing was issued.
func (self *SearchSigner) settleLine() *sidecar.WebSearchPolicyLine {
	if line := self.policyLine(); line != nil {
		return line
	}
	self.lineLock.Lock()
	defer self.lineLock.Unlock()
	return self.lastLine
}

// Pauses signing and settlement for a disagreement, paging once as it begins.
func (self *SearchSigner) pause() {
	if self.halt.setPaused(true) {
		self.alarm(SearchSignerAlarmBaseDisagree, "Base's sources disagree: signing and settlement paused")
	} else {
		self.alarms.Add(1, SearchSignerAlarmBaseDisagree)
	}
}

// One pass of the cursor (see the file header). An error where a source or a store did not answer, nothing counted
// for the block it stopped at, which the next pass reads again.
func (self *SearchSigner) Settle(ctx context.Context) (*SearchSettleResult, error) {
	result := &SearchSettleResult{}
	line := self.settleLine()
	if line == nil {
		return result, nil
	}
	cursor, err := self.store.position(ctx, searchSignerCursorFinalized)
	if err != nil {
		return nil, err
	}
	finalized, err := self.base.Finalized(ctx)
	if err != nil {
		return nil, err
	}
	facilitators, err := self.store.facilitators(ctx)
	if err != nil {
		return nil, err
	}
	next := finalized
	if cursor != nil {
		next = cursor.blockNumber + 1
		result.Cursor = cursor.blockNumber
	}
	disagreed := false
	for ; next <= finalized && result.BlockCount < self.settings.SettleBlockBatchMaxCount; next++ {
		block, err := self.base.AgreedBlock(ctx, next)
		if errors.Is(err, ErrSearchBaseDisagree) || (err == nil && cursor != nil && block.ParentHash != cursor.blockHash) {
			disagreed = true
			break
		}
		if err != nil {
			return result, err
		}
		filter := self.payerFilter(line.Asset)
		filter.BlockHash = &block.Hash
		logs, err := self.base.AgreedLogs(ctx, filter)
		if errors.Is(err, ErrSearchBaseDisagree) {
			disagreed = true
			break
		}
		if err != nil {
			return result, err
		}
		transactions, err := searchSignerPayerTransactions(logs, self.payerAddress)
		if err != nil {
			return result, err
		}
		judgment, err := self.judge(ctx, transactions)
		if err != nil {
			return result, err
		}
		position := &searchSignerPosition{blockNumber: block.Number, blockHash: block.Hash, blockTime: time.Unix(block.TimeS, 0).UTC()}
		if judgment.stop != searchSignerStopNone {
			self.raiseStop(ctx, judgment.stop, position)
			result.Stopped = true
		}
		apply := &searchSignerBlockApply{
			number:     block.Number,
			hash:       block.Hash,
			parentHash: block.ParentHash,
			time:       position.blockTime,
			first:      cursor == nil,
			now:        self.clock.Now(),
		}
		senderDisagreed := false
		for _, used := range judgment.used {
			if used.row.outcome != searchSignerOutcomeOpen {
				// final before: a block read again changes nothing
				continue
			}
			if used.row.payeeNamed {
				apply.used = append(apply.used, &searchSignerUsed{nonce: used.nonce, outcome: searchSignerOutcomeSettled})
				continue
			}
			transaction := searchSignerTransactionOf(transactions, used.nonce)
			sender, err := self.base.AgreedSender(ctx, transaction)
			if errors.Is(err, ErrSearchBaseDisagree) {
				senderDisagreed = true
				break
			}
			if err != nil {
				return result, err
			}
			outcome := searchSignerOutcomeOutOfBand
			if slices.Contains(facilitators, sender) {
				outcome = searchSignerOutcomeSettled
			} else if err := self.tickets.keepTransaction(ctx, used.nonce, transaction); err != nil {
				return result, err
			}
			apply.used = append(apply.used, &searchSignerUsed{nonce: used.nonce, outcome: outcome})
		}
		if senderDisagreed {
			disagreed = true
			break
		}
		barrierKey := strconv.FormatUint(block.Number, 10)
		testHookBarrier(BarrierSearchSignerBlockBefore, barrierKey)
		applied, err := self.store.applyBlock(ctx, apply)
		testHookBarrier(BarrierSearchSignerBlockAfter, barrierKey)
		if err != nil {
			return result, err
		}
		if !applied.moved {
			// another pass moved the cursor: it reads on from there
			break
		}
		for final, count := range applied.engines {
			self.finals.Add(float64(count), final.kind, final.engine)
		}
		result.SettledCount += applied.settled
		result.OutOfBandCount += applied.outOfBand
		result.LapsedCount += applied.lapsedCount
		result.BlockCount += 1
		result.Cursor = block.Number
		cursor = position
	}
	if disagreed {
		self.pause()
		result.Paused = true
	} else {
		self.halt.setPaused(false)
	}
	if cursor != nil {
		self.cursorReady.Store(true)
	}
	if unsettled, err := self.store.unsettledValue(ctx); err == nil {
		self.setUnsettled(unsettled)
	}
	now := self.clock.Now()
	pruned, err := self.store.prune(ctx, now.Add(-self.settings.NonceRetention), now.Add(-self.settings.DayRetention), self.settings.PruneBatchMaxCount)
	if err != nil {
		return result, err
	}
	result.PrunedCount = pruned
	return result, nil
}

// The hash of the transaction in transactions that used nonce.
func searchSignerTransactionOf(transactions []*searchSignerPayerTransaction, nonce []byte) [32]byte {
	for _, transaction := range transactions {
		for _, used := range transaction.nonces {
			if bytes.Equal(used, nonce) {
				return transaction.hash
			}
		}
	}
	return [32]byte{}
}
