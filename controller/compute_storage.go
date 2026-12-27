// The hosted store's hourly charge (DESIGN-SECOND-PASS.md §48.11's "The charge", D-TIER-25, Q-TIER-23; §9.6's kind 7
// row, entry 23's item 16; tier-storage-charge): each hour compute_storage reads the hosted store's sample from the host,
// every network whose hosted storage is charged on credits with its logical stored bytes, and writes each network's
// charge for the hour that ended last, its bytes at the GB-month price ÷ 730 (StorageNanoUsd over
// StorageChargeInterval), rounded up to the nano-USD, as a settled row under the hour's derived key. A second run in the
// hour, or a retry, meets that row and charges nothing more. compute_settle books it as any settled row: it draws the
// balance in §9.4's order and no budget, since a settled write names no budget line, and it counts to the network's own
// line, so the spend view shows it as its own line, kind 7, whose breakdown by member is the network's own row (§9.13's
// Storage service, entry 23's item 26).
//
//   - The bytes are the count DESIGN §20.7 keeps, server's network_quota_state: evs's nightly count moved by its usage
//     batches' deltas, the search index's objects among them, a deletion a preservation hold stops leaving it at its
//     move to held (owner decision 184), so no hold is ever billed or shown. Logical bytes, never provisioned capacity.
//   - Who is charged is the host's to say (ComputeStorageSampler): server names the networks whose hosted bytes are on
//     credits. A network with no bytes, or whose hour comes to zero, is charged nothing.
//   - A suspended network is charged for the StorageSuspendDeleteAfter (30 days) its reserve pays and for no hour that
//     ends later (computeStorageCarried): a store that stays longer, since nobody can bring it home yet, is carried by
//     URnetwork (owner decisions 1203 and 1236), never a debt that a later top-up pays first. The sample still names
//     the network, so its reserve is not released as an emptied store's is; the first hour after its suspension ends is
//     charged again.
//   - A store suspended because the balance ran out is charged no more than its reserve still holds (§48.11, Q-TIER-22;
//     TIER-25): what an hour costs beyond that would take the balance below zero, which no one pays. The reserve
//     holds 720 hours, and the hour that spends the balance to nothing already takes its shortfall from it, as do the
//     hours of a grace before the suspension, so the last hours before the deletion are charged in part or not at all.
//     A chargeback's suspension is left as it is: its debt stands until a person reviews it (§9.11).
//   - An hour no run reached is not charged afterwards: a run reads the count as it stands, and never bills an earlier
//     hour at a count it did not read, so a missed hour is under-billed rather than guessed.
//   - Its cost is zero: no provider bills a stored byte by the hour, and the storage cost per GB is a measurement
//     before launch (Q-TIER-20), not a figure the ledger has.
//   - The storage hour's transfer is not here: evs's uploads and downloads debit the transfer balance by DESIGN §20.6's
//     usage batches (evsservice/transfer_meter.go), never this charge, so nothing is counted twice.
//
// The retention reserve that a storage hour draws first (§48.11, compute_reserve's kind 2) is
// compute_storage_reserve.go's: the hour's booking draws it and recomputes it, and once the sample's last page is read a
// run releases the reserve of every network the sample no longer names.

package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One network's place in the hosted store's hourly sample.
type ComputeStorageSample struct {
	NetworkId operator.Id
	// The network's logical stored bytes on the hosted store: the count DESIGN §20.7 keeps.
	StoredByteCount int64
}

// The hosted store's hourly sample (§48.11's "each hour evs reports each network's logical stored bytes"), which the
// host installs: server's quota model over network_quota_state, which evs's usage batches and nightly count keep.
type ComputeStorageSampler interface {
	// Up to limit networks whose hosted storage is charged on credits and holds bytes, in network order after after
	// (nil: from the first), each with its logical stored bytes. Fewer than limit means the sample's end.
	StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*ComputeStorageSample, error)
}

// A sampler the host could not give: a run fails and waits.
var ErrComputeStorageSamplerMissing = errors.New("compute storage: no sample of the hosted store")

// One network's storage hour.
type ComputeStorageHourRequest struct {
	NetworkId operator.Id
	// The logical stored bytes the hour charges.
	StoredByteCount int64
	// Any instant of the hour charged; the hour must have ended.
	At time.Time
}

// The charge of byteCount logical stored bytes for one StorageChargeInterval: the GB-month price ÷ the month's hours,
// rounded up to the nano-USD.
func ComputeStorageHourNanoUsd(settings *model.ComputeLedgerSettings, byteCount int64) int64 {
	return settings.StorageNanoUsd(byteCount, settings.StorageChargeInterval)
}

// Writes request's storage hour (see the file header): its settled row under the hour's key, or, where it stands, the
// row's first write. An hour with no bytes, or one that comes to nothing, writes nothing.
func ComputeWriteStorageHour(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeStorageHourRequest) (*ComputeWriteAnswer, error) {
	var zero operator.Id
	if request.NetworkId == zero || request.StoredByteCount < 0 || request.At.IsZero() {
		return nil, fmt.Errorf("%w: a storage hour names its network, its bytes and its hour", ErrComputeLedgerArgs)
	}
	opKey, start, err := ComputeOpKeyForStorageHour(settings, request.NetworkId, request.At)
	if err != nil {
		return nil, err
	}
	amount := ComputeStorageHourNanoUsd(settings, request.StoredByteCount)
	if 0 < amount {
		if amount, err = computeStorageHourPayable(env, ctx, settings, request.NetworkId, amount); err != nil {
			return nil, err
		}
	}
	if request.StoredByteCount == 0 || amount == 0 {
		return &ComputeWriteAnswer{}, nil
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	end, now := start.Add(settings.StorageChargeInterval), clock.Now()
	if now.Before(end) {
		return nil, fmt.Errorf("%w: a storage hour has not ended", ErrComputeLedgerArgs)
	}
	return ComputeWriteSettled(env, ctx, settings, &ComputeSettledWrite{
		NetworkId:  request.NetworkId,
		OpKey:      opKey,
		Kind:       model.ComputeChargeKindStorage,
		SubjectRef: request.NetworkId,
		StartTime:  start,
		Outcome: &ComputeOutcome{
			Units: model.ComputeUnits{StoredBytes: request.StoredByteCount}, AmountNanoUsd: amount,
			EndTime: end, SettleTime: now,
		},
	})
}

// What networkId's storage hour of priceNanoUsd charges: all of it, or for a suspended store no more than its reserve
// and its balance still hold (see the file header). One snapshot, so an hour the booking is taking meanwhile counts once.
func computeStorageHourPayable(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, priceNanoUsd int64) (int64, error) {
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	payable := priceNanoUsd
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		payable = priceNanoUsd
		suspended, err := model.ComputeStorageSuspendedInTx(env, ctx, tx, networkId, false)
		if err != nil || suspended == nil {
			return err
		}
		chargeback, err := model.ComputeChargebackSuspendedInTx(env, ctx, tx, networkId)
		if err != nil || chargeback {
			return err
		}
		balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
		if err != nil {
			return err
		}
		reserve, err := model.ComputeStorageReserveInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		held := balance.BalanceNanoUsd
		if reserve != nil {
			held += reserve.AmountNanoUsd
		}
		payable = min(priceNanoUsd, max(0, held))
		return nil
	}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
	return payable, err
}

// What one run of compute_storage did.
type ComputeStorageChargeResult struct {
	// The hour charged: its start.
	HourStart time.Time
	// Networks the sample named, and of them those whose hour this run wrote; the rest stood already, came to nothing or
	// are carried.
	SampledCount int
	WrittenCount int
	// Networks suspended for longer than their reserve pays, whose hour is not charged.
	CarriedCount int
	// What the written hours charged in all.
	AmountNanoUsd int64
	// Networks the sample no longer names whose retention reserve this run released, and what it returned to their
	// balances.
	ReleasedCount   int
	ReturnedNanoUsd int64
}

// One run of compute_storage (see the file header): the hour that ended last before the Env's clock, for every network
// sampler names. A network whose write fails is left for the next run in the hour, and the run goes on. Once the
// sample's last page is read, with every page in order, the retention reserve of each network it no longer names is
// released (compute_storage_reserve.go); a run that stopped early releases nothing.
func ComputeStorageCharge(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, sampler ComputeStorageSampler) (*ComputeStorageChargeResult, error) {
	if sampler == nil {
		return nil, ErrComputeStorageSamplerMissing
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	recorder := &computeStorageSampleRecorder{sampler: sampler, sampled: map[operator.Id]bool{}}
	result, err := computeStorageChargeRun(ctx, settings, recorder, clock.Now(), func(networkIds []operator.Id) ([]*model.ComputeStorageSuspended, error) {
		return model.ComputeStorageSuspendedOf(env, ctx, networkIds)
	}, func(request *ComputeStorageHourRequest) (*ComputeWriteAnswer, error) {
		return ComputeWriteStorageHour(env, ctx, settings, request)
	})
	if result == nil || !recorder.readEverything() || ctx.Err() != nil {
		return result, err
	}
	released, releaseErr := computeStorageReserveReleaseRun(ctx, settings, recorder.sampled, func(after *operator.Id, limit int) ([]operator.Id, error) {
		return model.ComputeStorageReserveNetworks(env, ctx, after, limit)
	}, func(networkId operator.Id) (*ComputeStorageReserveMove, error) {
		answer, err := ComputeStorageReserveRelease(env, ctx, settings, networkId)
		if err != nil {
			return nil, err
		}
		return answer.Move, nil
	})
	if released != nil {
		result.ReleasedCount = released.releasedCount
		result.ReturnedNanoUsd = released.returnedNanoUsd
	}
	return result, errors.Join(err, releaseErr)
}

// Whether URnetwork carries suspended's storage hour that ends at hourEnd (see the file header): it ends after the days
// from the suspension that the reserve pays.
func computeStorageCarried(settings *model.ComputeLedgerSettings, suspended *model.ComputeStorageSuspended, hourEnd time.Time) bool {
	return 0 < settings.StorageSuspendDeleteAfter && suspended.StateTime.Add(settings.StorageSuspendDeleteAfter).Before(hourEnd)
}

// ComputeStorageCharge's run at now, the suspended among each page read through read and each network's hour written
// through write.
func computeStorageChargeRun(
	ctx context.Context,
	settings *model.ComputeLedgerSettings,
	sampler ComputeStorageSampler,
	now time.Time,
	read func([]operator.Id) ([]*model.ComputeStorageSuspended, error),
	write func(*ComputeStorageHourRequest) (*ComputeWriteAnswer, error),
) (*ComputeStorageChargeResult, error) {
	if settings.StorageChargeInterval <= 0 || settings.StorageSamplePageSize <= 0 {
		return nil, fmt.Errorf("%w: a storage hour of %v and a sample page of %d", ErrComputeLedgerArgs, settings.StorageChargeInterval, settings.StorageSamplePageSize)
	}
	// the hour that ended last: any instant in it keys it
	_, currentStart, err := computeOpKeySlot(now, settings.StorageChargeInterval)
	if err != nil {
		return nil, err
	}
	hourStart := currentStart.Add(-settings.StorageChargeInterval)
	result := &ComputeStorageChargeResult{HourStart: hourStart}
	var writeErrors []error
	var after *operator.Id
	for {
		if err := ctx.Err(); err != nil {
			return result, errors.Join(append(writeErrors, err)...)
		}
		page, err := sampler.StorageSample(ctx, after, settings.StorageSamplePageSize)
		if err != nil {
			return result, errors.Join(append(writeErrors, err)...)
		}
		networkIds := make([]operator.Id, 0, len(page))
		for _, sample := range page {
			networkIds = append(networkIds, sample.NetworkId)
		}
		// unread, a page is not charged: the next run in the hour retries it
		suspendedRows, err := read(networkIds)
		if err != nil {
			return result, errors.Join(append(writeErrors, err)...)
		}
		carried := map[operator.Id]bool{}
		for _, suspended := range suspendedRows {
			carried[suspended.NetworkId] = computeStorageCarried(settings, suspended, currentStart)
		}
		for _, sample := range page {
			if after != nil && sample.NetworkId.Cmp(*after) <= 0 {
				// a page out of order would charge a network twice in a run or skip one: stop, and the next run retries
				return result, errors.Join(append(writeErrors, fmt.Errorf("compute storage: the sample is out of network order at %s", sample.NetworkId))...)
			}
			networkId := sample.NetworkId
			after = &networkId
			result.SampledCount += 1
			if carried[networkId] {
				result.CarriedCount += 1
				continue
			}
			answer, err := write(&ComputeStorageHourRequest{NetworkId: sample.NetworkId, StoredByteCount: sample.StoredByteCount, At: hourStart})
			if err != nil {
				writeErrors = append(writeErrors, fmt.Errorf("compute storage: %s: %w", sample.NetworkId, err))
				continue
			}
			if answer.Written {
				result.WrittenCount += 1
				result.AmountNanoUsd += answer.Outcome.AmountNanoUsd
			}
		}
		if len(page) < settings.StorageSamplePageSize {
			return result, errors.Join(writeErrors...)
		}
	}
}
