// The hosted store's retention reserve (DESIGN-SECOND-PASS.md §48.11's "The retention reserve", §48.13's last
// paragraph, §48.17's compute_reserve kind 2; D-TIER-28 to D-TIER-33; Q-TIER-28 to Q-TIER-35, decided, CO-139;
// tier-storage-retention-reserve). Each hour, with the storage sample (Q-TIER-29):
//
//  1. the hour's storage charge draws the reserve;
//  2. the target is reset to the network's held bytes, live and retained, as the sample counts them (the storage
//     charge's stored_bytes), × 0.05 credits a GB-month × 720 hours ÷ 730 (StorageRetentionTargetNanoUsd: 4.93
//     credits for 100 GB, 49.3 for 1 TB), retained bytes at full price (Q-TIER-30), bytes only a preservation hold or
//     URnetwork's deferred clean-up keeps left out, as the count leaves them out (Q-TIER-35, owner decision 184);
//  3. the difference moves: up from the balance, or down to the balance as credits, never to a card. A growth the
//     balance can't fund whole moves nothing for it, while the balance still pays what it has of the hour itself.
//
// Steps 1 to 3 run in compute_settle's booking of the hour's storage charge, in its transaction under the network's
// fence, after the batch's rows moved to applied (computeStorageReserveBookInTx), so a charge draws the reserve once
// however often it is delivered, and the recompute reads the balance the booking left. A network the hour's sample no
// longer names, its bytes all gone or its storage off credits, has no charge to book; compute_storage's run releases
// its reserve to zero once the sample's last page is read (ComputeStorageReserveRelease).
//
// What a reserve holds is set aside, not spent (model/compute_reserve.go): settled still counts it and the lots still
// hold it, while the projection's available and the balance §9.9's states read leave it out. So a deposit costs nothing
// at the moment it is made, and the storage hours it pays for are drawn from the lots in §9.4's order as they are
// booked, the month's grant before purchases and a pay-as-you-go block last (§48.11's "in §9's draw order"): the
// charge's lots fall and so does the reserve, and the balance does not move while the reserve covers the hour.
//
//   - Unfunded: where the balance, the reserve's own holding left out, can't fund the whole difference, the reserve
//     keeps what it has, the hour's charge refilled as far as the balance goes, and its target says what it lacks;
//     amount_nano_usd < target_nano_usd puts the network on evs's over-limit list for storage (server's
//     model.GetQuotaOverLimit), payload-adding writes refused with the compute balance's answer while reads,
//     downloads, exports, deletes, erasures, maintenance pushes and the migration wizard go on, and nothing is
//     deleted. A top-up that funds the target takes it off the list at the next hour.
//   - Suspended: the hourly charges go on drawing the reserve, so Q-TIER-22's 30 days before deletion are paid from
//     it, never from a negative balance. So storage alone spends the balance to nothing before it draws the reserve
//     down: a remainder too small for one hour, kept back, would leave the account unsuspended (§9.9: a balance above
//     zero) while the reserve ran out, and the 30 days would then start with nothing to pay them. An hour is charged
//     no more than the suspended store still holds, and a store that stays longer than the 30 days is charged no
//     further (compute_storage.go); the sample goes on naming it, so what its reserve still holds stays set aside.
//   - A chargeback's suspension (§9.11): where the balance, the reserve left out, is below zero, the reserve, taken
//     last, is cut by what the balance lacks; the cut is gone, neither drawn nor returned.
//   - One a network (Q-TIER-32): a Team's whichever member's device adds the bytes, on its shared balance.
//
// The balance a recompute funds from is PostgreSQL's: settled less every open reserve and the settled rows not yet
// booked. The projection's open holds are not read here, so a recompute can leave available below zero by what holds
// are open, which the holds' own settlement then books as it would have.

package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// One recompute's input.
type ComputeStorageReserveInput struct {
	// What the reserve held before the hour.
	HeldNanoUsd int64
	// The hour's storage charges, which draw it first.
	ChargedNanoUsd int64
	// The network's held bytes, live and retained, as the hour's sample counted them.
	HeldBytes int64
	// The balance as the hour's booking left it: settled less every open reserve, this one's holding before the draw
	// among them, and less the settled rows not yet booked.
	BalanceNanoUsd int64
	// The network's compute is suspended by a chargeback (§9.11).
	Chargeback bool
}

// What one recompute moves.
type ComputeStorageReserveMove struct {
	// What the hour's charges took from the reserve.
	DrawnNanoUsd int64
	// The reserve's target at this recompute.
	TargetNanoUsd int64
	// What moved up from the balance into the reserve.
	FundedNanoUsd int64
	// What moved down from the reserve back to the balance.
	ReturnedNanoUsd int64
	// What a chargeback's debt took from the reserve.
	CutNanoUsd int64
	// What the reserve holds after.
	HeldNanoUsd int64
	// The balance could not fund the target: the network belongs on evs's over-limit list for storage. FundedNanoUsd
	// is then what it still paid of the hour's own charge.
	Unfunded bool
}

// One recompute (see the file header): pure.
func ComputeStorageReservePlan(settings *model.ComputeLedgerSettings, input *ComputeStorageReserveInput) *ComputeStorageReserveMove {
	move := &ComputeStorageReserveMove{}
	held := max(0, input.HeldNanoUsd)
	// 1. the hour's charges draw the reserve; the booking took them from settled whole, so the balance gains what the
	// reserve covered
	move.DrawnNanoUsd = min(max(0, input.ChargedNanoUsd), held)
	held -= move.DrawnNanoUsd
	balance := input.BalanceNanoUsd + move.DrawnNanoUsd
	if input.Chargeback && balance < 0 {
		// a chargeback's debt takes the reserve last (§9.11, §48.11)
		move.CutNanoUsd = min(held, -balance)
		held -= move.CutNanoUsd
		balance += move.CutNanoUsd
	}
	// 2. the target
	move.TargetNanoUsd = settings.StorageRetentionTargetNanoUsd(max(0, input.HeldBytes))
	// 3. the difference
	switch {
	case held < move.TargetNanoUsd:
		need := move.TargetNanoUsd - held
		if need <= balance {
			move.FundedNanoUsd = need
			held += need
		} else {
			// while the balance pays, it pays the hour, to its last nano-USD (see the file header's suspended row)
			move.Unfunded = true
			move.FundedNanoUsd = min(max(0, balance), move.DrawnNanoUsd)
			held += move.FundedNanoUsd
		}
	case move.TargetNanoUsd < held:
		move.ReturnedNanoUsd = held - move.TargetNanoUsd
		held = move.TargetNanoUsd
	}
	move.HeldNanoUsd = held
	return move
}

// reserve as move leaves it at heldBytes, the hourly recompute's.
func computeStorageReserveApply(reserve *model.ComputeReserve, move *ComputeStorageReserveMove, heldBytes int64) {
	target := move.TargetNanoUsd
	bytes := max(0, heldBytes)
	reserve.AmountNanoUsd = move.HeldNanoUsd
	reserve.TargetNanoUsd = &target
	reserve.HeldBytes = &bytes
	reserve.DrawnNanoUsd += move.DrawnNanoUsd
	if 0 < move.ReturnedNanoUsd {
		returned := move.ReturnedNanoUsd
		if reserve.ReturnedNanoUsd != nil {
			returned += *reserve.ReturnedNanoUsd
		}
		reserve.ReturnedNanoUsd = &returned
	}
	reserve.Source = model.ComputeReserveSourceHourlyRecompute
}

// networkId's recompute in tx, under its fence, with the hour's charges charged and its held bytes heldBytes: the
// reserve read and locked, made where the network has none, the balance and a chargeback's suspension read, the move
// planned and written. The move, nil where the network has no reserve and nothing to set aside.
func computeStorageReserveRecomputeInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, charged int64, heldBytes int64, now time.Time) (*ComputeStorageReserveMove, error) {
	reserve, err := model.ComputeStorageReserveForUpdateInTx(env, ctx, tx, networkId)
	if err != nil {
		return nil, err
	}
	insert := reserve == nil
	if insert {
		if heldBytes <= 0 {
			return nil, nil
		}
		reserve = model.NewComputeStorageReserve(sidecar.NewId(), networkId, now)
	}
	balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
	if err != nil {
		return nil, err
	}
	chargeback, err := model.ComputeChargebackSuspendedInTx(env, ctx, tx, networkId)
	if err != nil {
		return nil, err
	}
	move := ComputeStorageReservePlan(settings, &ComputeStorageReserveInput{
		HeldNanoUsd:    reserve.AmountNanoUsd,
		ChargedNanoUsd: charged,
		HeldBytes:      heldBytes,
		BalanceNanoUsd: balance.BalanceNanoUsd,
		Chargeback:     chargeback,
	})
	computeStorageReserveApply(reserve, move, heldBytes)
	if err := model.ComputeStorageReserveWriteInTx(env, ctx, tx, reserve, insert); err != nil {
		return nil, err
	}
	return move, nil
}

// The storage charges among booked, positive, in start order: what draws the network's reserve in this booking, and
// the held bytes of the latest, which its recompute targets.
func computeStorageChargesOf(booked []*model.ComputeCharge) (charged int64, heldBytes int64, found bool) {
	var latest time.Time
	for _, charge := range booked {
		if charge.Kind != model.ComputeChargeKindStorage || charge.AmountNanoUsd <= 0 {
			continue
		}
		charged += charge.AmountNanoUsd
		if !found || !charge.StartTime.Before(latest) {
			latest = charge.StartTime
			heldBytes = charge.Units.StoredBytes
		}
		found = true
	}
	return
}

// The booking's step for networkId's booked charges (see the file header), in the booking's transaction after its
// rows moved to applied and its account was booked, whose version that booking raised: nothing where none is a
// storage charge.
func computeStorageReserveBookInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, booked []*model.ComputeCharge, now time.Time) error {
	charged, heldBytes, found := computeStorageChargesOf(booked)
	if !found {
		return nil
	}
	_, err := computeStorageReserveRecomputeInTx(env, ctx, tx, settings, networkId, charged, heldBytes, now)
	return err
}

// What releasing a reserve did.
type ComputeStorageReserveReleaseAnswer struct {
	// The recompute's move; nil where the network has no reserve.
	Move *ComputeStorageReserveMove
	// The projection took the account; where it did not, the next booking's drop or a rebuild brings it.
	Projected bool
}

// Releases networkId's reserve to what no bytes need, for a network the hour's sample no longer names: in one
// transaction under its fence, its account's version raised so the projection takes the balance back, then the
// projection and §9.9's states.
func ComputeStorageReserveRelease(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeStorageReserveReleaseAnswer, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	answer := &ComputeStorageReserveReleaseAnswer{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		answer.Move = nil
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		move, err := computeStorageReserveRecomputeInTx(env, ctx, tx, settings, networkId, 0, 0, now)
		if err != nil || move == nil {
			return err
		}
		answer.Move = move
		account, err := model.ComputeAccountInTx(env, ctx, tx, networkId)
		if err != nil || account == nil {
			return err
		}
		_, err = model.ComputeAccountMoveInTx(env, ctx, tx, networkId, 0, nil, now)
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if answer.Move != nil {
		answer.Projected = computeProjectionRefresh(env, ctx, settings, networkId, now, false)
		// a release lifts the balance, which may return the account to active or low at once (§9.9)
		computeStateReview(env, ctx, settings, networkId)
	}
	return answer, nil
}

// A sampler that remembers which networks it named, whether a page shorter than asked ended the sample, and whether a
// network came out of order, which stops the run before the rest is read.
type computeStorageSampleRecorder struct {
	sampler  ComputeStorageSampler
	sampled  map[operator.Id]bool
	last     *operator.Id
	complete bool
	broken   bool
}

func (self *computeStorageSampleRecorder) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*ComputeStorageSample, error) {
	page, err := self.sampler.StorageSample(ctx, after, limit)
	if err != nil {
		self.broken = true
		return nil, err
	}
	for _, sample := range page {
		if self.last != nil && sample.NetworkId.Cmp(*self.last) <= 0 {
			self.broken = true
		}
		networkId := sample.NetworkId
		self.last = &networkId
		self.sampled[networkId] = true
	}
	if len(page) < limit {
		self.complete = true
	}
	return page, nil
}

// Whether the run read the whole sample in order, so a network it did not name is one the sample no longer holds.
func (self *computeStorageSampleRecorder) readEverything() bool {
	return self.complete && !self.broken
}

// What a run's releases did.
type computeStorageReleaseResult struct {
	releasedCount   int
	returnedNanoUsd int64
}

// The run's releases (see the file header): every network page names, in network order, that sampled does not, through
// release. A network whose release fails is left for the next run.
func computeStorageReserveReleaseRun(ctx context.Context, settings *model.ComputeLedgerSettings, sampled map[operator.Id]bool, page func(after *operator.Id, limit int) ([]operator.Id, error), release func(networkId operator.Id) (*ComputeStorageReserveMove, error)) (*computeStorageReleaseResult, error) {
	result := &computeStorageReleaseResult{}
	var releaseErrors []error
	var after *operator.Id
	for {
		if err := ctx.Err(); err != nil {
			return result, errors.Join(append(releaseErrors, err)...)
		}
		networkIds, err := page(after, settings.StorageSamplePageSize)
		if err != nil {
			return result, errors.Join(append(releaseErrors, err)...)
		}
		for _, networkId := range networkIds {
			if after != nil && networkId.Cmp(*after) <= 0 {
				return result, errors.Join(append(releaseErrors, fmt.Errorf("compute storage reserve: the reserves are out of network order at %s", networkId))...)
			}
			id := networkId
			after = &id
			if sampled[networkId] {
				continue
			}
			move, err := release(networkId)
			if err != nil {
				releaseErrors = append(releaseErrors, fmt.Errorf("compute storage reserve: %s: %w", networkId, err))
				continue
			}
			if move != nil {
				result.releasedCount += 1
				result.returnedNanoUsd += move.ReturnedNanoUsd
			}
		}
		if len(networkIds) < settings.StorageSamplePageSize {
			return result, errors.Join(releaseErrors...)
		}
	}
}
