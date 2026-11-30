// Searches in the ledger (DESIGN-COMPUTE §9.6, §9.7, §9.11, §9.13, §14.5, §21.5, §21.8, R-BAL-1, R-BAL-4, D-BAL-10,
// D-BAL-12, D-BAL-14; BAL-M13-02): what web search's admission, its purge and URnetwork's review ask of the ledger,
// beside the settlement and release every operation takes (ComputeSettle and ComputeRelease, path search):
//
//	ComputeSearchHold            one search's price, the authorization's value times the markup, held by the search
//	                             path's script on {cmp_<network_id>} (model's computeHoldSearchScript) against the
//	                             balance and the same budgets as a call: refused in grace or suspended, and where
//	                             available less the unexpired promotional credit, which pays no search, would fall
//	                             below zero (§9.11). Its key is D-BAL-14's, the UUIDv5 of the network, request id and
//	                             attempt (ComputeOpKeyForSearch), timed to the authorization's minute, with no ticket,
//	                             nonce or payee, and its row is committed before the answer admits, so before the
//	                             ticket reaches the signer (ComputeHold's handoff). It is settled when the signer
//	                             reports the authorization used, a charge of one search whose booking draws no
//	                             promotional lot (compute_book.go), and released when it lapses. Two attempts that
//	                             settle in one minute are two keys and two charges; a report repeated meets its row
//	                             settled and books nothing more
//	ComputeDeleteSearchRows      compute_search_purge's deletion (§14.5): every web search's charge, its lot draws and
//	                             its row, booked or released, from before a time, a search refund's with them, the day
//	                             and lifetime rows still counting them (§9.13); with the oldest search row left, which
//	                             the purge pages on past 72 hours (compute-10)
//	ComputeSetSearchCapOverride  `sidecarctl compute search-cap`: §9.11's override of a network's search cap by
//	                             URnetwork's review of its payment history, which ComputeSearchCap reads before the
//	                             default caps and SRCH's {cmpr_} script applies as the smaller of day_max and the cap
//	                             (compute-plan-money-schema-gaps, QD-1252)
//
// The search cap itself is enforced in SRCH's {cmpr_<network_id>} script, whose counter lives in another slot than the
// network's projection (§14.4), never in the hold's script. Each function takes the Env first (owner decision 594).
// Safe for concurrent use.

package controller

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One search's hold, as the broker's admission asks for it (§21.5's step 2).
type ComputeSearchHoldRequest struct {
	NetworkId operator.Id
	// The device's request id and the attempt its 402 took, from 1: the key's inputs. The admission bounds attempts by
	// the shared format (WebSearchSettings.AttemptMaxCount); the ledger keys any positive one.
	RequestId operator.Id
	Attempt   int16
	// When the broker admitted the authorization: its minute fixes the key's time and the charge's start.
	AuthorizedAt time.Time
	// Who caused it, the agent it names and the member it counts to, as the projection gave them at the hold.
	SidecarId operator.Id
	AgentId   *operator.Id
	MemberId  *operator.Id
	// The catalog version the request named, which priced it (§9.6).
	CatalogVersion int64
	// The search provider's code (§4.6): Parallel's.
	Provider int16
	// The authorization's value times the markup, rounded up to the search step (§21.8): the hold and the budget
	// reservation both, since a search is never charged past it.
	HoldNanoUsd int64
	// The budget lines it is checked and reserved against; nil resolves them through Budgets.
	Lines []*model.ComputeBudgetLine
	// What resolves an operation's lines, for a lost projection's rebuild and where Lines is nil.
	Budgets ComputeBudgetLines
}

// Holds request's search (see the file header), its row committed before an admitted answer: the answer of
// ComputeHold, a refusal being an answer and an error meaning the ledger could not say.
func ComputeSearchHold(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeSearchHoldRequest) (*ComputeHoldAnswer, error) {
	if request.Attempt < 1 {
		return nil, fmt.Errorf("%w: a search's attempt counts from 1", ErrComputeLedgerArgs)
	}
	if request.HoldNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: a search holds its price", ErrComputeLedgerArgs)
	}
	if request.Lines == nil && request.Budgets == nil {
		return nil, fmt.Errorf("%w: a search is held against its budgets", ErrComputeLedgerArgs)
	}
	opKey, minute, err := ComputeOpKeyForSearch(settings, request.NetworkId, request.RequestId, request.Attempt, request.AuthorizedAt)
	if err != nil {
		return nil, err
	}
	lines := request.Lines
	if lines == nil {
		lines, err = request.Budgets(ctx, &ComputeBudgetSubjects{
			NetworkId: request.NetworkId, Kind: model.ComputeChargeKindWebSearch, SidecarId: request.SidecarId,
			AgentId: request.AgentId, MemberId: request.MemberId,
		})
		if err != nil {
			return nil, err
		}
	}
	attempt := request.Attempt
	catalogVersion := request.CatalogVersion
	return ComputeHold(env, ctx, settings, &ComputeHoldRequest{
		NetworkId:      request.NetworkId,
		Kind:           model.ComputeChargeKindWebSearch,
		Path:           model.ComputeHoldPathSearch,
		OpKey:          &opKey,
		StartTime:      minute,
		SubjectRef:     request.RequestId,
		Attempt:        &attempt,
		SidecarId:      request.SidecarId,
		AgentId:        request.AgentId,
		MemberId:       request.MemberId,
		CatalogVersion: &catalogVersion,
		Provider:       request.Provider,
		HoldNanoUsd:    request.HoldNanoUsd,
		ReserveNanoUsd: request.HoldNanoUsd,
		Lines:          lines,
		Budgets:        request.Budgets,
	})
}

// What one run of the purge's deletion did.
type ComputeSearchRowsDeleted struct {
	// Searches whose rows went, each with its refund's where one stood.
	DeletedCount int
	// Searches past the age left for a later run, their refunds not yet booked.
	DeferredCount int
	// The start of the oldest search row left, in any state; nil for none.
	OldestTime *time.Time
}

// Deletes at most limit web searches' rows from before before (see the file header): each booked or released
// search's row, and a booked one's charge and lot draws, with its refund's where one stands. A search whose refund is
// not yet booked waits for a later run, since the refund's booking reads the search's draws to give them back. An open
// or settled search row is never deleted: it still holds its liability or waits on its booking. In one transaction,
// with the oldest search row left read in it.
func ComputeDeleteSearchRows(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, before time.Time, limit int) (*ComputeSearchRowsDeleted, error) {
	if limit <= 0 || before.IsZero() {
		return nil, fmt.Errorf("%w: the purge names its time and a positive limit", ErrComputeLedgerArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	result := &ComputeSearchRowsDeleted{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*result = ComputeSearchRowsDeleted{}
		searches, err := model.ComputeSearchPurgeRowsInTx(env, ctx, tx, before, limit)
		if err != nil {
			return err
		}
		refundKeys := []operator.Id{}
		for _, search := range searches {
			if search.State == model.ComputeOpStateApplied {
				refundKeys = append(refundKeys, ComputeOpKeyForRefund(search.OpKey))
			}
		}
		refunds, err := model.ComputeSearchRowsInTx(env, ctx, tx, refundKeys)
		if err != nil {
			return err
		}
		refundKeyRows := map[operator.Id]*model.ComputeSearchRow{}
		for _, refund := range refunds {
			refundKeyRows[refund.OpKey] = refund
		}
		doomed := []*model.ComputeSearchRow{}
		for _, search := range searches {
			if search.State == model.ComputeOpStateApplied {
				if refund, ok := refundKeyRows[ComputeOpKeyForRefund(search.OpKey)]; ok {
					if refund.State != model.ComputeOpStateApplied {
						result.DeferredCount += 1
						continue
					}
					doomed = append(doomed, refund)
				}
			}
			doomed = append(doomed, search)
			result.DeletedCount += 1
		}
		testHookBarrier("compute_search.purge.before", before.UTC().Format(time.RFC3339))
		if _, err := model.ComputeSearchRowsDeleteInTx(env, ctx, tx, doomed); err != nil {
			return err
		}
		testHookBarrier("compute_search.purge.after", before.UTC().Format(time.RFC3339))
		result.OldestTime, err = model.ComputeSearchOldestInTx(env, ctx, tx)
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// A copy of an optional count, so an answer shares nothing with a row.
func computeInt64Copy(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// What an override changed.
type ComputeSearchCapChange struct {
	// The override before and after; nil for none.
	Before *int64
	After  *int64
	// The cap in force after the change: the override, or §9.11's default by the network's paid lots.
	CapAfter int64
}

// Sets networkId's search cap override to override searches a UTC day, or clears it with nil (see the file header):
// URnetwork's review, run by `sidecarctl compute search-cap`, the only writer. The cap in force is read again after the
// change commits.
func ComputeSetSearchCapOverride(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, override *int64) (*ComputeSearchCapChange, error) {
	if networkId == (operator.Id{}) {
		return nil, fmt.Errorf("%w: an override names its network", ErrComputeLedgerArgs)
	}
	if override != nil && *override < 0 {
		return nil, fmt.Errorf("%w: a search cap is zero or more searches a day", ErrComputeLedgerArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	change := &ComputeSearchCapChange{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*change = ComputeSearchCapChange{}
		before, after, err := model.ComputeSearchCapOverrideSetInTx(env, ctx, tx, networkId, override, clock.Now())
		if err != nil {
			return err
		}
		change.Before = computeInt64Copy(before)
		change.After = computeInt64Copy(after.SearchCapOverride)
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	change.CapAfter, err = ComputeSearchCap(env, ctx, settings, networkId)
	if err != nil {
		return nil, err
	}
	return change, nil
}
