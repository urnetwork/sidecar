// GET /compute/charges and GET /compute/statement (DESIGN-COMPUTE §9.4, §9.10, §9.11, §9.13, §14.3, R-BAL-7; BAL-M12-15),
// registered with the api/compute frame (compute_api.go), which has checked by then that the caller sees the network's
// charges (an Owner, Billing admin, Admin, Network admin, IT admin or Auditor) or a Member's own, from a person's
// surface, and that the query names only the route's keys:
//
//	charges    ?cursor=&limit=: per-request charges, newest first, a page at a time, each as ids, units, its amount
//	           (a direct call's the provider's whole charge, past its budget reservation where it ran over), its
//	           absorbed amount, zero since URnetwork absorbs nothing (Q-BAL-16 by the owner, QD-1678) and kept for the
//	           record's shape, what of a direct call's amount ran past its budget reservation, the "charged past the
//	           budget's room" its line shows (QD-1713), and its times; never URnetwork's cost. A Member's are the charges
//	           whose stored member is theirs, which the broker wrote at the hold, so a SponsorSet moves no earlier charge
//	           (§9.10). A page holds at most limit rows, limit at most the ledger's ChargesPageRowCount (the device's own,
//	           100), and its next_cursor, empty after the last page, is the opaque position of its last row. Rows past
//	           §9.4's retention are never answered: none started more than ChargeRetention ago (90 days), and no web
//	           search's more than SearchChargeRetention ago (72 hours), whatever the partitions and the purge have not
//	           dropped yet.
//	statement  ?month=YYYY-MM: the UTC month's day rows by kind, model, enclave, member, agent and sidecar, as
//	           compute_settle wrote them, and the lots bought, granted or redeemed in it, with each promotion whose
//	           expiry fell in it and what of it lapsed (§9.11). A Member's statement holds the day rows that count to
//	           them and no lot: the lots are the network's credit, which no charge of theirs is (a reading, reported).
//	           Each lot is answered without its market's reference (the PaymentIntent, the store's transaction).
//	           ?part=lots answers the lots alone, for the apps' Credits: those made up to the month's end, newest first,
//	           whole months back until they are a page's worth, with the month a reader goes on with. It is refused as
//	           may_not_see to a Member, whose empty answer would read as a network that never had credit.
//
// The answers are the device's computeChargeAnswer and statement bodies (sidecar/compute_client_api.go): ids and typed
// numbers only (I-13), times as Unix milliseconds, days and months in UTC (Q-BAL-8). An answer past the ledger's
// AnswerMaxRowCount, which the device refuses whole, is refused here as too_large rather than cut.

package handler

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/charges", NewComputeChargesHandler(nil))
	RegisterComputeApiHandler(http.MethodGet, "/compute/statement", NewComputeStatementHandler(nil))
}

// An answer past the ledger's AnswerMaxRowCount, which the device would refuse whole: refused, never cut.
const ComputeApiRefusalTooLarge = "too_large"

// A cursor's layout: the last row's start time in Unix microseconds, big-endian, then its charge id, base64url
// without padding, so it holds only the device's cursor alphabet. An identifier of the format, not a limit.
const (
	computeChargesCursorTimeByteCount = 8
	computeChargesCursorByteCount     = computeChargesCursorTimeByteCount + 16
	computeStatementMonthLayout       = "2006-01"
	computeStatementDayLayout         = "2006-01-02"
)

// One charge as the device reads it.
type ComputeChargeBody struct {
	ChargeId        operator.Id        `json:"charge_id"`
	Kind            int16              `json:"kind"`
	SubjectRef      operator.Id        `json:"subject_ref"`
	SidecarId       operator.Id        `json:"sidecar_id"`
	AgentId         *operator.Id       `json:"agent_id,omitempty"`
	MemberId        *operator.Id       `json:"member_id,omitempty"`
	EnclaveId       *operator.Id       `json:"enclave_id,omitempty"`
	CatalogId       string             `json:"catalog_id,omitempty"`
	DeclaredId      string             `json:"declared_id,omitempty"`
	BindingBudget   string             `json:"binding_budget,omitempty"`
	Provider        int16              `json:"provider"`
	Units           model.ComputeUnits `json:"units"`
	AmountNanoUsd   int64              `json:"amount_nano_usd"`
	AbsorbedNanoUsd int64              `json:"absorbed_nano_usd"`
	OverrunNanoUsd  int64              `json:"overrun_nano_usd"`
	StartTimeMs     int64              `json:"start_time_ms"`
	EndTimeMs       int64              `json:"end_time_ms"`
	SettleTimeMs    int64              `json:"settle_time_ms"`
}

// GET /compute/charges' answer.
type ComputeChargesAnswer struct {
	Charges []*ComputeChargeBody `json:"charges"`
	// The next page's cursor; empty after the last page.
	NextCursor string `json:"next_cursor"`
}

// One day row of a statement as the device reads it.
type ComputeStatementRowBody struct {
	Day             string             `json:"day"`
	Kind            int16              `json:"kind"`
	SidecarId       operator.Id        `json:"sidecar_id"`
	AgentId         *operator.Id       `json:"agent_id,omitempty"`
	CatalogId       string             `json:"catalog_id,omitempty"`
	MemberId        *operator.Id       `json:"member_id,omitempty"`
	Provider        int16              `json:"provider"`
	EnclaveId       *operator.Id       `json:"enclave_id,omitempty"`
	Units           model.ComputeUnits `json:"units"`
	AmountNanoUsd   int64              `json:"amount_nano_usd"`
	RefundedNanoUsd int64              `json:"refunded_nano_usd"`
	Count           int64              `json:"count"`
}

// One lot of a statement as the device reads it, without its market's reference.
type ComputeStatementLotBody struct {
	LotId            operator.Id `json:"lot_id"`
	Kind             int16       `json:"kind"`
	Market           int16       `json:"market"`
	AmountNanoUsd    int64       `json:"amount_nano_usd"`
	RemainingNanoUsd int64       `json:"remaining_nano_usd"`
	CreateTimeMs     int64       `json:"create_time_ms"`
	ExpireTimeMs     *int64      `json:"expire_time_ms,omitempty"`
	ReversedTimeMs   *int64      `json:"reversed_time_ms,omitempty"`
	LapsedNanoUsd    *int64      `json:"lapsed_nano_usd,omitempty"`
	// What of it went back to the person who paid (§9.12).
	RefundedNanoUsd *int64 `json:"refunded_nano_usd,omitempty"`
	// What of it can go back to its card now, and until when it can be asked for (POST /compute/refund); absent where
	// nothing can, and for a caller who may not refund.
	RefundableNanoUsd *int64 `json:"refundable_nano_usd,omitempty"`
	RefundUntilMs     *int64 `json:"refund_until_ms,omitempty"`
}

// A time in which nothing could spend the network's credit, which made it last longer (§48.7).
type ComputeStatementExtensionBody struct {
	// The days by which the end of the credit moved.
	DayCount    int   `json:"day_count"`
	StartTimeMs int64 `json:"start_time_ms"`
	EndTimeMs   int64 `json:"end_time_ms"`
}

// GET /compute/statement's answer.
type ComputeStatementAnswer struct {
	Month string                     `json:"month"`
	Rows  []*ComputeStatementRowBody `json:"rows"`
	Lots  []*ComputeStatementLotBody `json:"lots"`
	// The times that ended in the month, newest first; with part=lots, since the last month before those answered.
	// For whoever is shown the lots.
	Extensions []*ComputeStatementExtensionBody `json:"extensions,omitempty"`
	// With part=lots, the last month before those answered in which a lot was made, YYYY-MM; empty for none.
	PreviousLotMonth *string `json:"previous_lot_month,omitempty"`
	// The enclave months reserved, or ended, in the month.
	Reserves []*ComputeReserveBody `json:"reserves"`
}

// The part of a statement ?part= asks for alone.
const ComputeStatementPartLots = "lots"

// The cursor of a page's last row.
func ComputeChargesCursorText(cursor *model.ComputeChargesCursor) string {
	data := make([]byte, computeChargesCursorByteCount)
	binary.BigEndian.PutUint64(data, uint64(cursor.StartTime.UnixMicro()))
	copy(data[computeChargesCursorTimeByteCount:], cursor.ChargeId[:])
	return base64.RawURLEncoding.EncodeToString(data)
}

// The position a cursor names, or an error for one no page answered.
func ParseComputeChargesCursor(text string) (*model.ComputeChargesCursor, error) {
	data, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(data) != computeChargesCursorByteCount {
		return nil, errors.New("compute charges: a cursor no page answered")
	}
	cursor := &model.ComputeChargesCursor{
		StartTime: time.UnixMicro(int64(binary.BigEndian.Uint64(data))).UTC(),
	}
	copy(cursor.ChargeId[:], data[computeChargesCursorTimeByteCount:])
	return cursor, nil
}

// The member a caller's reads are filtered to: nil for one who sees the network's, theirs for a Member. The frame has
// refused every other caller.
func computeApiViewMember(caller *ComputeApiCaller) *operator.Id {
	if caller.SeesNetwork() || caller.readsAsOwner() {
		return nil
	}
	if memberId, ok := caller.SeesMember(); ok {
		return &memberId
	}
	// unreachable past the frame's check; a caller that sees neither reads a member no row names
	none := operator.Id{}
	return &none
}

// A bad request's refusal.
func computeApiBadRequest() *ComputeApiRefusal {
	return computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
}

// The body of a charge.
func computeChargeBodyOf(charge *model.ComputeCharge) *ComputeChargeBody {
	body := &ComputeChargeBody{
		ChargeId:        charge.ChargeId,
		Kind:            int16(charge.Kind),
		SubjectRef:      charge.SubjectRef,
		SidecarId:       charge.SidecarId,
		AgentId:         charge.AgentId,
		MemberId:        charge.MemberId,
		EnclaveId:       charge.EnclaveId,
		Provider:        charge.Provider,
		Units:           charge.Units,
		AmountNanoUsd:   charge.AmountNanoUsd,
		AbsorbedNanoUsd: charge.AbsorbedNanoUsd,
		OverrunNanoUsd:  charge.OverrunNanoUsd,
		StartTimeMs:     charge.StartTime.UnixMilli(),
		EndTimeMs:       charge.EndTime.UnixMilli(),
		SettleTimeMs:    charge.SettleTime.UnixMilli(),
	}
	if charge.CatalogId != nil {
		body.CatalogId = *charge.CatalogId
	}
	if charge.BindingBudget != nil && charge.OverrunNanoUsd > 0 {
		body.BindingBudget = *charge.BindingBudget
	}
	if charge.DeclaredId != nil {
		body.DeclaredId = *charge.DeclaredId
	}
	return body
}

// GET /compute/charges' handler over the ledger's settings, nil taking the defaults.
func NewComputeChargesHandler(settings *model.ComputeLedgerSettings) ComputeApiHandler {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		limit := settings.ChargesPageRowCount
		if text := request.Query.Get("limit"); text != "" {
			asked, err := strconv.Atoi(text)
			if err != nil || asked <= 0 || strconv.Itoa(asked) != text {
				return nil, computeApiBadRequest()
			}
			limit = min(limit, asked)
		}
		if limit <= 0 || settings.AnswerMaxRowCount < limit {
			return nil, computeApiRefusal(http.StatusRequestEntityTooLarge, ComputeApiRefusalTooLarge)
		}
		var after *model.ComputeChargesCursor
		if text := request.Query.Get("cursor"); text != "" {
			cursor, err := ParseComputeChargesCursor(text)
			if err != nil {
				return nil, computeApiBadRequest()
			}
			after = cursor
		}
		clock, err := env.Clock()
		if err != nil {
			return nil, err
		}
		db, err := env.Db()
		if err != nil {
			return nil, err
		}
		now := clock.Now()
		var page *model.ComputeChargesPage
		err = db.Tx(ctx, func(tx operator.DbTx) error {
			var err error
			page, err = model.ComputeChargesPageInTx(env, ctx, tx, &model.ComputeChargesPageArgs{
				NetworkId:   caller.NetworkId,
				MemberId:    computeApiViewMember(caller),
				After:       after,
				Limit:       limit,
				Since:       now.Add(-settings.ChargeRetention),
				SearchSince: now.Add(-settings.SearchChargeRetention),
			})
			return err
		}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
		if err != nil {
			return nil, err
		}
		answer := &ComputeChargesAnswer{Charges: []*ComputeChargeBody{}}
		for _, charge := range page.Charges {
			answer.Charges = append(answer.Charges, computeChargeBodyOf(charge))
		}
		if page.More && 0 < len(page.Charges) {
			last := page.Charges[len(page.Charges)-1]
			answer.NextCursor = ComputeChargesCursorText(&model.ComputeChargesCursor{StartTime: last.StartTime, ChargeId: last.ChargeId})
		}
		return answer, nil
	}
}

// The UTC month a statement names, YYYY-MM in its one form.
func computeStatementMonthOf(text string) (time.Time, bool) {
	month, err := time.ParseInLocation(computeStatementMonthLayout, text, time.UTC)
	if err != nil || month.Format(computeStatementMonthLayout) != text {
		return time.Time{}, false
	}
	return month, true
}

// The answer of a month's day rows, lots and reserved enclave months.
func ComputeStatementAnswerOf(month time.Time, days []*model.ComputeChargeDay, lots []*model.ComputeLot, reserves []*model.ComputeReserve) *ComputeStatementAnswer {
	answer := &ComputeStatementAnswer{
		Month:    month.UTC().Format(computeStatementMonthLayout),
		Rows:     []*ComputeStatementRowBody{},
		Lots:     []*ComputeStatementLotBody{},
		Reserves: []*ComputeReserveBody{},
	}
	for _, reserve := range reserves {
		if body := ComputeReserveBodyOf(reserve); body != nil {
			answer.Reserves = append(answer.Reserves, body)
		}
	}
	for _, day := range days {
		row := &ComputeStatementRowBody{
			Day:             day.Day.UTC().Format(computeStatementDayLayout),
			Kind:            int16(day.Kind),
			SidecarId:       day.SidecarId,
			AgentId:         day.AgentId,
			MemberId:        day.MemberId,
			Provider:        day.Provider,
			EnclaveId:       day.EnclaveId,
			Units:           day.Units,
			AmountNanoUsd:   day.AmountNanoUsd,
			RefundedNanoUsd: day.RefundedNanoUsd,
			Count:           day.Count,
		}
		if day.CatalogId != nil {
			row.CatalogId = *day.CatalogId
		}
		answer.Rows = append(answer.Rows, row)
	}
	millis := func(at *time.Time) *int64 {
		if at == nil {
			return nil
		}
		value := at.UnixMilli()
		return &value
	}
	for _, lot := range lots {
		answer.Lots = append(answer.Lots, &ComputeStatementLotBody{
			LotId:            lot.LotId,
			Kind:             int16(lot.Kind),
			Market:           int16(lot.Market),
			AmountNanoUsd:    lot.AmountNanoUsd,
			RemainingNanoUsd: lot.RemainingNanoUsd,
			CreateTimeMs:     lot.CreateTime.UnixMilli(),
			ExpireTimeMs:     millis(lot.ExpireTime),
			ReversedTimeMs:   millis(lot.ReversedTime),
			LapsedNanoUsd:    lot.LapsedNanoUsd,
			RefundedNanoUsd:  lot.RefundedNanoUsd,
		})
	}
	return answer
}

// GET /compute/statement's handler over the ledger's settings, nil taking the defaults.
func NewComputeStatementHandler(settings *model.ComputeLedgerSettings) ComputeApiHandler {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		month, ok := computeStatementMonthOf(request.Query.Get("month"))
		if !ok {
			return nil, computeApiBadRequest()
		}
		memberId := computeApiViewMember(caller)
		part, lotsAlone := request.Query["part"]
		if lotsAlone {
			if part[0] != ComputeStatementPartLots {
				return nil, computeApiBadRequest()
			}
			if memberId != nil {
				return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalMayNotSee)
			}
		}
		db, err := env.Db()
		if err != nil {
			return nil, err
		}
		var days []*model.ComputeChargeDay
		lots := []*model.ComputeLot{}
		var monthBefore *time.Time
		clock, err := env.Clock()
		if err != nil {
			return nil, err
		}
		var refundable map[operator.Id]*controller.ComputeLotRefundable
		// what a refund would return, for one who may ask for it
		readRefundable := func(tx operator.DbTx) (err error) {
			if computeApiMayRefund(caller) == nil {
				refundable, err = controller.ComputeLotsRefundableInTx(env, ctx, tx, settings, caller.NetworkId, lots, clock.Now())
			}
			return err
		}
		var extensions []*model.ComputeCreditClosed
		readExtensions := func(tx operator.DbTx, start time.Time) (err error) {
			extensions, err = model.ComputeCreditExtensionsInTx(env, ctx, tx, caller.NetworkId, start, month.AddDate(0, 1, 0))
			return err
		}
		var reserves []*model.ComputeReserve
		err = db.Tx(ctx, func(tx operator.DbTx) error {
			var err error
			lots, refundable, extensions, reserves = lots[:0], nil, nil, nil
			if lotsAlone {
				lots, monthBefore, err = model.ComputeLotsToMonthInTx(env, ctx, tx, caller.NetworkId, month, settings.LotsPageRowCount, settings.AnswerMaxRowCount)
				if err != nil {
					return err
				}
				start := time.Time{}
				if monthBefore != nil {
					// a month without lots is on this page too
					start = monthBefore.AddDate(0, 1, 0)
				}
				if err := readExtensions(tx, start); err != nil {
					return err
				}
				return readRefundable(tx)
			}
			days, err = model.ComputeStatementDaysInTx(env, ctx, tx, caller.NetworkId, memberId, month, settings.AnswerMaxRowCount)
			if err != nil {
				return err
			}
			if memberId != nil {
				// a Member's statement holds what counts to them; the lots and reserved months are the network's credit
				return nil
			}
			lots, err = model.ComputeStatementLotsInTx(env, ctx, tx, caller.NetworkId, month, settings.AnswerMaxRowCount-len(days))
			if err != nil {
				return err
			}
			reserves, err = model.ComputeStatementReservesInTx(ctx, tx, caller.NetworkId, month, settings.AnswerMaxRowCount-len(days)-len(lots))
			if err != nil {
				return err
			}
			if err := readExtensions(tx, month); err != nil {
				return err
			}
			return readRefundable(tx)
		}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
		if errors.Is(err, model.ErrComputeAnswerTooLarge) {
			return nil, computeApiRefusal(http.StatusRequestEntityTooLarge, ComputeApiRefusalTooLarge)
		}
		if err != nil {
			return nil, err
		}
		answer := ComputeStatementAnswerOf(month, days, lots, reserves)
		for _, extension := range extensions {
			answer.Extensions = append(answer.Extensions, &ComputeStatementExtensionBody{
				DayCount: extension.ExtendedDayCount, StartTimeMs: extension.StartTime.UnixMilli(), EndTimeMs: extension.EndTime.UnixMilli(),
			})
		}
		for _, lot := range answer.Lots {
			if back := refundable[lot.LotId]; back != nil {
				until := back.UntilTime.UnixMilli()
				lot.RefundableNanoUsd, lot.RefundUntilMs = &back.AmountNanoUsd, &until
			}
		}
		if lotsAlone {
			before := ""
			if monthBefore != nil {
				before = monthBefore.Format(computeStatementMonthLayout)
			}
			answer.PreviousLotMonth = &before
		}
		return answer, nil
	}
}
