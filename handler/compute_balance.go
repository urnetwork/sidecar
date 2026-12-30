// GET /compute/balance (DESIGN-COMPUTE §9.7, §9.9, §9.10, §14.3, Q-BAL-13; BAL-M12-15): the network's balance as a
// sidecar of it, or the network's own credential, may read it, registered with the api/compute frame (compute_api.go),
// which has checked the caller by then: every member device polls it for compute_low (§9.9), so any admitted sidecar
// reads it, while no agent's or MCP's credential does. What an agent learns of it is §7.5's compute_balance, the
// network's state alone, never these figures (BAL-M12-20).
//
//	answer  ComputeBalanceAnswer, the device's computeBalanceAnswer (sidecar/compute_client_api.go): available,
//	        held, the balance the states read, promo, §9.9's state by its word and the account's version, both
//	        auto-renew modes with whether threshold is off and why, whether this caller may buy (§9.10) and whether
//	        credits are on sale (Q-BAL-13), so the apps offer credit only where both hold, from low on the
//	        enclaves a suspension would stop and the indexer enclave's days left, the enclaves whose next month
//	        available can't cover within 3 days of its start (§48.13), the hosted store's retention
//	        reserve, null where the network has none (DESIGN-SECOND-PASS.md §48.11, §48.18): what it holds, the held
//	        bytes and target of its last hourly recompute, and whether the balance funded it, which `ur compute
//	        status`, T7, ST3 and the estimate before a write that adds more than 1 credit read, and the date the free
//	        balance expires once the rule is in force (DESIGN-SECOND-PASS.md §48.7, D-TIER-39), absent before
//	        ?with=period adds the period under way for a role that sees the network's spend (§9.10), and for the
//	        owner's own device on Community, which reads that spend too (compute_caller.go), and nothing for any other: its first day, whether it is the plan's, what was used in it and what is set aside, which are
//	        all the apps' compute bar needs besides the balance and the storage the plan includes, which the server's
//	        mount adds to the same read as `storage`, since the plans and what is stored are its own
//	        While suspended, the route also gives the earliest deletion date for hosted storage (§48.11).
//
// The figures are ids and typed numbers only (I-13): no card, customer or subscription id, the payer an opaque member
// id. Times are Unix milliseconds.

package handler

import (
	"context"
	"net/http"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/balance", NewComputeBalanceHandler(nil))
}

// GET /compute/balance's answer.
type ComputeBalanceAnswer struct {
	AvailableNanoUsd int64  `json:"available_nano_usd"`
	HeldNanoUsd      int64  `json:"held_nano_usd"`
	BalanceNanoUsd   int64  `json:"balance_nano_usd"`
	PromoNanoUsd     int64  `json:"promo_nano_usd"`
	State            string `json:"state"`
	Version          int64  `json:"version"`
	// When the account entered its state, Unix milliseconds: what a device sets an enclave's stop against (§11.11);
	// absent where no change of a state set it.
	StateTimeMs *int64                `json:"state_time_ms,omitempty"`
	AutoRenew   *ComputeAutoRenewBody `json:"auto_renew"`
	MayBuy      bool                  `json:"may_buy"`
	// ComputeApiCaller.BuysSignedIn; absent for every other caller.
	BuysSignedIn bool `json:"buys_signed_in,omitempty"`
	SalesOpen    bool `json:"sales_open"`
	// A device's, where api takes its owner's own sign-in for a purchase (OwnerSignsIn).
	OwnerSignIn      bool                       `json:"owner_sign_in,omitempty"`
	AtRiskEnclaveIds []operator.Id              `json:"at_risk_enclave_ids"`
	IndexerDaysLeft  *int64                     `json:"indexer_days_left,omitempty"`
	MonthsDue        []*ComputeMonthDueBody     `json:"months_due,omitempty"`
	UpdateTimeMs     int64                      `json:"update_time_ms"`
	StorageReserve   *ComputeStorageReserveBody `json:"storage_reserve"`
	// Unix milliseconds; absent outside a suspension.
	StorageDeleteTimeMs *int64 `json:"storage_delete_time_ms,omitempty"`
	// A verified owner or billing administrator with hosted bytes. A purchase grant alone never selects a recipient.
	StorageDeleteNotice bool `json:"storage_delete_notice,omitempty"`
	// The period under way; absent where it was not asked for and for a caller who does not see the network's spend.
	Period *ComputePeriodBody `json:"period,omitempty"`
	// When the free balance expires, Unix milliseconds (§48.7): T7's and `ur compute status`'s "Credits expire Dec 16,
	// 2027"; absent while the rule is off.
	CreditExpireTimeMs *int64 `json:"credit_expire_time_ms,omitempty"`
}

// The balance's period: used, set_aside and the balance's available are all there was to use in it.
type ComputePeriodBody struct {
	// midnight UTC of its first day
	StartTimeMs     int64 `json:"start_time_ms"`
	Plan            bool  `json:"plan"`
	UsedNanoUsd     int64 `json:"used_nano_usd"`
	SetAsideNanoUsd int64 `json:"set_aside_nano_usd"`
}

// What ?with= asks for beside the balance.
const ComputeBalanceWithPeriod = "period"

// An enclave whose reserved month ends within MonthReserveWarning, what its next month needs and available can't cover
// (§48.13). The device names the enclave.
type ComputeMonthDueBody struct {
	EnclaveId   operator.Id `json:"enclave_id"`
	NeedNanoUsd int64       `json:"need_nano_usd"`
	PeriodEndMs int64       `json:"period_end_ms"`
}

// The balance's storage_reserve.
type ComputeStorageReserveBody struct {
	AmountNanoUsd int64 `json:"amount_nano_usd"`
	HeldBytes     int64 `json:"held_bytes"`
	TargetNanoUsd int64 `json:"target_nano_usd"`
	Funded        bool  `json:"funded"`
}

// The answer of a balance, its auto-renew and the caller's rights.
func ComputeBalanceAnswerOf(balance *controller.ComputeBalanceState, autoRenew *controller.ComputeAutoRenewState, mayBuy bool, salesOpen bool) *ComputeBalanceAnswer {
	answer := &ComputeBalanceAnswer{
		AvailableNanoUsd: balance.AvailableNanoUsd,
		HeldNanoUsd:      max(0, balance.HeldNanoUsd),
		BalanceNanoUsd:   balance.BalanceNanoUsd,
		PromoNanoUsd:     max(0, balance.PromoNanoUsd),
		State:            balance.State.String(),
		Version:          max(0, balance.Version),
		AutoRenew:        ComputeAutoRenewBodyOf(autoRenew),
		MayBuy:           mayBuy,
		SalesOpen:        salesOpen,
		AtRiskEnclaveIds: append([]operator.Id{}, balance.AtRiskEnclaveIds...),
		IndexerDaysLeft:  balance.IndexerDaysLeft,
	}
	for _, month := range balance.MonthsDue {
		answer.MonthsDue = append(answer.MonthsDue, &ComputeMonthDueBody{
			EnclaveId: month.EnclaveId, NeedNanoUsd: month.NeedNanoUsd, PeriodEndMs: month.PeriodEnd.UnixMilli(),
		})
	}
	if !balance.UpdateTime.IsZero() {
		answer.UpdateTimeMs = balance.UpdateTime.UnixMilli()
	}
	if balance.StateTime != nil {
		stateTimeMs := balance.StateTime.UnixMilli()
		answer.StateTimeMs = &stateTimeMs
	}
	if balance.StorageDeleteTime != nil {
		deleteTimeMs := balance.StorageDeleteTime.UnixMilli()
		answer.StorageDeleteTimeMs = &deleteTimeMs
	}
	if reserve := balance.StorageReserve; reserve != nil {
		answer.StorageReserve = &ComputeStorageReserveBody{
			AmountNanoUsd: max(0, reserve.AmountNanoUsd),
			HeldBytes:     max(0, reserve.HeldBytes),
			TargetNanoUsd: max(0, reserve.TargetNanoUsd),
			Funded:        reserve.Funded,
		}
	}
	if period := balance.Period; period != nil {
		answer.Period = &ComputePeriodBody{
			StartTimeMs: period.StartTime.UnixMilli(), Plan: period.Plan,
			UsedNanoUsd: max(0, period.UsedNanoUsd), SetAsideNanoUsd: max(0, period.SetAsideNanoUsd),
		}
	}
	if balance.CreditExpireTime != nil {
		expire := balance.CreditExpireTime.UnixMilli()
		answer.CreditExpireTimeMs = &expire
	}
	return answer
}

// Select the same billing contacts as the mail warning. Older servers
// can supply the date alone, which does not authorize a device prompt.
func (self *ComputeBalanceAnswer) forCaller(caller *ComputeApiCaller) *ComputeBalanceAnswer {
	self.BuysSignedIn = caller.BuysSignedIn()
	self.StorageDeleteNotice = self.StorageDeleteTimeMs != nil && self.State == model.ComputeAccountStateSuspended.String() &&
		self.StorageReserve != nil && 0 < self.StorageReserve.HeldBytes &&
		caller.managesBilling()
	self.OwnerSignIn = caller.OwnerSignsIn()
	return self
}

// The route's handler over the ledger's settings, nil taking the defaults.
func NewComputeBalanceHandler(settings *model.ComputeLedgerSettings) ComputeApiHandler {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		read := controller.ComputeBalanceOf
		if with, asked := request.Query["with"]; asked {
			if with[0] != ComputeBalanceWithPeriod {
				return nil, computeApiBadRequest()
			}
			if caller.SeesNetwork() || caller.readsAsOwner() {
				read = controller.ComputeBalanceWithPeriodOf
			}
		}
		balance, err := read(env, ctx, controller.ComputeCreditTermsOf(settings), caller.NetworkId)
		if err != nil {
			return nil, err
		}
		autoRenew, err := controller.ComputeAutoRenew(env, ctx, settings, caller.NetworkId)
		if err != nil {
			return nil, err
		}
		return ComputeBalanceAnswerOf(balance, autoRenew, caller.MayBuy(), controller.ComputeSalesShown(env, ctx, caller.NetworkId)).forCaller(caller), nil
	}
}
