// GET and POST /compute/reserve (DESIGN-SECOND-PASS.md §48.17's routes, §48.13; D-TIER-6, D-TIER-15;
// tier-month-reserve-shapes): an enclave's month reserve, registered with the api/compute frame (compute_api.go), which
// has checked the caller by then: the GET from any member device or the network's credential, the POST from an
// untagged member device alone, never an agent's, an enclave's or a tagged sidecar's, nor the network's credential.
//
//	GET       ?enclave_id= optional: the network's months, or one enclave's, open first, then the newest, up to
//	          ReserveListMaxCount: each its enclave, period, amount, what it drew and returned, what it has left,
//	          whether it renews and whether it is open
//	POST      {"enclave_id", "on"}: on reserves the enclave's next 30 days at its pinned price where available covers
//	          them, renewing at the period's end; off ends its open month and returns what it hasn't paid for to the
//	          balance, and with none open is kept all the same, so no renewal reserves one. Only the enclave's
//	          sponsor's device, or for the network's indexer enclave an Owner's or an Admin's, may change it. An agent
//	          turns a reserve on only through its start's approval (kind 19), whose caller reserves it
//	          (controller.ComputeEnclaveReserveMonth), never through this route
//	answer    the enclave's month as it stands, null where it has none open; where available can't cover the month,
//	          nothing moves and the answer says so, "unfunded" with what the month needs and what available had, which
//	          the device turns into the upsell sheet (§48.15)
//	refusal   404 enclave_unknown where ENC holds no such enclave in the network; 403 role_required for another
//	          member's enclave; 409 enclave_stopped for an enclave that no longer stands; 400 bad_request for a body
//	          that names no enclave
//
// Figures are ids and typed numbers only; times are Unix milliseconds.

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/protocol/bridge"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// Install the read and write handlers on the shared compute router.
func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/reserve", NewComputeReserveHandler(nil))
	RegisterComputeApiHandler(http.MethodPost, "/compute/reserve", NewComputeSetReserveHandler(nil))
}

// The route's refusal codes.
const (
	// ENC holds no such enclave in the caller's network.
	ComputeApiRefusalEnclaveUnknown = "enclave_unknown"
	// The enclave no longer stands to reserve a month for.
	ComputeApiRefusalEnclaveStopped = "enclave_stopped"
)

// The route's settings (QD-702).
type ComputeReserveRouteSettings struct {
	// The most months a GET answers: 100.
	ReserveListMaxCount int
}

// The defaults, the only place one is set.
func DefaultComputeReserveRouteSettings() *ComputeReserveRouteSettings {
	return &ComputeReserveRouteSettings{
		ReserveListMaxCount: 100,
	}
}

// One month as the route answers it.
type ComputeReserveBody struct {
	ReserveId       operator.Id `json:"reserve_id"`
	EnclaveId       operator.Id `json:"enclave_id"`
	PeriodStartMs   int64       `json:"period_start_ms"`
	PeriodEndMs     int64       `json:"period_end_ms"`
	AmountNanoUsd   int64       `json:"amount_nano_usd"`
	DrawnNanoUsd    int64       `json:"drawn_nano_usd"`
	ReturnedNanoUsd int64       `json:"returned_nano_usd"`
	LeftNanoUsd     int64       `json:"left_nano_usd"`
	EndTimeMs       int64       `json:"end_time_ms,omitempty"`
	// The source's word: person, tier_renewal, balance_renewal.
	Source string `json:"source"`
	Renew  bool   `json:"renew"`
	Open   bool   `json:"open"`
}

// GET /compute/reserve's answer.
type ComputeReserveListAnswer struct {
	Reserves []*ComputeReserveBody `json:"reserves"`
}

// POST /compute/reserve's body.
type ComputeReserveChange struct {
	EnclaveId *operator.Id `json:"enclave_id"`
	On        *bool        `json:"on"`
}

// POST /compute/reserve's answer.
type ComputeReserveChangeAnswer struct {
	// The enclave's open month after the change; nil where it has none.
	Reserve *ComputeReserveBody `json:"reserve"`
	// What an off returned to the balance now.
	ReturnedNanoUsd int64 `json:"returned_nano_usd"`
	// An on that available could not cover: nothing moved; what the month needs and what available had.
	Unfunded         bool  `json:"unfunded"`
	NeedNanoUsd      int64 `json:"need_nano_usd"`
	AvailableNanoUsd int64 `json:"available_nano_usd"`
}

// The route's body of reserve.
func ComputeReserveBodyOf(reserve *model.ComputeReserve) *ComputeReserveBody {
	if reserve == nil || reserve.EnclaveId == nil {
		return nil
	}
	body := &ComputeReserveBody{
		ReserveId:     reserve.ReserveId,
		EnclaveId:     *reserve.EnclaveId,
		PeriodStartMs: reserve.PeriodStart.UnixMilli(),
		AmountNanoUsd: max(0, reserve.AmountNanoUsd),
		DrawnNanoUsd:  max(0, reserve.DrawnNanoUsd),
		LeftNanoUsd:   reserve.LeftNanoUsd(),
		Source:        reserve.Source.String(),
		Renew:         reserve.Renew,
		Open:          reserve.EndTime == nil,
	}
	if reserve.PeriodEnd != nil {
		body.PeriodEndMs = reserve.PeriodEnd.UnixMilli()
	}
	if reserve.ReturnedNanoUsd != nil {
		body.ReturnedNanoUsd = max(0, *reserve.ReturnedNanoUsd)
	}
	if reserve.EndTime != nil {
		body.EndTimeMs = reserve.EndTime.UnixMilli()
	}
	return body
}

// GET's handler, nil settings taking the defaults.
func NewComputeReserveHandler(routeSettings *ComputeReserveRouteSettings) ComputeApiHandler {
	if routeSettings == nil {
		routeSettings = DefaultComputeReserveRouteSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		var enclaveId *operator.Id
		if value := request.Query.Get("enclave_id"); value != "" {
			var id operator.Id
			if err := id.UnmarshalJSON([]byte(strconv.Quote(value))); err != nil {
				return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
			}
			enclaveId = &id
		}
		reserves, err := model.ComputeEnclaveReservesOfNetwork(env, ctx, caller.NetworkId, enclaveId, routeSettings.ReserveListMaxCount)
		if err != nil {
			return nil, err
		}
		answer := &ComputeReserveListAnswer{Reserves: []*ComputeReserveBody{}}
		for _, reserve := range reserves {
			if body := ComputeReserveBodyOf(reserve); body != nil {
				answer.Reserves = append(answer.Reserves, body)
			}
		}
		return answer, nil
	}
}

// Whether caller may change the month of the enclave facts names: its sponsor's device, or for the network's indexer
// enclave an Owner's or an Admin's.
func computeReserveMayChange(caller *ComputeApiCaller, facts *model.ComputeEnclaveReserveFacts) bool {
	if caller.SidecarId != nil && *caller.SidecarId == facts.SponsorSidecarId {
		return true
	}
	return facts.Indexer() && caller.hasRole(bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN)
}

// The setting is naturally idempotent per enclave. The ledger serializes a change under the network fence,
// reuses an existing open month and returns the balance only on the first transition to off.
func NewComputeSetReserveHandler(settings *model.ComputeLedgerSettings) ComputeApiHandler {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		change := &ComputeReserveChange{}
		decoder := json.NewDecoder(bytes.NewReader(request.Body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(change); err != nil || change.On == nil || change.EnclaveId == nil || *change.EnclaveId == (operator.Id{}) {
			return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
		}
		facts, err := controller.ComputeEnclaveReserveFacts(env, ctx, caller.NetworkId, *change.EnclaveId)
		if err != nil {
			return nil, err
		}
		if facts == nil {
			return nil, computeApiRefusal(http.StatusNotFound, ComputeApiRefusalEnclaveUnknown)
		}
		if !computeReserveMayChange(caller, facts) {
			return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalRoleRequired)
		}
		if !*change.On {
			ended, err := controller.ComputeEnclaveReserveOff(env, ctx, settings, caller.NetworkId, *change.EnclaveId)
			if err != nil {
				return nil, err
			}
			return &ComputeReserveChangeAnswer{ReturnedNanoUsd: max(0, ended.ReturnedNanoUsd)}, nil
		}
		// ENC's state numbers: a month is reserved only for an enclave that is starting or running
		if facts.Removed || 7 <= facts.State {
			return nil, computeApiRefusal(http.StatusConflict, ComputeApiRefusalEnclaveStopped)
		}
		answer, err := controller.ComputeEnclaveReserveMonth(env, ctx, settings, &controller.ComputeEnclaveReserveRequest{
			NetworkId: caller.NetworkId, EnclaveId: *change.EnclaveId, PricePerHourNanoUsd: facts.PricePerHourNanoUsd,
			Source: model.ComputeReserveSourcePerson, Renew: true,
		})
		if err != nil {
			return nil, err
		}
		return &ComputeReserveChangeAnswer{
			Reserve: ComputeReserveBodyOf(answer.Reserve), Unfunded: answer.Unfunded,
			NeedNanoUsd: max(0, answer.NeedNanoUsd), AvailableNanoUsd: answer.AvailableNanoUsd,
		}, nil
	}
}
