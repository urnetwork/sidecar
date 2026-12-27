// Any member may read usage. The web-only POST takes no payer, subscription
// or card from the request. Those come from sign-in and Stripe Checkout.
package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// Register the authenticated metered billing endpoints with the compute API.
func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/paygo", computePaygoHandler)
	RegisterComputeApiHandler(http.MethodPost, "/compute/paygo", computePaygoSetupHandler)
}

// Keep Stripe's identifiers and payer evidence off device surfaces.
type ComputePaygoBody struct {
	State               string `json:"state"`
	ThresholdNanoUsd    int64  `json:"threshold_nano_usd"`
	BlockNanoUsd        int64  `json:"block_nano_usd"`
	BillAtNanoUsd       int64  `json:"bill_at_nano_usd"`
	CapNanoUsd          int64  `json:"cap_nano_usd"`
	PeriodBlocksNanoUsd int64  `json:"period_blocks_nano_usd"`
	FirstPaid           bool   `json:"first_paid"`
	// why the last setup that a person finished isn't used (model.ComputePaygoRefusal)
	SetupRefused string `json:"setup_refused,omitempty"`
	CheckoutUrl  string `json:"checkout_url,omitempty"`
	// ComputeApiCaller.BuysSignedIn, in the state's own route alone; absent for every other caller.
	BuysSignedIn bool `json:"buys_signed_in,omitempty"`
}

// The public state shared with the tier listing.
func ComputePaygoBodyOf(settings *model.ComputeLedgerSettings, row *model.ComputePaygo) *ComputePaygoBody {
	return &ComputePaygoBody{State: row.State.String(), ThresholdNanoUsd: row.ThresholdNanoUsd, BlockNanoUsd: settings.PaygoBlockNanoUsd,
		BillAtNanoUsd: row.BillAtNanoUsd, CapNanoUsd: row.CapNanoUsd, PeriodBlocksNanoUsd: row.PeriodBlocksNanoUsd, FirstPaid: row.FirstPaid,
		SetupRefused: string(row.SetupRefused)}
}

// The web form receives only the applicable limits and payer rights.
// The POST still requires a fresh role check and a signed-in web session.
type computePaygoWebBody struct {
	*ComputePaygoBody
	MayManage             bool  `json:"may_manage"`
	SalesOpen             bool  `json:"sales_open"`
	FirstBillAtMaxNanoUsd int64 `json:"first_bill_at_max_nano_usd"`
	ThresholdMaxNanoUsd   int64 `json:"threshold_max_nano_usd"`
}

// Read the effective period even if no block has been added this month.
func computePaygoHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	settings := model.DefaultComputeLedgerSettings()
	row, err := controller.ComputePaygoOf(env, ctx, settings, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	answer := ComputePaygoBodyOf(settings, row)
	if caller.Credential == ComputeApiCredentialNetwork {
		return &computePaygoWebBody{
			ComputePaygoBody:      answer,
			MayManage:             computeApiMayRefund(caller) == nil,
			SalesOpen:             controller.ComputeRegisteredPaygoStripe() != nil && controller.ComputeSalesShown(env, ctx, caller.NetworkId),
			FirstBillAtMaxNanoUsd: settings.PaygoFirstBillAtMaxNanoUsd,
			ThresholdMaxNanoUsd:   settings.BalanceCapNanoUsd,
		}, nil
	}
	answer.BuysSignedIn = caller.BuysSignedIn()
	return answer, nil
}

// Require an explicit switch and reject ambiguous duplicate fields. An
// omitted limit keeps the current value. An explicit limit must be positive.
func computePaygoArgs(body []byte) (*controller.ComputePaygoChange, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	change := &controller.ComputePaygoChange{}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return nil, false
		}
		seen[key] = true
		var amount *int64
		switch key {
		case "on":
			value, err := decoder.Token()
			change.On, ok = value.(bool)
			if err != nil || !ok {
				return nil, false
			}
			continue
		case "threshold_nano_usd":
			amount = &change.ThresholdNanoUsd
		case "bill_at_nano_usd":
			amount = &change.BillAtNanoUsd
		case "cap_nano_usd":
			amount = &change.CapNanoUsd
		default:
			return nil, false
		}
		if err := decoder.Decode(amount); err != nil || *amount <= 0 {
			return nil, false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["on"] || !change.On && len(seen) != 1 {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return change, true
}

// On opens a setup session. Off takes effect immediately.
func computePaygoSetupHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	change, ok := computePaygoArgs(request.Body)
	if !ok || caller.MemberId == nil {
		return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
	}
	if change.On && caller.Guest {
		return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalGuestSignInRequired)
	}
	change.NetworkId = caller.NetworkId
	change.MemberId = *caller.MemberId
	settings := model.DefaultComputeLedgerSettings()
	url, err := controller.ComputePaygoSet(env, ctx, settings, change, controller.ComputeRegisteredPaygoStripe())
	switch {
	case errors.Is(err, controller.ErrComputePaygoArgs):
		return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
	case errors.Is(err, controller.ErrComputePaygoSuspended):
		return nil, computeApiRefusal(http.StatusConflict, "invoice_unpaid")
	case errors.Is(err, controller.ErrComputePaygoUnavailable):
		return nil, computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable)
	case err != nil:
		return nil, err
	}
	row, err := controller.ComputePaygoOf(env, ctx, settings, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	answer := ComputePaygoBodyOf(settings, row)
	answer.CheckoutUrl = url
	return answer, nil
}
