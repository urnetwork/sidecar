// Any member may read usage. The web-only POST takes no payer, subscription
// or card from the request. Those come from sign-in and Stripe Checkout.
package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"net/http"
)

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
	CheckoutUrl         string `json:"checkout_url,omitempty"`
}

// The public state shared with the tier listing.
func ComputePaygoBodyOf(settings *model.ComputeLedgerSettings, row *model.ComputePaygo) *ComputePaygoBody {
	return &ComputePaygoBody{State: row.State.String(), ThresholdNanoUsd: row.ThresholdNanoUsd, BlockNanoUsd: settings.PaygoBlockNanoUsd,
		BillAtNanoUsd: row.BillAtNanoUsd, CapNanoUsd: row.CapNanoUsd, PeriodBlocksNanoUsd: row.PeriodBlocksNanoUsd, FirstPaid: row.FirstPaid}
}

// Read the effective period even if no block has been added this month.
func computePaygoHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	settings := model.DefaultComputeLedgerSettings()
	row, err := controller.ComputePaygoOf(env, ctx, settings, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	return ComputePaygoBodyOf(settings, row), nil
}

// On opens a setup session. Off takes effect immediately.
func computePaygoSetupHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	body := struct {
		On               *bool `json:"on"`
		ThresholdNanoUsd int64 `json:"threshold_nano_usd"`
		BillAtNanoUsd    int64 `json:"bill_at_nano_usd"`
		CapNanoUsd       int64 `json:"cap_nano_usd"`
	}{}
	decoder := json.NewDecoder(bytes.NewReader(request.Body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || decoder.More() || body.On == nil || caller.MemberId == nil {
		return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
	}
	settings := model.DefaultComputeLedgerSettings()
	url, err := controller.ComputePaygoSet(env, ctx, settings, &controller.ComputePaygoChange{NetworkId: caller.NetworkId, MemberId: *caller.MemberId,
		On: *body.On, ThresholdNanoUsd: body.ThresholdNanoUsd, BillAtNanoUsd: body.BillAtNanoUsd, CapNanoUsd: body.CapNanoUsd}, controller.ComputeRegisteredPaygoStripe())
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
