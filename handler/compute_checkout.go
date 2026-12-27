// POST /compute/checkout (DESIGN-COMPUTE §9.5, §9.11, §14.3, §48.7, §48.17; BAL-M12-08): api's Stripe Checkout route, registered with
// the api/compute frame (compute_api.go), which has checked by then that the caller may buy (§9.10: an Owner, a
// Billing admin or a member the policy grants compute:buy, from an untagged member device or the network's own
// credential), so no agent, MCP, tagged sidecar or enclave reaches it, and that the body is a JSON object of bounded
// size with no query beside it.
//
//	request   the device's ComputeCheckoutArgs, no other field: {"credits", "auto_renew", "below_nano_usd",
//	          "top_up_pack_credits", "month_limit_nano_usd", "tier"}: credits in §48.7's steps of $5, from $5 to $500 at
//	          a dollar a credit, with threshold turned on in the same act or not; or a compute tier alone (§48.6, §48.17:
//	          1 mini, 2 pro, 3 ultra), which replaces the network's Pro subscription on Stripe with proration
//	answer    {"url", "expire_time_ms"}: Stripe Checkout's hosted url, which the person opens in their browser; or
//	          {"changed": true} where the network's tier on Stripe moved to the one asked for in place, prorated, or
//	          was set to end and renews again (§48.6)
//	refusal   409 sales_closed (credits), plans_closed (a tier), balance_cap, daily_limit, monthly_on (the tier is on
//	          already and renews, or another member pays for the network's and changes it), card_declined (the plan's card
//	          did not pay a move to another tier, which left the plan as it was), plan_paid (a plan was just paid for on
//	          another page of the network's, so none is sold); balance_cap and daily_limit say the most
//	          they let through now, {"max_nano_usd"}, or the wait until they let any, "retry_after_ms"; 400 bad_request for credits
//	          off the steps, a tier not sold, or the monthly mode, which is the tiers now; 501 not_built for what
//	          auto-renew (BAL-M12-11) builds; 403 credential_refused for a caller whose mount names no paying member, and
//	          guest_sign_in_required for a person with no sign-in; 503 unavailable where the host holds no Stripe checkout
//	          or no payer key
//
// With "at_renewal" the tier holds from the plan's next renewal and nothing is charged now, "renews_tier" naming what the
// person saw it renew as (controller/compute_tier_renewal.go): answered {"changed": true, "start_ms"}, the renewal's time,
// or refused 409 plan_moved (another plan renews by now), plan_in_store or plan_payer (another member's card pays).
//
// A tier that a store bills is sold here as any other is (§48.6): the payment is taken where the person is.
//
// The session's url is answered once and logged nowhere; the card is Stripe's alone.

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// The auto-renew modes as the device's ComputeAutoRenewMode spells them.
const (
	computeCheckoutAutoRenewThreshold = "threshold"
	computeCheckoutAutoRenewMonthly   = "monthly"
)

func init() {
	RegisterComputeApiHandler(http.MethodPost, "/compute/checkout", NewComputeCheckoutHandler(nil, controller.ComputeRegisteredLedgerSecrets, controller.ComputeRegisteredStripeCheckout))
}

// The route's handler over the ledger's settings, nil taking the defaults, the host's secrets and its Stripe checkout
// as secrets and stripe answer them at each call.
func NewComputeCheckoutHandler(settings *model.ComputeLedgerSettings, secrets func() controller.ComputeLedgerSecrets, stripe func() controller.ComputeStripeCheckout) ComputeApiHandler {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
		body := struct {
			Credits           int64  `json:"credits"`
			AutoRenew         string `json:"auto_renew"`
			BelowNanoUsd      int64  `json:"below_nano_usd"`
			TopUpPackCredits  int64  `json:"top_up_pack_credits"`
			MonthLimitNanoUsd int64  `json:"month_limit_nano_usd"`
			Tier              int16  `json:"tier"`
			AtRenewal         bool   `json:"at_renewal"`
			RenewsTier        int16  `json:"renews_tier"`
		}{}
		decoder := json.NewDecoder(bytes.NewReader(request.Body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || decoder.More() {
			return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
		}
		var autoRenew model.ComputeAutoRenewMode
		switch body.AutoRenew {
		case "":
		case computeCheckoutAutoRenewThreshold:
			autoRenew = model.ComputeAutoRenewModeThreshold
		case computeCheckoutAutoRenewMonthly:
			autoRenew = model.ComputeAutoRenewModeMonthly
		default:
			return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
		}
		if caller.Guest {
			return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalGuestSignInRequired)
		}
		if caller.MemberId == nil {
			// the customer, card and mandate are a member's: a mount naming none has no payer to name
			return nil, computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
		}
		answer, err := controller.ComputeCheckout(env, ctx, settings, secrets(), stripe(), &controller.ComputeCheckoutRequest{
			NetworkId:         caller.NetworkId,
			MemberId:          *caller.MemberId,
			Credits:           body.Credits,
			AutoRenew:         autoRenew,
			BelowNanoUsd:      body.BelowNanoUsd,
			TopUpPackCredits:  body.TopUpPackCredits,
			MonthLimitNanoUsd: body.MonthLimitNanoUsd,
			Tier:              sidecar.ComputeTier(body.Tier),
			AtRenewal:         body.AtRenewal,
			RenewsTier:        sidecar.ComputeTier(body.RenewsTier),
		})
		switch {
		case errors.Is(err, controller.ErrComputeCheckoutArgs):
			return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
		case errors.Is(err, controller.ErrComputeLedgerSecretsUnset), errors.Is(err, controller.ErrComputeStripeUnavailable):
			return nil, computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable)
		case err != nil:
			return nil, err
		}
		switch answer.Refusal {
		case "":
		case controller.ComputeCheckoutRefusalNotBuilt:
			return nil, computeApiRefusal(http.StatusNotImplemented, ComputeApiRefusalNotBuilt)
		default:
			now := time.Time{}
			if answer.RetryTime != nil {
				clock, err := env.Clock()
				if err != nil {
					return nil, err
				}
				now = clock.Now()
			}
			return nil, ComputeApiLimitRefusal(string(answer.Refusal), answer.MaxNanoUsd, answer.RetryTime, now)
		}
		if answer.Changed {
			startMs := int64(0)
			if !answer.StartTime.IsZero() {
				startMs = answer.StartTime.UnixMilli()
			}
			return &struct {
				Changed bool  `json:"changed"`
				StartMs int64 `json:"start_ms,omitempty"`
			}{Changed: true, StartMs: startMs}, nil
		}
		session := answer.Session
		if session == nil || session.Url == "" || session.ExpireTime.IsZero() {
			return nil, errors.New("compute checkout: a session answered no url or expiry")
		}
		return &struct {
			Url          string `json:"url"`
			ExpireTimeMs int64  `json:"expire_time_ms"`
		}{
			Url:          session.Url,
			ExpireTimeMs: session.ExpireTime.UnixMilli(),
		}, nil
	}
}
