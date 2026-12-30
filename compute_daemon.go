//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's compute methods (DESIGN-COMPUTE §9, §15.1, §15.3; BAL-M12-17): what `ur compute` (BAL-M12-18) and a
// remote-mode app's Compute() (BAL-M12-19) call, on desktop legs only, each acting on its call's network (§5.8's
// network rule) through its Sidecar's ComputeClient:
//
//	compute.balance          the balance, held, the state, auto-renew, may_buy and sales_open
//	compute.low              the newest compute_low notice, in full, or none
//	compute.tiers            six plans, prices, current subscription and resolved network
//	compute.paygo            the network's current limits, managed on the web
//	compute.checkout         a card checkout, or a confirmed subscription at the reviewed monthly price
//	compute.invoice          a crypto invoice for credits, paid separately in a wallet
//	compute.redeem           a promotion code: Confirm (D-CORE-13)
//	compute.reserve          change a month reservation with confirmation
//	compute.request          request a plan from a billing admin with confirmation
//	compute.needed           notify the device of a balance refusal
//	compute.not_now          dismiss the prompt for one action
//	compute.overruns         visible direct-call overruns and provider questions
//	compute.overruns.answer  a confirmed provider decision bound to its revision
//	compute.mismatches       the charges that disagree with this device's own count, and each one's dispute (§6.7)
//	compute.charges          a page of charges, named on the device
//	compute.statement        a month's statement, named on the device
//	compute.spend            §9.13's recent UTC spend and all-time totals by one dimension, named on the device
//	compute.refund           a Stripe lot's unspent part: Confirm, an act on money only a person takes
//	compute.budgets          this device's budgets and one agent's, with what is left of them here (budget_raises.go)
//	compute.budget.raise     kind 21 through the gate, approval_pending until a person decides
//
// Provider decisions, redemption, subscriptions, requests, reserve changes and refunds run only from a control call whose ur confirmed on /dev/tty or in an
// app's UI, never from mcp or hook; `ur compute redeem` also refuses a caller with a harness process among its
// ancestors (§9.11), which the command checks before it calls. A budget raise is not a Confirm method: kind 21's
// approval is the gate's, decided on an approval-capable device, and the caller's word adds nothing.
//
// A refusal api answered with a code is the reply, {"refusal": {"code", "retry_after_ms"}}, not an rpc error, so a
// surface prints the code and its fix without reading a message. Params are read strictly. A reply carries ids,
// numbers, the device's names and words, never a card, a token, a store receipt or a promotion code (I-7), which the
// reply walk holds it to. ur daemon registers the methods (BAL-M12-18's cmd_compute_methods.go); ur native-host relays
// none of them. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// The methods.
const (
	DaemonMethodComputeBalance       = "compute.balance"
	DaemonMethodComputeLow           = "compute.low"
	DaemonMethodComputeTiers         = "compute.tiers"
	DaemonMethodComputePaygo         = "compute.paygo"
	DaemonMethodComputeInvoice       = "compute.invoice"
	DaemonMethodComputeReserve       = "compute.reserve"
	DaemonMethodComputeRequest       = "compute.request"
	DaemonMethodComputeNotNow        = "compute.not_now"
	DaemonMethodComputeNeeded        = "compute.needed"
	DaemonMethodComputeCheckout      = "compute.checkout"
	DaemonMethodComputeRedeem        = "compute.redeem"
	DaemonMethodComputeCharges       = "compute.charges"
	DaemonMethodComputeStatement     = "compute.statement"
	DaemonMethodComputeSpend         = "compute.spend"
	DaemonMethodComputeRefund        = "compute.refund"
	DaemonMethodComputeBudgets       = "compute.budgets"
	DaemonMethodComputeBudgetRaise   = "compute.budget.raise"
	DaemonMethodComputeOverruns      = "compute.overruns"
	DaemonMethodComputeAnswerOverrun = "compute.overruns.answer"
	DaemonMethodComputeMismatches    = "compute.mismatches"
)

// Params that name the call's network alone.
type DaemonComputeParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
}

// The confirmed request carries the displayed revision, including zero on a first stop.
type DaemonComputeOverrunParams struct {
	Network string `json:"network,omitempty"`
	ComputeProviderDecision
}

// Arguments for compute.invoice.
type DaemonComputeInvoiceParams struct {
	Network string `json:"network,omitempty"`
	Usd     int64  `json:"usd"`
	Asset   string `json:"asset"`
}

// Arguments for compute.reserve.
type DaemonComputeReserveParams struct {
	Network   string `json:"network,omitempty"`
	EnclaveId Id     `json:"enclave_id"`
	On        *bool  `json:"on"`
}

// Arguments for compute.request.
type DaemonComputeRequestParams struct {
	Network string `json:"network,omitempty"`
	Action  string `json:"action"`
}

// Arguments for compute.not_now.
type DaemonComputeNotNowParams struct {
	Network string `json:"network,omitempty"`
	Action  string `json:"action"`
}

// Arguments for compute.needed.
type DaemonComputeNeededParams struct {
	Network string `json:"network,omitempty"`
	Action  string `json:"action"`
}

// compute.checkout's params: the purchase, as POST /compute/checkout takes it.
type DaemonComputeCheckoutParams struct {
	Review  *ComputeTierReview `json:"review,omitempty"`
	Network string             `json:"network,omitempty"`
	ComputeCheckoutArgs
}

// compute.redeem's params.
type DaemonComputeRedeemParams struct {
	Network string `json:"network,omitempty"`
	// The promotion code, as the person typed it; never logged.
	Code string `json:"code"`
}

// compute.charges's params.
type DaemonComputeChargesParams struct {
	Network string `json:"network,omitempty"`
	// The page's cursor, as the last page answered it; empty for the first.
	Cursor string `json:"cursor,omitempty"`
	// What api answered the person's own sign-in for this read (compute_view_command.go), taken only from the person
	// themself; empty for a read the daemon sends with its own token.
	Answer json.RawMessage `json:"answer,omitempty"`
}

// compute.statement's params.
type DaemonComputeStatementParams struct {
	Network string `json:"network,omitempty"`
	// YYYY-MM, UTC.
	Month string `json:"month"`
	// What api answered the person's own sign-in for this read (compute_view_command.go), taken only from the person
	// themself; empty for a read the daemon sends with its own token.
	Answer json.RawMessage `json:"answer,omitempty"`
	// The credits alone, whole months back from the month, as the service answers them.
	Lots bool `json:"lots,omitempty"`
}

// compute.budgets's params. Its reply is the device's []*ComputeBudgetRow.
type DaemonComputeBudgetsParams struct {
	Network string `json:"network,omitempty"`
	// An agent's id or its label on this device, for its budgets beside the device's own; empty for every agent's.
	Agent string `json:"agent,omitempty"`
}

// compute.spend's params.
type DaemonComputeSpendParams struct {
	Network string `json:"network,omitempty"`
	// provider, model, enclave, member or agent; empty for none.
	By string `json:"by,omitempty"`
	// What api answered the person's own sign-in for this read (compute_view_command.go), taken only from the person
	// themself; empty for a read the daemon sends with its own token.
	Answer json.RawMessage `json:"answer,omitempty"`
}

// compute.refund's params.
type DaemonComputeRefundParams struct {
	Network string `json:"network,omitempty"`
	LotId   *Id    `json:"lot_id"`
}

// compute.budget.raise's params: the raise, as ComputeClient.RaiseBudget takes it.
type DaemonComputeBudgetRaiseParams struct {
	Network string `json:"network,omitempty"`
	ComputeBudgetRaiseArgs
}

// A refusal api answered: its code and retry hint, never its text.
type DaemonComputeRefusal struct {
	Code         string `json:"code"`
	RetryAfterMs uint32 `json:"retry_after_ms,omitempty"`
	// For a purchase past a limit, the most that can be bought now.
	MaxNanoUsd int64 `json:"max_nano_usd,omitempty"`
}

// The reply of a call api refused with a code.
type DaemonComputeRefusalReply struct {
	Refusal *DaemonComputeRefusal `json:"refusal"`
}

// compute.low's reply: the newest notice, or none.
type DaemonComputeLowReply struct {
	Notice *ComputeLowNotice `json:"notice,omitempty"`
}

// What the compute methods act through: a nil Client takes the call's Sidecar's ComputeClient.
type DaemonComputeBackends struct {
	// Peer ancestry, evaluated by the control daemon outside the client lock.
	Personal func(context.Context, *DaemonCall) bool
	Client   func(sidecar *Sidecar) (*ComputeClient, error)
	// The charge mismatches a Sidecar kept (§6.7); nil reads its own watch.
	Mismatches func(sidecar *Sidecar) (*InferChargeMismatchesView, error)
}

// The params of a call that do not decode, or of an unbound call: the text names nothing they held.
var errDaemonComputeParams = errors.New("the compute params do not decode")

// A guided tier change names a single reviewed price on this network.
// Reject ambiguous or aliased keys even when the decoded values would
// happen to match the current offer. No retired setup field is admitted.
func daemonComputeCheckoutValid(body []byte) bool {
	fields, ok := computeUniqueFields(body, "network", "credits", "tier", "at_renewal", "renews_tier", "review")
	if !ok {
		return false
	}
	if fields["credits"] != nil {
		return fields["tier"] == nil && fields["review"] == nil && fields["at_renewal"] == nil && fields["renews_tier"] == nil
	}
	if fields["tier"] == nil {
		return false
	}
	review, ok := computeUniqueFields(fields["review"], "network_id", "network_plan", "tier", "month_nano_usd", "current", "at_renewal")
	if !ok || !daemonComputeHas(review, "network_id", "network_plan", "tier", "month_nano_usd", "current") {
		return false
	}
	// all that compute.tiers answers of the plan: a review is that answer again
	period, ok := computeUniqueFields(review["current"], "tier", "state", "market", "start_ms", "end_ms", "store_sidecar_id", "store_device",
		"next_tier", "next_start_ms")
	return ok && daemonComputeHas(period, "tier", "state", "market", "start_ms", "end_ms")
}

// Whether every one of the named fields was sent with the call.
func daemonComputeHas(fields map[string]json.RawMessage, names ...string) bool {
	return !slices.ContainsFunc(names, func(name string) bool { return fields[name] == nil })
}

// The daemon registers these methods for the call's selected network.
// Provider decisions, redemption, requests, reserves and refunds require confirmation.
func DaemonComputeMethods(backends *DaemonComputeBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonComputeBackends{}
	}
	clientOf := backends.Client
	if clientOf == nil {
		clientOf = func(sidecar *Sidecar) (*ComputeClient, error) {
			return sidecar.ComputeClient()
		}
	}
	mismatchesOf := backends.Mismatches
	if mismatchesOf == nil {
		mismatchesOf = (*Sidecar).InferChargeMismatchesView
	}
	// the params, strictly, and the call's client
	open := func(call *DaemonCall, params any) (*ComputeClient, error) {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, fmt.Errorf("%w: %w", errDaemonComputeParams, err)
		}
		if call.Sidecar == nil {
			return nil, fmt.Errorf("%w: no network's sidecar", errDaemonComputeParams)
		}
		return clientOf(call.Sidecar)
	}
	// a refusal with a code as the reply; any other error stands
	answer := func(result any, err error) (any, error) {
		var apiErr *SidecarApiError
		if errors.As(err, &apiErr) && apiErr.Code != "" {
			return &DaemonComputeRefusalReply{Refusal: &DaemonComputeRefusal{Code: apiErr.Code, RetryAfterMs: apiErr.RetryAfterMs, MaxNanoUsd: apiErr.MaxNanoUsd}}, nil
		}
		if err != nil {
			return nil, err
		}
		return result, nil
	}
	// whether the call is the person's own, at a terminal with no harness process above it
	personal := func(ctx context.Context, call *DaemonCall) bool {
		return call.Hello != nil && call.Hello.Mode == DaemonModeControl && call.Agent == nil && backends.Personal != nil && backends.Personal(ctx, call)
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodComputeBalance,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				client, err := open(call, &DaemonComputeParams{})
				if err != nil {
					return nil, err
				}
				if call.Hello != nil && call.Hello.Mode == DaemonModeControl && call.Agent == nil &&
					call.Hello.Agent == "" && call.Hello.Harness == "" && call.Hello.PeerPid > 0 &&
					backends.Personal != nil && backends.Personal(ctx, call) {
					return answer(client.BalanceView(ctx))
				}
				balance, err := client.Balance(ctx)
				// An agent's balance read carries no billing prompt, even on an Owner's device.
				if balance != nil {
					balance.StorageDeleteTime = nil
					balance.StorageReserve = nil
					balance.Reserves = nil
				}
				return answer(balance, err)
			},
		},
		{
			Name:    DaemonMethodComputeLow,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				client, err := open(call, &DaemonComputeParams{})
				if err != nil {
					return nil, err
				}
				return &DaemonComputeLowReply{Notice: client.LowNotice()}, nil
			},
		},
		{
			Name: DaemonMethodComputeTiers, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				tiers, err := client.Tiers(ctx)
				if err != nil {
					return answer(nil, err)
				}
				tiers.NetworkId = &call.NetworkId
				return tiers, nil
			},
		},
		{
			Name: DaemonMethodComputePaygo, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(client.Paygo(ctx))
			},
		},
		{
			Name: DaemonMethodComputeInvoice, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeInvoiceParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(client.Invoice(ctx, params.Usd, params.Asset))
			},
		},
		{
			Name: DaemonMethodComputeReserve, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeReserveParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if params.On == nil {
					return nil, errDaemonComputeParams
				}
				return answer(client.Reserve(ctx, params.EnclaveId, *params.On))
			},
		},
		{
			Name: DaemonMethodComputeRequest, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeRequestParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(struct{}{}, client.Request(ctx, params.Action))
			},
		},
		{
			Name: DaemonMethodComputeNotNow, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeNotNowParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				client.NotNow(params.Action)
				return struct{}{}, nil
			},
		},
		{
			Name: DaemonMethodComputeNeeded, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeNeededParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				client.Needed(params.Action)
				return struct{}{}, nil
			},
		},
		{
			Name:    DaemonMethodComputeCheckout,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !daemonComputeCheckoutValid(call.Params) {
					return nil, errDaemonComputeParams
				}
				params := &DaemonComputeCheckoutParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, errDaemonComputeUnconfirmed
				}
				if params.Tier != 0 {
					if !call.Confirmed || params.Review == nil || params.Review.NetworkId != call.NetworkId || params.Review.Tier != params.Tier {
						return nil, errDaemonComputeUnconfirmed
					}
					current, err := client.Tiers(ctx)
					if err != nil {
						return answer(nil, err)
					}
					current.NetworkId = &call.NetworkId
					review := current.ReviewOf(&params.ComputeCheckoutArgs)
					if !review.Same(params.Review) || !review.covers(&params.ComputeCheckoutArgs) {
						return nil, errDaemonComputeUnconfirmed
					}
				} else if params.Review != nil {
					return nil, errDaemonComputeParams
				}
				return answer(client.Checkout(ctx, &params.ComputeCheckoutArgs))
			},
		},
		{
			Name:    DaemonMethodComputeRedeem,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeRedeemParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(client.Redeem(ctx, params.Code))
			},
		},
		{
			Name:    DaemonMethodComputeOverruns,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil {
					return nil, ErrComputeProviderChoice
				}
				params := &DaemonComputeChargesParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(client.Overruns(ctx, params.Cursor))
			},
		},
		{
			Name:    DaemonMethodComputeAnswerOverrun,
			Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil {
					return nil, ErrComputeProviderChoice
				}
				params := &DaemonComputeOverrunParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				return answer(struct{}{}, client.AnswerOverrun(ctx, params.ComputeProviderDecision, SidecarActConfirmed))
			},
		},
		{
			// ids and counts this device kept, which status.infer answers for every network: no request leaves it
			Name:    DaemonMethodComputeMismatches,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonSocketParams(call, &DaemonComputeParams{}); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonComputeParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonComputeParams)
				}
				return mismatchesOf(call.Sidecar)
			},
		},
		{
			Name:    DaemonMethodComputeCharges,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeChargesParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if ctx, err = withComputeViewAnswer(ctx, computeChargesRoute, params.Answer, personal(ctx, call)); err != nil {
					return nil, err
				}
				return answer(client.Charges(ctx, params.Cursor))
			},
		},
		{
			Name:    DaemonMethodComputeStatement,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeStatementParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if params.Lots {
					return answer(client.StatementLots(ctx, params.Month))
				}
				if ctx, err = withComputeViewAnswer(ctx, computeStatementRoute, params.Answer, personal(ctx, call)); err != nil {
					return nil, err
				}
				return answer(client.Statement(ctx, params.Month))
			},
		},
		{
			Name:    DaemonMethodComputeSpend,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeSpendParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				by, err := ParseComputeSpendBy(params.By)
				if err != nil {
					return nil, err
				}
				person := personal(ctx, call)
				if ctx, err = withComputeViewAnswer(ctx, computeSpendRoute, params.Answer, person); err != nil {
					return nil, err
				}
				return answer(client.readRecentSpend(ctx, by, computeSpendReadOptions{personal: person}))
			},
		},
		{
			Name:    DaemonMethodComputeRefund,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeRefundParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if params.LotId == nil {
					return nil, fmt.Errorf("%w: a refund names its lot", errDaemonComputeParams)
				}
				return answer(client.Refund(ctx, *params.LotId))
			},
		},
		{
			// the caps bind this device's agents, which may read them (§16.4); they name no balance
			Name:    DaemonMethodComputeBudgets,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeBudgetsParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonComputeParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonComputeParams)
				}
				if params.Agent == "" {
					return answer(call.Sidecar.ComputeBudgets(nil))
				}
				agentId, err := call.Sidecar.computeBudgetAgent(params.Agent)
				if err != nil {
					return nil, err
				}
				return answer(call.Sidecar.ComputeBudgets(&agentId))
			},
		},
		{
			Name:    DaemonMethodComputeBudgetRaise,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeBudgetRaiseParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				result, err := client.RaiseBudget(ctx, &params.ComputeBudgetRaiseArgs)
				if err == nil && params.GrantId != nil && result.Outcome != ComputeBudgetRaiseUncertain {
					// the raise stands whatever becomes of the grant's own note of it
					store, storeErr := call.Sidecar.GatewayGrants()
					if storeErr == nil {
						storeErr = store.noteBudgetRaise(ctx, &params.ComputeBudgetRaiseArgs, result)
					}
					if storeErr != nil {
						call.Sidecar.log.Warningf("[infer]a raise is not noted on its gateway grant: %v", storeErr)
					}
				}
				return answer(result, err)
			},
		},
	}
}

// A Confirm method's handler reached without the person's confirmation, which the dispatcher refuses first: the
// handler refuses it again, so no path runs an act a person did not confirm.
var errDaemonComputeUnconfirmed = errors.New("this compute act needs a person's confirmation on /dev/tty or in an app")
