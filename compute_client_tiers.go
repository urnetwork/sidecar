//go:build !ios_extension && !sidecar_http

// A person's compute actions. All use the selected network's current
// device session and the same bounded transport as its balance.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"slices"
)

// What the network set aside to keep its files.
type ComputeStorageReserve struct {
	AmountNanoUsd int64 `json:"amount_nano_usd"`
	HeldBytes     int64 `json:"held_bytes"`
	TargetNanoUsd int64 `json:"target_nano_usd"`
	Funded        bool  `json:"funded"`
}

// An enclave's month, open or already returned.
type ComputeReserve struct {
	ReserveId       Id     `json:"reserve_id"`
	EnclaveId       Id     `json:"enclave_id"`
	PeriodStartMs   int64  `json:"period_start_ms"`
	PeriodEndMs     int64  `json:"period_end_ms"`
	AmountNanoUsd   int64  `json:"amount_nano_usd"`
	DrawnNanoUsd    int64  `json:"drawn_nano_usd"`
	ReturnedNanoUsd int64  `json:"returned_nano_usd"`
	LeftNanoUsd     int64  `json:"left_nano_usd"`
	EndTimeMs       int64  `json:"end_time_ms,omitempty"`
	Source          string `json:"source"`
	Renew           bool   `json:"renew"`
	Open            bool   `json:"open"`
}

// On a shortfall the existing reserve and available balance are unchanged.
type ComputeReserveResult struct {
	Reserve          *ComputeReserve `json:"reserve"`
	ReturnedNanoUsd  int64           `json:"returned_nano_usd"`
	Unfunded         bool            `json:"unfunded"`
	NeedNanoUsd      int64           `json:"need_nano_usd"`
	AvailableNanoUsd int64           `json:"available_nano_usd"`
}

// The actual share of all input served from cache. A zero denominator
// carries no measurement. The product is exact even for lifetime totals.
func (self ComputeUnits) CacheUseBasisPoints() *int64 {
	if self.InputTokens <= 0 || self.CachedTokens < 0 || self.CachedTokens > self.InputTokens {
		return nil
	}
	hi, lo := bits.Mul64(uint64(self.CachedTokens), 10000)
	value, _ := bits.Div64(hi, lo, uint64(self.InputTokens))
	points := int64(value)
	return &points
}

// Get a read or send a typed change. No route accepts caller-selected
// identity or an arbitrary URL.
func (self *ComputeClient) planCall(ctx context.Context, path string, operation string, body any, result any) error {
	return self.planQuery(ctx, path, nil, operation, body, result)
}

// As planCall, with a query.
func (self *ComputeClient) planQuery(ctx context.Context, path string, query url.Values, operation string, body any, result any) error {
	api, err := self.api()
	if err != nil {
		return err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	return api.sendJson(ctx, &sidecarApiRequest{
		route: method + " " + path, operation: operation, method: method, url: api.computeUrl(path, query), bearer: true,
	}, body, result)
}

// A host that can name the device a store sold the network's plan on (§48.6).
type computeStoreDeviceNamer interface {
	// The name the network's config gives sidecarId; empty where it gives none, or this device doesn't hold the head.
	computeStoreDeviceName(sidecarId Id) string
}

// See computeStoreDeviceNamer.
func (self *Sidecar) computeStoreDeviceName(sidecarId Id) string {
	if authority, ok := self.authority().(SidecarClientNameAuthority); ok {
		return authority.ClientNames()[sidecarId]
	}
	return ""
}

// The current network and the six plans, with a live catalog.
func (self *ComputeClient) Tiers(ctx context.Context) (*ComputeTiers, error) {
	answer := &ComputeTiers{}
	if err := self.planCall(ctx, "/compute/tiers", "compute_tiers", nil, answer); err != nil {
		return nil, err
	}
	if err := answer.check(); err != nil {
		return nil, err
	}
	if period := answer.Period; period != nil {
		// a device's name is the network's own config's, so the server's word for one is dropped
		period.StoreDevice = ""
		if namer, ok := self.host.(computeStoreDeviceNamer); ok && period.StoreSidecarId != nil {
			period.StoreDevice = namer.computeStoreDeviceName(*period.StoreSidecarId)
		}
	}
	return answer, nil
}

// The answer to one who is signed in, whole.
func (self *ComputeTiers) check() error {
	order := []string{"community", "network_pro", "mini", "pro", "ultra", "team"}
	if len(self.Plans) != len(order) || self.NetworkPlan == "" || self.Paygo == nil || len(self.PriceList) == 0 || self.PriceList[0] != '{' || !json.Valid(self.PriceList) {
		return computeReplyError("GET /compute/tiers", "incomplete network or catalog")
	}
	for i, plan := range self.Plans {
		if plan == nil || plan.Plan != order[i] || plan.MonthNanoUsd < 0 || plan.ComputeCredits < 0 || plan.GrantNanoUsd < 0 ||
			plan.IncludedSeats < 0 || plan.SeatMonthNanoUsd < 0 || plan.SeatYearNanoUsd < 0 || plan.TransferTibNanoUsd < 0 {
			return computeReplyError("GET /compute/tiers", "invalid plan or order")
		}
	}
	return nil
}

// Open a Stripe subscription or change it in place. A plan another store
// bills doesn't stop it: api adds that plan's paid days to this one (§48.6).
func (self *ComputeClient) Subscribe(ctx context.Context, tier string) (*ComputeCheckout, error) {
	level, ok := ParseComputeTier(tier)
	if !ok {
		return nil, computeArgsError(computeCheckoutRoute, "unknown tier")
	}
	return self.Checkout(ctx, &ComputeCheckoutArgs{Tier: level})
}

// Fix the number of credit steps before a
// local request or a call to a paired daemon. The invoice rail has a
// lower maximum than card purchases.
func ComputeInvoiceQuantity(settings *ComputeClientSettings, usd int64, asset string) (int64, error) {
	if settings != nil && ComputeCreditsSold(settings, usd) && slices.Contains(ComputeInvoiceAssets(), asset) {
		quantity := usd * computeCreditNanoUsd / settings.CreditStepNanoUsd
		if settings.CryptoStepMinCount <= quantity && quantity <= settings.CryptoStepMaxCount {
			return quantity, nil
		}
	}
	return 0, computeArgsError("POST /compute/credits/crypto", "invalid asset or amount")
}

// A paired peer must send one object with exact, unique field names.
// Never accept an additional invoice field or an ambiguous purchase.
func computeUniqueFields(body []byte, keys ...string) (map[string]json.RawMessage, bool) {
	return computeFieldsWithNull(body, "", keys...)
}

// Only the named field can be null. A reserve may be absent after
// releasing an enclave's month or refusing an unfunded request.
func computeFieldsWithNull(body []byte, nullable string, keys ...string) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || !slices.Contains(keys, name) || fields[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || name != nullable && bytes.Equal(value, []byte("null")) {
			return nil, false
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	_, err := decoder.Token()
	return fields, err == io.EOF
}

// Match the display fields to the reviewed purchase.
// A refusal carries only its structured code, an optional wait time and the
// most that can be bought now.
// Never pass through raw daemon JSON or a decoder's copy of a field name.
func ReadComputeInvoice(body []byte, asset string, quantity int64) (*ComputeInvoice, error) {
	route := "POST /compute/credits/crypto"
	invalid := computeReplyError(route, "invoice does not match the purchase")
	fields, ok := computeUniqueFields(body, "intent_id", "asset", "quantity", "network", "network_warning", "amount", "address", "memo", "uri", "expires_at", "refusal")
	if !ok {
		return nil, invalid
	}
	if raw := fields["refusal"]; raw != nil {
		if len(fields) != 1 {
			return nil, invalid
		}
		refusal, ok := computeUniqueFields(raw, "code", "retry_after_ms", "max_nano_usd")
		if !ok {
			return nil, invalid
		}
		code := sidecarApiCodeOf(refusal["code"])
		var wait uint32
		var most int64
		if code == "" || refusal["retry_after_ms"] != nil && json.Unmarshal(refusal["retry_after_ms"], &wait) != nil ||
			refusal["max_nano_usd"] != nil && (json.Unmarshal(refusal["max_nano_usd"], &most) != nil || most < 0) {
			return nil, invalid
		}
		return nil, &SidecarApiError{Route: route, Code: code, RetryAfterMs: wait, MaxNanoUsd: most}
	}
	answer := &ComputeInvoice{}
	if json.Unmarshal(body, answer) != nil || answer.Asset != asset || answer.Quantity != quantity || quantity <= 0 ||
		answer.Address == "" || answer.Amount == "" || answer.IntentId == "" || answer.Network == "" || answer.NetworkWarning == "" || answer.ExpiresAt.IsZero() {
		return nil, invalid
	}
	return answer, nil
}

// A crypto invoice displays instructions only. This route neither pays
// the invoice nor submits an agent purchase.
func (self *ComputeClient) Invoice(ctx context.Context, usd int64, asset string) (*ComputeInvoice, error) {
	quantity, err := ComputeInvoiceQuantity(self.settings, usd, asset)
	if err != nil {
		return nil, err
	}
	args := struct {
		Asset    string `json:"asset"`
		Quantity int64  `json:"quantity"`
	}{Asset: asset, Quantity: quantity}
	var answer json.RawMessage
	if err := self.planCall(ctx, "/compute/credits/crypto", "compute_invoice", &args, &answer); err != nil {
		return nil, err
	}
	return ReadComputeInvoice(answer, asset, quantity)
}

// Report whether the read is a meter state with nonnegative usage.
func (self *ComputePaygo) Valid() bool {
	return self != nil && slices.Contains([]string{"on", "off", "suspended"}, self.State) &&
		self.ThresholdNanoUsd >= 0 && self.BlockNanoUsd >= 0 && self.BillAtNanoUsd >= 0 &&
		self.CapNanoUsd >= 0 && self.PeriodBlocksNanoUsd >= 0
}

// The meter's current state, limits and monthly total.
func (self *ComputeClient) Paygo(ctx context.Context) (*ComputePaygo, error) {
	answer := &ComputePaygo{}
	if err := self.planCall(ctx, "/compute/paygo", "compute_paygo", nil, answer); err != nil {
		return nil, err
	}
	if !answer.Valid() {
		return nil, computeReplyError("GET /compute/paygo", "invalid meter state")
	}
	return answer, nil
}

// Check the reply against the enclave and choice.
// A completed release states what it returned, even if zero. A missing
// response must never be presented as a successful release.
func ReadComputeReserve(body []byte, enclaveId Id, on bool) (*ComputeReserveResult, error) {
	fields, ok := computeFieldsWithNull(body, "reserve", "reserve", "returned_nano_usd", "unfunded", "need_nano_usd", "available_nano_usd")
	answer := &ComputeReserveResult{}
	if !ok || !on && fields["returned_nano_usd"] == nil || json.Unmarshal(body, answer) != nil || !answer.matches(enclaveId, on) {
		return nil, computeReplyError("POST /compute/reserve", "reserve did not match the request")
	}
	return answer, nil
}

// An off returns any unused balance. An unfunded on reserves nothing.
func (self *ComputeReserveResult) matches(enclaveId Id, on bool) bool {
	if self == nil || enclaveId == (Id{}) || self.ReturnedNanoUsd < 0 || self.NeedNanoUsd < 0 {
		return false
	}
	if !on {
		return self.Reserve == nil && !self.Unfunded && self.NeedNanoUsd == 0
	}
	if self.ReturnedNanoUsd != 0 {
		return false
	}
	if self.Unfunded {
		return self.Reserve == nil && self.NeedNanoUsd > 0
	}
	return self.Reserve != nil && self.Reserve.EnclaveId == enclaveId && self.Reserve.Open
}

// Start or end a month of the caller's enclave.
func (self *ComputeClient) Reserve(ctx context.Context, enclaveId Id, on bool) (*ComputeReserveResult, error) {
	if enclaveId == (Id{}) {
		return nil, computeArgsError("POST /compute/reserve", "missing enclave")
	}
	args := struct {
		EnclaveId Id   `json:"enclave_id"`
		On        bool `json:"on"`
	}{EnclaveId: enclaveId, On: on}
	var body json.RawMessage
	if err := self.planCall(ctx, "/compute/reserve", "compute_reserve", &args, &body); err != nil {
		return nil, err
	}
	answer, err := ReadComputeReserve(body, enclaveId, on)
	if err != nil {
		return nil, err
	}
	if answer.Unfunded {
		self.Needed(ComputeActionEnclave)
	} else {
		self.Refresh()
	}
	return answer, nil
}

// What is left of the enclave's open month, which is set aside for it alone: zero where it has none. This reads the
// network's ledger and changes nothing there.
func (self *ComputeClient) EnclaveMonthLeft(ctx context.Context, enclaveId Id) (int64, error) {
	if enclaveId == (Id{}) {
		return 0, computeArgsError("GET /compute/reserve", "missing enclave")
	}
	answer := struct {
		Reserves []*ComputeReserve `json:"reserves"`
	}{}
	query := url.Values{"enclave_id": []string{enclaveId.String()}}
	if err := self.planQuery(ctx, "/compute/reserve", query, "compute_reserves", nil, &answer); err != nil {
		return 0, err
	}
	if answer.Reserves == nil {
		return 0, computeReplyError("GET /compute/reserve", "no list of months")
	}
	for _, row := range answer.Reserves {
		if row != nil && row.Open && row.EnclaveId == enclaveId {
			if row.LeftNanoUsd < 0 {
				return 0, computeReplyError("GET /compute/reserve", "a negative month")
			}
			return row.LeftNanoUsd, nil
		}
	}
	return 0, nil
}

// Only the person's balance view includes enclave ids. An older API or
// a restricted device can return just the storage reserve.
func (self *ComputeClient) BalanceView(ctx context.Context) (*ComputeBalance, error) {
	return self.readBalanceWith(ctx, func(ctx context.Context, balance *ComputeBalance) error {
		answer := struct {
			Reserves []*ComputeReserve `json:"reserves"`
		}{}
		if err := self.planCall(ctx, "/compute/reserve", "compute_reserves", nil, &answer); err != nil {
			var refusal *SidecarApiError
			if errors.As(err, &refusal) && (refusal.Status == http.StatusNotFound || refusal.Status == http.StatusForbidden || refusal.Code == ComputeRefusalNotBuilt) {
				return nil
			}
			return err
		}
		balance.Reserves = []*ComputeReserve{}
		for _, row := range answer.Reserves {
			if row != nil && row.Open {
				balance.Reserves = append(balance.Reserves, row)
			}
		}
		return nil
	})
}

// Send only a fixed action identifier, never the work.
func (self *ComputeClient) Request(ctx context.Context, action string) error {
	if ComputeSuggestedPlan(action, "") == "" {
		return computeArgsError("POST /compute/request", "invalid action")
	}
	args := struct {
		Action string `json:"action"`
	}{Action: action}
	return self.planCall(ctx, "/compute/request", "compute_request", &args, &struct{}{})
}

// One decision for every client. Avoid even reading billing details for
// an ineligible action.
func (self *ComputeClient) Upsell(ctx context.Context, action ComputeAction) (*ComputeUpsell, error) {
	if action.Onboarding || action.Reason != "balance" || ComputeSuggestedPlan(action.Action, "") == "" {
		return &ComputeUpsell{}, nil
	}
	tiers, err := self.Tiers(ctx)
	if err != nil {
		return nil, err
	}
	return tiers.Upsell(action), nil
}
