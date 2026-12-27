// The device can start a compute invoice (QD-1957). It cannot specify a
// payment target or purchase, or obtain the invoice's status credential.
package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A member device must retain its checkout right at this request. Where the network keeps its own storage no device's
// token names a member, and the person's own sign-in takes its place (§14.3).
func computeApiInvoiceDevice(caller *ComputeApiCaller) *ComputeApiRefusal {
	if caller.Community && caller.Credential == ComputeApiCredentialNetwork {
		return computeApiMayBuy(caller)
	}
	if refusal := computeApiUntaggedMemberDevice(caller); refusal != nil {
		return refusal
	}
	return computeApiMayBuy(caller)
}

// Require exactly two distinct keys. In particular a second quantity
// cannot override the one the user confirmed.
func computeInvoiceArgs(body []byte) (string, int64, bool) {
	if !json.Valid(body) {
		return "", 0, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", 0, false
	}
	asset := ""
	quantity := int64(0)
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return "", 0, false
		}
		seen[key] = true
		switch key {
		case "asset":
			err = decoder.Decode(&asset)
		case "quantity":
			err = decoder.Decode(&quantity)
		default:
			return "", 0, false
		}
		if err != nil {
			return "", 0, false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return "", 0, false
	}
	ledger := model.DefaultComputeLedgerSettings()
	return asset, quantity, slices.Contains(sidecar.ComputeInvoiceAssets(), asset) && ledger.CryptoStepMinCount <= quantity && quantity <= ledger.CryptoStepMaxCount
}

// The mount supplies a request-scoped function over the authenticated
// session. It uses the existing rate, guest, account and sales checks.
func computeInvoiceHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	asset, quantity, ok := computeInvoiceArgs(request.Body)
	if !ok {
		return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
	}
	if caller.CryptoInvoice == nil {
		return nil, computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable)
	}
	return caller.CryptoInvoice(asset, quantity)
}

// Register the invoice route in the common frame.
func init() {
	RegisterComputeApiHandler(http.MethodPost, "/compute/credits/crypto", computeInvoiceHandler)
}
