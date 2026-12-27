//go:build !ios_extension && !sidecar_http

// A person's purchases with their own account sign-in (DESIGN-COMPUTE §14.3, D-CACL-9). Where the network keeps its own
// storage, api can't tell from a device's token whose device it is, so no device buys there (ComputeTiers.BuysSignedIn).
// The app or ur presents the person's own sign-in instead, for a purchase that the person makes. ur reads the network's
// charges, statement and spending there in the same way, and refunds: the key that added its computer may be anyone's.
//
// The core holds no such sign-in and never asks for one. A surface that has it gives ComputePersonClient its way to send
// with it. The daemon, the harness and the MCP tools make none, so nothing that an agent runs reaches it.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// What the person agreed to is no longer what holds: the price, the plan, the period or the network. Nothing was sent.
var ErrComputeReviewMoved = errors.New("the plan is not the one that was shown")

// Sends one request to api with the person's own sign-in, and nothing else than it, and gives the answer's status and
// whole body. body is nil for a GET. An error is a request without an answer.
type ComputePersonSend func(ctx context.Context, method string, path string, body []byte) (status int, answer []byte, err error)

// Stateless: the surface that made it holds the sign-in and ends it.
type ComputePersonClient struct {
	networkId Id
	settings  *ComputeClientSettings
	send      ComputePersonSend
}

// networkId is the network that send's sign-in is to, which the surface has checked is this device's. settings nil take
// the defaults.
func NewComputePersonClient(networkId Id, settings *ComputeClientSettings, send ComputePersonSend) *ComputePersonClient {
	if settings == nil {
		settings = DefaultComputeClientSettings()
	}
	return &ComputePersonClient{networkId: networkId, settings: settings, send: send}
}

func (self *ComputePersonClient) call(ctx context.Context, method string, path string, body any, result any) error {
	route := method + " " + path
	var content []byte
	if body != nil {
		var err error
		if content, err = json.Marshal(body); err != nil {
			return err
		}
	}
	status, answer, err := self.send(ctx, method, path, content)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return newSidecarApiError(route, &http.Response{StatusCode: status}, answer, time.Now)
	}
	if json.Unmarshal(answer, result) != nil {
		return computeReplyError(route, "not its json")
	}
	return nil
}

// The plans as the person sees them, whose MayBuy is theirs.
func (self *ComputePersonClient) Tiers(ctx context.Context) (*ComputeTiers, error) {
	tiers := &ComputeTiers{}
	if err := self.call(ctx, http.MethodGet, "/compute/tiers", nil, tiers); err != nil {
		return nil, err
	}
	if err := tiers.check(); err != nil {
		return nil, err
	}
	networkId := self.networkId
	tiers.NetworkId = &networkId
	return tiers, nil
}

// Opens a checkout for credits, or for a plan, which may also change the plan in force at once. A plan takes the review
// that the person agreed to, and what holds now is read against it first. sent is whether the purchase may have arrived.
func (self *ComputePersonClient) Checkout(ctx context.Context, args *ComputeCheckoutArgs, reviewed *ComputeTierReview) (checkout *ComputeCheckout, sent bool, err error) {
	purchase, err := computeCheckoutArgsOf(self.settings, args)
	if err != nil {
		return nil, false, err
	}
	if (purchase.Tier != 0) != (reviewed != nil) {
		return nil, false, computeArgsError(computeCheckoutRoute, "a plan alone takes a review")
	}
	if reviewed != nil {
		tiers, err := self.Tiers(ctx)
		if err != nil {
			return nil, false, err
		}
		if err := tiers.refusalOf(purchase); err != nil {
			return nil, false, err
		}
		if current := tiers.ReviewOf(purchase); current == nil || *current != *reviewed || !current.covers(purchase) {
			return nil, false, ErrComputeReviewMoved
		}
	}
	answer := &computeCheckoutAnswer{}
	if err := self.call(ctx, http.MethodPost, "/compute/checkout", purchase, answer); err != nil {
		return nil, true, err
	}
	checkout, err = answer.read(self.settings, purchase)
	return checkout, true, err
}

// An invoice for credits in a coin, which the person pays from their own wallet.
func (self *ComputePersonClient) Invoice(ctx context.Context, usd int64, asset string) (*ComputeInvoice, error) {
	quantity, err := ComputeInvoiceQuantity(self.settings, usd, asset)
	if err != nil {
		return nil, err
	}
	var answer json.RawMessage
	if err := self.call(ctx, http.MethodPost, "/compute/credits/crypto", map[string]any{"asset": asset, "quantity": quantity}, &answer); err != nil {
		return nil, err
	}
	return ReadComputeInvoice(answer, asset, quantity)
}

// Carries the core's api client's requests by a person's send, which alone adds the sign-in: the client's bearer stays here.
type computePersonTransport struct {
	send ComputePersonSend
}

func (self *computePersonTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil {
		defer request.Body.Close()
		var err error
		if body, err = io.ReadAll(request.Body); err != nil {
			return nil, err
		}
	}
	status, answer, err := self.send(request.Context(), request.Method, request.URL.RequestURI(), body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(answer)), ContentLength: int64(len(answer)), Request: request}, nil
}

// The core's api client as this person, so an answer is held to what it is on a device.
func (self *ComputePersonClient) api() (*SidecarApi, error) {
	settings := DefaultSidecarSettings()
	settings.Compute = self.settings
	api, err := newSidecarApi(settings, &computePersonTransport{send: self.send}, nil)
	if err != nil {
		return nil, err
	}
	// the client sends nothing without one
	api.byJwt = "the person's own sign-in"
	return api, nil
}

// What a device alone can name, as an agent, shows by its id in these views.
func (self *ComputePersonClient) labeler(ctx context.Context) *ComputeLabeler {
	return NewComputeLabeler(ctx, nil, self.settings, nil, nil)
}

// A page of the network's charges, as ComputeClient.Charges.
func (self *ComputePersonClient) Charges(ctx context.Context, cursor string) (*ComputeChargesView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	charges, err := api.ComputeCharges(ctx, cursor)
	if err != nil {
		return nil, err
	}
	return self.labeler(ctx).ChargesView(charges), nil
}

// A month's statement and its credits, as ComputeClient.Statement.
func (self *ComputePersonClient) Statement(ctx context.Context, month string) (*ComputeStatementView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	statement, err := api.ComputeStatement(ctx, month)
	if err != nil {
		return nil, err
	}
	return self.labeler(ctx).StatementView(statement), nil
}

// The spending of the last 30 days and all time, as ComputeClient.Spend.
func (self *ComputePersonClient) Spend(ctx context.Context, by ComputeSpendBy) (*ComputeSpendView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	spend, err := api.ComputeSpend(ctx, by)
	if err != nil {
		return nil, err
	}
	return self.labeler(ctx).SpendView(spend), nil
}

// What is unspent of one purchase, back to its card.
func (self *ComputePersonClient) Refund(ctx context.Context, lotId Id) (*ComputeRefund, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	return api.ComputeRefund(ctx, lotId)
}

// Why no plan is sold to the one who read these plans, nil where one may be.
func (self *ComputeTiers) PlanRefusal() error {
	switch {
	case !self.MayBuy:
		return computeTiersRefusal(ComputeRefusalMayNotBuy)
	case self.SalesOpen:
		return nil
	case self.NotForSale != "":
		return computeTiersRefusal(self.NotForSale)
	}
	return computeTiersRefusal(ComputeRefusalPlansClosed)
}

// Why no credit is sold to them. Credit has its own answer: it needs neither the enclave that a plan promises nor the
// network's storage with URnetwork, so it may be sold where no plan is.
func (self *ComputeTiers) CreditsRefusal() error {
	switch {
	case !self.MayBuy:
		return computeTiersRefusal(ComputeRefusalMayNotBuy)
	case self.CreditOpen:
		return nil
	}
	return computeTiersRefusal(ComputeRefusalSalesClosed)
}

func computeTiersRefusal(code string) error {
	return &SidecarApiError{Route: "GET /compute/tiers", Status: http.StatusOK, Code: code}
}
