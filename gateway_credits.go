//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The grant's holder can present its own x402 payment for the hosting
// network's credits. No network credential ever goes to the agent.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The same hosted Sidecar holds both clients.
type gatewayCreditHost interface {
	computeApi() *SidecarApi
	ComputeServiceClient() (*ComputeServiceClient, error)
	currentIdentity() *SidecarIdentity
}

// Reads exactly one quantity. Reject network, agent, sku, email and even a
// second quantity so the value checked against the budget cannot be ambiguous.
func gatewayCreditQuantity(body io.Reader, settings *ComputeClientSettings) (int64, bool) {
	reader := json.NewDecoder(body)
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return 0, false
	}
	if token, err := reader.Token(); err != nil || token != "quantity" {
		return 0, false
	}
	var quantity int64
	if err := reader.Decode(&quantity); err != nil || quantity < settings.CryptoStepMinCount || settings.CryptoStepMaxCount < quantity {
		return 0, false
	}
	if token, err := reader.Token(); err != nil || token != json.Delim('}') {
		return 0, false
	}
	_, err := reader.Token()
	return quantity, err == io.EOF
}

// Obtains the id of the budget debit. A response for a different payment
// authorizes nothing. The broker keeps just this id after a retry.
func gatewayCreditCount(ctx context.Context, host gatewayCreditHost, agentId, topupId Id, quantity int64) error {
	client, err := host.ComputeServiceClient()
	if err != nil {
		return err
	}
	args, err := structpb.NewStruct(map[string]any{"agent_id": agentId.String(), "quantity": quantity})
	if err != nil {
		return err
	}
	answer := &wrapperspb.StringValue{}
	err = client.PostIdempotent(ctx, "/v1/budget/topup", topupId.String(), args, answer, 0)
	if err != nil {
		return err
	}
	if answer.Value != topupId.String() {
		return ErrComputeServiceAnswer
	}
	return nil
}

// Why the server sells no credit, for the agent to read: its code and its words where the answer has both, and nothing
// else of it.
func gatewayCreditRefusal(body []byte) []byte {
	refusal := struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}{}
	if json.Unmarshal(body, &refusal) != nil || refusal.Reason == "" || refusal.Error == "" {
		return nil
	}
	passed, err := json.Marshal(map[string]string{"code": refusal.Reason, "message": refusal.Error})
	if err != nil {
		return nil
	}
	return passed
}

// Relays only the x402 v2 headers on a bounded answer, through the device's
// normal API transport. A quote takes no budget. Once a payment has been
// presented, only the payee knows whether the debit can safely be undone.
func (self *GatewayServer) credits(writer http.ResponseWriter, request *http.Request, caller *GatewayCaller) {
	if self.container != nil {
		writer.WriteHeader(http.StatusForbidden)
		return
	}
	host, ok := caller.Network.(gatewayCreditHost)
	if !ok || caller.Grant == nil || caller.Grant.AgentId == (Id{}) {
		writer.WriteHeader(http.StatusForbidden)
		return
	}
	identity := host.currentIdentity()
	api := host.computeApi()
	if identity == nil || identity.NetworkId != caller.NetworkId || api == nil {
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	settings := api.computeSettings()
	quantity, ok := gatewayCreditQuantity(request.Body, settings)
	signatures := request.Header.Values("Payment-Signature")
	if !ok || len(signatures) > 1 || len(request.Header.Values("X-Payment")) > 0 {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), settings.RequestTimeout)
	defer cancel()
	payment := ""
	if len(signatures) == 1 {
		payment = signatures[0]
		if payment == "" || strings.ContainsAny(payment, ", \t\r\n") {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		topupId := ComputeX402TopupId(caller.NetworkId, payment)
		if err := gatewayCreditCount(ctx, host, caller.Grant.AgentId, topupId, quantity); err != nil {
			var refused *ComputeServiceError
			if errors.As(err, &refused) && refused.Code == "insufficient_quota" {
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusPaymentRequired)
				_ = json.NewEncoder(writer).Encode(map[string]string{"code": "budget", "line": strings.TrimPrefix(refused.Reason, "budget_")})
				return
			}
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	args, err := json.Marshal(map[string]any{"sku_id": "compute_credits", "quantity": quantity})
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	const path = "/compute/credits/x402"
	status := http.StatusOK
	var refusal []byte
	var terms, receipt string
	body, err := api.send(ctx, &sidecarApiRequest{
		operation: "compute_credits_x402", route: "POST " + path, method: http.MethodPost, url: api.computeUrl(path, nil),
		body: args, contentType: "application/json", bearer: true, paymentSignature: payment,
		observePayment: func(value string) { receipt = value },
		observeRefusal: func(code int, header http.Header, body []byte) {
			status = code
			if status == http.StatusPaymentRequired {
				terms = header.Get("Payment-Required")
				receipt = header.Get("Payment-Response")
				refusal = body
			} else if status == http.StatusForbidden {
				refusal = gatewayCreditRefusal(body)
			}
		},
	})
	if err != nil {
		if status == http.StatusOK {
			status = http.StatusBadGateway
		}
		body = refusal
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	if terms != "" {
		writer.Header().Set("Payment-Required", terms)
	}
	if receipt != "" {
		writer.Header().Set("Payment-Response", receipt)
	}
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}
