//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Check that the gateway quotes and accounts for a top-up before it sends payment.
package sidecar

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// A gateway network with both transports scripted. No grant store is needed
// once the caller has passed the listener's standing grant check.
type testGatewayCreditHost struct {
	GatewayNetwork
	*testComputeHost
	client *ComputeServiceClient
}

// Returns the test's broker over loopback.
func (self *testGatewayCreditHost) ComputeServiceClient() (*ComputeServiceClient, error) {
	return self.client, nil
}

// An agent that asks for credit while x402 sells none reads why, before anything counts against its budget; of a refusal
// that isn't in the server's form it reads nothing.
func TestGatewayCreditsRefusalSaysWhy(t *testing.T) {
	transport := &scriptedApiTransport{}
	host := &testGatewayCreditHost{testComputeHost: newTestComputeHost(t, transport)}
	caller := &GatewayCaller{NetworkId: host.networkId, Network: host, Grant: &GatewayGrant{AgentId: Id{3}}}
	for _, test := range []struct {
		body string
		want string
	}{
		{body: `{"error":"Agents can't buy credit yet.","reason":"agent_sales_closed","detail":"private"}`, want: `{"code":"agent_sales_closed","message":"Agents can't buy credit yet."}`},
		{body: "refused"},
	} {
		transport.answer = func(request *http.Request, body []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusForbidden, test.body, http.Header{}), nil
		}
		recorder := httptest.NewRecorder()
		(&GatewayServer{}).credits(recorder, httptest.NewRequest(http.MethodPost, "/v1/ur/compute/credits", strings.NewReader(`{"quantity":1}`)), caller)
		if recorder.Code != http.StatusForbidden || recorder.Body.String() != test.want {
			t.Errorf("%s: answered %d %q, want %q", test.body, recorder.Code, recorder.Body.String(), test.want)
		}
	}
}

// A quote costs nothing. A paid request counts first, the retry carries only the
// matching payment, and a budget refusal never reaches the payment rail.
func TestGatewayCreditsQuotesAndCountsBeforePaying(t *testing.T) {
	transport := &scriptedApiTransport{}
	host := &testGatewayCreditHost{testComputeHost: newTestComputeHost(t, transport)}
	agentId := Id{3}
	caller := &GatewayCaller{NetworkId: host.networkId, Network: host, Grant: &GatewayGrant{AgentId: agentId}}
	const signature = "c3ludGhldGlj"
	topupId := ComputeX402TopupId(caller.NetworkId, signature)
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		args := &structpb.Struct{}
		if request.path != "/v1/budget/topup" || bytes.Contains(request.body, []byte(signature)) || proto.Unmarshal(request.body, args) != nil ||
			args.Fields["agent_id"].GetStringValue() != agentId.String() || args.Fields["quantity"].GetNumberValue() != 1 {
			t.Error("the broker must see only the grant's agent and one step")
		}
		if index == 0 {
			testComputeAnswer(writer, wrapperspb.String(topupId.String()), time.Unix(1767225600, 0))
			return
		}
		testComputeRefuse(writer, http.StatusPaymentRequired, `{"code":"insufficient_quota","reason":"budget_agent_day"}`)
	})
	credentials := &testComputeCredentials{tokens: []string{"synthetic"}}
	host.client = newTestComputeServiceClient(t, broker, credentials, nil, nil)
	transport.answer = func(request *http.Request, body []byte) (*http.Response, error) {
		if request.URL.Path != "/compute/credits/x402" || request.Header.Get("Authorization") != "Bearer "+testByJwt ||
			request.Header.Get("X-Agent-Header") != "" || string(body) != `{"quantity":1,"sku_id":"compute_credits"}` {
			t.Error("the gateway did not restrict the purchase to the hosting device's credits")
		}
		if request.Header.Get("Payment-Signature") == "" {
			if len(broker.seen()) != 0 {
				t.Error("a quote consumed budget")
			}
			return syntheticResponse(request, http.StatusPaymentRequired, `{"terms":true}`, http.Header{"Payment-Required": {"terms"}, "Set-Cookie": {"private"}}), nil
		}
		if request.Header.Get("Payment-Signature") != signature || len(broker.seen()) != 1 {
			t.Error("payment reached the payee without budget")
		}
		return syntheticResponse(request, http.StatusOK, `{"complete":true}`, http.Header{"Payment-Response": {"receipt"}}), nil
	}
	gateway := &GatewayServer{}
	send := func(body, payment string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/v1/ur/compute/credits", strings.NewReader(body))
		request.Header.Set("X-Agent-Header", "ignored")
		if payment != "" {
			request.Header.Set("Payment-Signature", payment)
		}
		recorder := httptest.NewRecorder()
		gateway.credits(recorder, request, caller)
		return recorder
	}
	const one = `{"quantity":1}`
	if quote := send(one, ""); quote.Code != http.StatusPaymentRequired || quote.Header().Get("Payment-Required") != "terms" || quote.Header().Get("Set-Cookie") != "" || quote.Body.String() != `{"terms":true}` {
		t.Fatalf("quote %d %v", quote.Code, quote.Header())
	}
	if paid := send(one, signature); paid.Code != http.StatusOK || paid.Header().Get("Payment-Response") != "receipt" || paid.Body.String() != `{"complete":true}` {
		t.Fatalf("receipt %d %v", paid.Code, paid.Header())
	}
	if refused := send(one, "c2Vjb25k"); refused.Code != http.StatusPaymentRequired || !strings.Contains(refused.Body.String(), "agent_day") {
		t.Fatalf("budget refusal %d %s", refused.Code, refused.Body)
	}
	for _, bad := range []string{`{"quantity":0}`, `{"quantity":21}`, `{"quantity":1.2}`, `{"quantity":1,"quantity":2}`, `{"quantity":1,"network_id":"elsewhere"}`, one + one} {
		if response := send(bad, signature); response.Code != http.StatusBadRequest {
			t.Errorf("accepted %s", bad)
		}
	}
	if transport.requestCount() != 2 || len(broker.seen()) != 2 {
		t.Fatal("a refused payment left the gateway")
	}
}
