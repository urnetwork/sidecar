package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUrBase58(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{}, ""},
		{[]byte{0}, "1"},
		{[]byte{0, 0, 1}, "112"},
		{[]byte("hello world"), "StV1DL6CwTryKyV"},
	} {
		if got := urBase58(c.in); got != c.want {
			t.Fatalf("base58(%x) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A fake api: the wallet challenge, the agent's sign-up and its key. It checks what a real api checks of the
// requests: the signature over the challenge's message, `agent: true`, and the key minted with the sign-up's token.
type urAgentSignupTestApi struct {
	t        *testing.T
	creates  []map[string]any
	keys     []map[string]any
	paidOnly bool
}

func (self *urAgentSignupTestApi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{}
	json.NewDecoder(r.Body).Decode(&body)
	switch r.URL.Path {
	case "/auth/wallet-challenge":
		if body["blockchain"] != "solana" || body["wallet_address"] == "" {
			http.Error(w, "bad challenge request", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"message_template": "Sign in to URnetwork\nChallenge: abc for api.test\nTimestamp: 1"})
	case "/auth/network-create":
		self.creates = append(self.creates, body)
		walletAuth, _ := body["wallet_auth"].(map[string]any)
		signature, _ := base64.StdEncoding.DecodeString(walletAuth["wallet_signature"].(string))
		if len(signature) != ed25519.SignatureSize || body["agent"] != true || body["terms"] != true {
			http.Error(w, "bad sign-up", http.StatusBadRequest)
			return
		}
		if payment, _ := body["agent_payment"].(map[string]any); payment != nil && payment["payment"] == nil {
			w.WriteHeader(http.StatusPaymentRequired)
			w.Write([]byte(`{"error":"Pay for team_1month","reason":"payment_required","sku_id":"team_1month","x402":{"x402Version":1,"accepts":[]}}`))
			return
		}
		answer := map[string]any{"network": map[string]any{"by_jwt": "jwt-of-agent", "network_id": "n1", "network_name": body["network_name"]}}
		if payment, _ := body["agent_payment"].(map[string]any); payment != nil {
			answer["agent_purchase"] = map[string]any{"sku_id": payment["sku_id"], "transaction": "0xsettled", "granted": true}
		}
		json.NewEncoder(w).Encode(answer)
	case "/account/api-key":
		if r.Header.Get("Authorization") != "Bearer jwt-of-agent" {
			http.Error(w, "not authorized", http.StatusUnauthorized)
			return
		}
		self.keys = append(self.keys, body)
		json.NewEncoder(w).Encode(map[string]any{"id": "k1", "api_key": "urn_secret"})
	default:
		http.NotFound(w, r)
	}
}

// AGENT-1 step 1: ur signup --agent makes the wallet key, signs the challenge, creates the network marked agent_only
// and mints the agent's own key, asking no person.
func TestUrAgentSignupSignsUpAndMintsItsKey(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()

	paymentCap := 20.0
	result, err := urAgentSignup(context.Background(), server.Client(), &urAgentSignupArgs{
		ApiUrl:        server.URL,
		PaymentCapUsd: &paymentCap,
		Locations:     []string{"de", "us"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ApiKey != "urn_secret" || result.ApiKeyId != "k1" || result.NetworkId != "n1" {
		t.Fatalf("result %+v", result)
	}
	if len(result.WalletSecret) != ed25519.PrivateKeySize || result.WalletAddress == "" {
		t.Fatal("no wallet key")
	}
	if !strings.HasPrefix(result.NetworkName, "agent") || len(result.NetworkName) != 15 {
		t.Fatalf("network name %q", result.NetworkName)
	}
	// the signature verifies with the wallet's key over the challenge's message
	walletAuth := api.creates[0]["wallet_auth"].(map[string]any)
	signature, _ := base64.StdEncoding.DecodeString(walletAuth["wallet_signature"].(string))
	if !ed25519.Verify(result.WalletSecret.Public().(ed25519.PublicKey), []byte(walletAuth["wallet_message"].(string)), signature) {
		t.Fatal("the challenge's signature does not verify")
	}
	policy := api.keys[0]["agent"].(map[string]any)
	if policy["payment_cap_usd"] != 20.0 || len(policy["locations"].([]any)) != 2 {
		t.Fatalf("the key's policy %v", policy)
	}
}

// A paid sign-up without its payment prints the sku's terms and creates nothing; with it, the purchase is named.
func TestUrAgentSignupPaid(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()

	result, err := urAgentSignup(context.Background(), server.Client(), &urAgentSignupArgs{ApiUrl: server.URL, BuySkuId: "team_1month"})
	if !errors.Is(err, errUrAgentSignupNeedsPayment) || !strings.Contains(string(result.Terms), `"sku_id":"team_1month"`) {
		t.Fatalf("err %v, terms %s", err, result.Terms)
	}
	if len(api.keys) != 0 {
		t.Fatal("a key was minted without a network")
	}

	result, err = urAgentSignup(context.Background(), server.Client(), &urAgentSignupArgs{ApiUrl: server.URL, BuySkuId: "team_1month", Payment: "cGF5bWVudA=="})
	if err != nil {
		t.Fatal(err)
	}
	if result.Transaction != "0xsettled" {
		t.Fatalf("transaction %q", result.Transaction)
	}
}
