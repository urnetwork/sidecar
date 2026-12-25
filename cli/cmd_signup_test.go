package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// The public key an address writes, as the api reads it.
func testAgentPublicKey(t *testing.T, address string) ed25519.PublicKey {
	t.Helper()
	value := new(big.Int)
	for _, digit := range address {
		at := strings.IndexRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", digit)
		if at < 0 {
			t.Errorf("the address %q is not base58", address)
			return make(ed25519.PublicKey, ed25519.PublicKeySize)
		}
		value.Add(value.Mul(value, big.NewInt(58)), big.NewInt(int64(at)))
	}
	return value.FillBytes(make([]byte, ed25519.PublicKeySize))
}

// What a test breaks of the api, once each.
type urAgentSignupTestFault int

const (
	urAgentSignupTestNone urAgentSignupTestFault = iota
	// the network is made and its answer never arrives
	urAgentSignupTestCreateLost
	// the network is made and its answer carries no token
	urAgentSignupTestCreateNoToken
	// the key's mint is refused
	urAgentSignupTestKeyRefused
	// the key's mint never answers
	urAgentSignupTestKeyLost
)

// A fake api: the wallet challenge, the agent's sign-up, the wallet's sign-in and the agent's key. It checks what a
// real api checks of the requests: both signatures over a challenge it issued and has not seen used, the double key the
// wallet's network was made with, `agent: true`, one network a wallet, and the key minted with a network's token.
type urAgentSignupTestApi struct {
	t         *testing.T
	stateLock sync.Mutex
	// every request's path
	paths []string
	// the challenges issued and not yet used, by wallet address
	challenges map[string]string
	// each wallet's network's token, and the double key the network was made with
	addressTokens     map[string]string
	addressDoubleKeys map[string]string
	// an api from before wallets had double keys
	noDoubleKey bool
	creates     []map[string]any
	keys        []map[string]any
	fault       urAgentSignupTestFault
}

// Whether fault is what the test breaks now, which then works again.
func (self *urAgentSignupTestApi) takeFault(fault urAgentSignupTestFault) bool {
	if self.fault != fault {
		return false
	}
	self.fault = urAgentSignupTestNone
	return true
}

// The address of a wallet_auth whose two signatures verify over its wallet's unused challenge, the second by the double
// key its network was made with where it has one, empty for any other.
func (self *urAgentSignupTestApi) walletOf(body map[string]any) string {
	walletAuth, _ := body["wallet_auth"].(map[string]any)
	address, _ := walletAuth["wallet_address"].(string)
	message, _ := walletAuth["wallet_message"].(string)
	encoded, _ := walletAuth["wallet_signature"].(string)
	signature, _ := base64.StdEncoding.DecodeString(encoded)
	if message == "" || self.challenges[address] != message || !ed25519.Verify(testAgentPublicKey(self.t, address), []byte(message), signature) {
		return ""
	}
	encodedDoubleKey, _ := walletAuth["double_public_key"].(string)
	doublePublicKey, _ := base64.StdEncoding.DecodeString(encodedDoubleKey)
	encoded, _ = walletAuth["double_signature"].(string)
	doubleSignature, _ := base64.StdEncoding.DecodeString(encoded)
	if bridge.VerifyWalletSignIn(doublePublicKey, address, message, doubleSignature) != nil {
		return ""
	}
	if held, ok := self.addressDoubleKeys[address]; ok && held != encodedDoubleKey {
		return ""
	}
	delete(self.challenges, address)
	return address
}

func (self *urAgentSignupTestApi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.challenges == nil {
		self.challenges = map[string]string{}
		self.addressTokens = map[string]string{}
		self.addressDoubleKeys = map[string]string{}
	}
	self.paths = append(self.paths, r.URL.Path)
	body := map[string]any{}
	json.NewDecoder(r.Body).Decode(&body)
	switch r.URL.Path {
	case "/auth/wallet-challenge":
		address, _ := body["wallet_address"].(string)
		if body["blockchain"] != "solana" || address == "" {
			http.Error(w, "bad challenge request", http.StatusBadRequest)
			return
		}
		self.challenges[address] = fmt.Sprintf("Sign in to URnetwork\nChallenge: %d for api.test\nTimestamp: 1", len(self.paths))
		json.NewEncoder(w).Encode(map[string]any{"message_template": self.challenges[address], "double_key": !self.noDoubleKey})
	case "/auth/login":
		address := self.walletOf(body)
		if address == "" {
			http.Error(w, "401 invalid wallet challenge", http.StatusUnauthorized)
			return
		}
		if token, ok := self.addressTokens[address]; ok {
			json.NewEncoder(w).Encode(map[string]any{"network": map[string]any{"by_jwt": token}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"wallet_auth": body["wallet_auth"]})
	case "/auth/network-create":
		self.creates = append(self.creates, body)
		address := self.walletOf(body)
		if address == "" || body["agent"] != true || body["terms"] != true {
			http.Error(w, "bad sign-up", http.StatusBadRequest)
			return
		}
		payment, _ := body["agent_payment"].(map[string]any)
		if payment != nil && payment["payment"] == nil {
			w.WriteHeader(http.StatusPaymentRequired)
			w.Write([]byte(`{"error":"Pay for team_1month","reason":"payment_required","sku_id":"team_1month","x402":{"x402Version":1,"accepts":[]}}`))
			return
		}
		if _, ok := self.addressTokens[address]; ok {
			http.Error(w, "Account might already exist. Please log in again.", http.StatusConflict)
			return
		}
		claims, _ := json.Marshal(map[string]any{"network_id": "n1", "network_name": body["network_name"]})
		token := "synthetic." + base64.RawURLEncoding.EncodeToString(claims) + ".synthetic"
		self.addressTokens[address] = token
		self.addressDoubleKeys[address] = body["wallet_auth"].(map[string]any)["double_public_key"].(string)
		if self.takeFault(urAgentSignupTestCreateLost) {
			panic(http.ErrAbortHandler)
		}
		network := map[string]any{"by_jwt": token, "network_id": "n1", "network_name": body["network_name"]}
		if self.takeFault(urAgentSignupTestCreateNoToken) {
			delete(network, "by_jwt")
		}
		answer := map[string]any{"network": network}
		if payment != nil {
			answer["agent_purchase"] = map[string]any{"sku_id": payment["sku_id"], "transaction": "0xsettled", "granted": true}
		}
		json.NewEncoder(w).Encode(answer)
	case "/account/api-key":
		authorized := false
		for _, token := range self.addressTokens {
			authorized = authorized || r.Header.Get("Authorization") == "Bearer "+token
		}
		if !authorized {
			http.Error(w, "not authorized", http.StatusUnauthorized)
			return
		}
		if self.takeFault(urAgentSignupTestKeyLost) {
			panic(http.ErrAbortHandler)
		}
		if self.takeFault(urAgentSignupTestKeyRefused) {
			w.Write([]byte(`{"error":{"message":"Each location is a two-letter country code or a location id."}}`))
			return
		}
		self.keys = append(self.keys, body)
		json.NewEncoder(w).Encode(map[string]any{"id": "k1", "api_key": "urn_secret"})
	default:
		http.NotFound(w, r)
	}
}

// The wallet address a sign-up named.
func testAgentCreateAddress(create map[string]any) string {
	walletAuth, _ := create["wallet_auth"].(map[string]any)
	address, _ := walletAuth["wallet_address"].(string)
	return address
}

// A new wallet key.
func testAgentWalletKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Runs ur signup --agent for the instance whose state is in state, on a host with no key store, its host table naming
// apiUrl: its exit code, stdout and stderr. change edits the ur first.
func runTestAgentSignup(t *testing.T, apiUrl string, state string, change func(cli *urCli), args ...string) (int, string, string) {
	t.Helper()
	cli, stdout, stderr := newTestUrCli(filepath.Join(t.TempDir(), "none"))
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error {
		settings.ApiUrl = apiUrl
		return nil
	}
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return nil, nil }
	if change != nil {
		change(cli)
	}
	code := cli.main(context.Background(), append([]string{"ur", "--instance", "work", "signup", "--agent"}, args...))
	return code, stdout.String(), stderr.String()
}

// What ur sends api and the sign-in's issuer, the new network's credential, a wallet's signature or a renewal token,
// goes to no other place an answer points to.
func TestUrCredentialsFollowNoRedirect(t *testing.T) {
	asked := make(chan string, 8)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked <- r.URL.Path }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	status, _, err := urApiPost(t.Context(), server.Client(), defaultUrSignupSettings(), server.URL, "/account/api-key", "synthetic", map[string]any{}, nil)
	if err != nil || status != http.StatusTemporaryRedirect {
		t.Errorf("a post to api answered %d: %v", status, err)
	}
	cli, _, _ := newTestUrCli(filepath.Join(t.TempDir(), "none"))
	cli.hostList = func() (*sidecar.SidecarHostList, error) {
		return &sidecar.SidecarHostList{Hosts: []sidecar.SidecarHostListEntry{
			{Service: sidecar.SidecarHostServiceApi, Host: "api.example"},
			{Service: sidecar.SidecarHostServiceAuth, Host: "auth.example"},
		}}, nil
	}
	env, err := newUrcliEnv(cli)
	if err != nil {
		t.Fatal(err)
	}
	response, err := env.httpClient.PostForm(server.URL+"/token", url.Values{"refresh_token": {"synthetic"}})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect || len(asked) != 0 {
		t.Errorf("a sign-in's post answered %d, and %d requests went elsewhere", response.StatusCode, len(asked))
	}
}

// AGENT-1 step 1: ur signup --agent makes the wallet key, signs the challenge, creates the network marked agent_only
// and mints the agent's own key, asking no person.
func TestUrAgentSignupSignsUpAndMintsItsKey(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()

	paymentCap := 20.0
	wallet := testAgentWalletKey(t)
	result, err := urAgentSignup(context.Background(), server.Client(), defaultUrSignupSettings(), &urAgentSignupArgs{
		ApiUrl:        server.URL,
		WalletSecret:  wallet,
		PaymentCapUsd: &paymentCap,
		Locations:     []string{"de", "us"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ApiKey != "urn_secret" || result.ApiKeyId != "k1" || result.NetworkId != "n1" {
		t.Fatalf("result %+v", result)
	}
	if result.WalletAddress != urAgentAddress(wallet) || result.WalletAddress != testAgentCreateAddress(api.creates[0]) {
		t.Fatalf("signed up with wallet %s", result.WalletAddress)
	}
	if !strings.HasPrefix(result.NetworkName, "agent") || len(result.NetworkName) != 15 {
		t.Fatalf("network name %q", result.NetworkName)
	}
	// the signature verifies with the wallet's key over the challenge's message
	walletAuth := api.creates[0]["wallet_auth"].(map[string]any)
	signature, _ := base64.StdEncoding.DecodeString(walletAuth["wallet_signature"].(string))
	if !ed25519.Verify(wallet.Public().(ed25519.PublicKey), []byte(walletAuth["wallet_message"].(string)), signature) {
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

	result, err := urAgentSignup(context.Background(), server.Client(), defaultUrSignupSettings(), &urAgentSignupArgs{ApiUrl: server.URL, WalletSecret: testAgentWalletKey(t), BuySkuId: "team_1month"})
	if !errors.Is(err, errUrAgentSignupNeedsPayment) || !strings.Contains(string(result.Terms), `"sku_id":"team_1month"`) {
		t.Fatalf("err %v, terms %s", err, result.Terms)
	}
	if len(api.keys) != 0 {
		t.Fatal("a key was minted without a network")
	}

	result, err = urAgentSignup(context.Background(), server.Client(), defaultUrSignupSettings(), &urAgentSignupArgs{ApiUrl: server.URL, WalletSecret: testAgentWalletKey(t), BuySkuId: "team_1month", Payment: "cGF5bWVudA=="})
	if err != nil {
		t.Fatal(err)
	}
	if result.Transaction != "0xsettled" {
		t.Fatalf("transaction %q", result.Transaction)
	}
}

// A sign-up that fails after its network was asked for keeps the wallet the network is reached by, and the command run
// again signs in with it and mints the key: one network, one purchase.
func TestUrAgentSignupFailureKeepsTheWallet(t *testing.T) {
	for _, c := range []struct {
		fault urAgentSignupTestFault
		// the first run signs in itself, and finishes
		recovers bool
	}{
		{fault: urAgentSignupTestCreateLost},
		{fault: urAgentSignupTestCreateNoToken, recovers: true},
		{fault: urAgentSignupTestKeyRefused},
		{fault: urAgentSignupTestKeyLost},
	} {
		api := &urAgentSignupTestApi{t: t, fault: c.fault}
		server := httptest.NewServer(api)
		defer server.Close()
		state := filepath.Join(t.TempDir(), "state")
		paymentPath := filepath.Join(t.TempDir(), "payment")
		if err := os.WriteFile(paymentPath, []byte("cGF5bWVudA=="), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--buy=team_1month", "--payment-file=" + paymentPath, "--payment-cap=20"}

		code, stdout, stderr := runTestAgentSignup(t, server.URL, state, nil, args...)
		if (code == urExitOk) != c.recovers || len(api.creates) != 1 {
			t.Fatalf("fault %d: exit %d, %d sign-ups: %s", c.fault, code, len(api.creates), stderr)
		}
		address := testAgentCreateAddress(api.creates[0])
		wallet, err := readUrAgentWallet(urAgentFiles(state))
		if err != nil || wallet == nil || wallet.WalletAddress != address {
			t.Fatalf("fault %d: the wallet %+v is not the network's %s: %v", c.fault, wallet, address, err)
		}
		if !c.recovers {
			if !strings.Contains(stderr, address) || !strings.Contains(stderr, "run ur signup --agent again") {
				t.Fatalf("fault %d: %q does not say how to go on", c.fault, stderr)
			}
			if code, stdout, stderr = runTestAgentSignup(t, server.URL, state, nil, args...); code != urExitOk {
				t.Fatalf("fault %d: run again: exit %d: %s", c.fault, code, stderr)
			}
			if !strings.Contains(stdout, "this run sent no payment") || !strings.Contains(stdout, server.URL+"/x402/agent/team_1month") {
				t.Fatalf("fault %d: %q says nothing of the purchase", c.fault, stdout)
			}
		}
		if len(api.creates) != 1 || len(api.keys) != 1 {
			t.Fatalf("fault %d: %d sign-ups and %d keys", c.fault, len(api.creates), len(api.keys))
		}
		if name := api.creates[0]["network_name"].(string); !strings.Contains(stdout, "network: "+name+" (n1)") || !strings.Contains(stdout, address) {
			t.Fatalf("fault %d: %q does not name the network %s and its wallet", c.fault, stdout, name)
		}
		if key, err := os.ReadFile(filepath.Join(state, "agent", "key")); err != nil || string(key) != "urn_secret\n" {
			t.Fatalf("fault %d: the agent key %q: %v", c.fault, key, err)
		}
		// the instance has its agent now
		requests := len(api.paths)
		if code, _, stderr := runTestAgentSignup(t, server.URL, state, nil); code == urExitOk || !strings.Contains(stderr, "has an agent already") || len(api.paths) != requests {
			t.Fatalf("fault %d: a third run: exit %d: %s", c.fault, code, stderr)
		}
	}
}

// A key the api would refuse to mint is refused before anything is sent, since the mint comes after the network and
// its payment.
func TestUrAgentSignupChecksTheKeyFirst(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()
	state := filepath.Join(t.TempDir(), "state")
	for _, arg := range []string{
		"--payment-cap=150", "--payment-cap=0", "--payment-cap=nan", "--payment-cap=inf",
		"--spend-cap-day=-1", "--spend-cap-day=1000001", "--spend-cap-day=nan",
		"--locations=germany", "--locations=de,1", "--locations=" + strings.Repeat("de,", 65),
		"--expires-days=0", "--expires-days=106752", "--expires-days=9223372036854775807",
		"--key-name=" + strings.Repeat("k", 129),
	} {
		code, _, stderr := runTestAgentSignup(t, server.URL, state, nil, arg)
		name, _, _ := strings.Cut(arg, "=")
		if code == urExitOk || !strings.Contains(stderr, name) {
			t.Errorf("%.40s: exit %d: %s", arg, code, stderr)
		}
	}
	if len(api.paths) != 0 {
		t.Fatalf("the api was asked %v", api.paths)
	}
	// the bounds themselves are allowed
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, nil, "--payment-cap=100", "--spend-cap-day=0", "--expires-days=36500",
		"--locations=de,US,00000000-0000-0000-0000-000000000001", "--key-name="+strings.Repeat("k", 128)); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// A sku's terms are quoted to the wallet that then pays them: the second run signs up with the first's.
func TestUrAgentSignupPaysWithTheQuotedWallet(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()
	state := filepath.Join(t.TempDir(), "state")
	code, stdout, stderr := runTestAgentSignup(t, server.URL, state, nil, "--buy=team_1month")
	if code == urExitOk || !strings.Contains(stdout, `"sku_id":"team_1month"`) || !strings.Contains(stderr, "--payment-file") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	paymentPath := filepath.Join(t.TempDir(), "payment")
	if err := os.WriteFile(paymentPath, []byte("cGF5bWVudA==\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runTestAgentSignup(t, server.URL, state, nil, "--buy=team_1month", "--payment-file="+paymentPath)
	if code != urExitOk || !strings.Contains(stdout, "settlement 0xsettled") || strings.Contains(stdout, "sent no payment") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	if len(api.creates) != 2 || testAgentCreateAddress(api.creates[0]) != testAgentCreateAddress(api.creates[1]) {
		t.Fatalf("the sign-ups %v", api.creates)
	}
}

// Two sign-ups of one instance at once would each make a wallet and a network: the second is refused unsent.
func TestUrAgentSignupRunsOnce(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()
	state := filepath.Join(t.TempDir(), "state")
	unlock, err := lockUrAgent(urAgentFiles(state))
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, nil); code == urExitOk || !strings.Contains(stderr, "another ur signup") || len(api.paths) != 0 {
		t.Fatalf("beside another: exit %d, asked %v: %s", code, api.paths, stderr)
	}
	unlock()
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, nil); code != urExitOk {
		t.Fatalf("after it: exit %d: %s", code, stderr)
	}
}

// The agent's wallet key goes to the host's key store and to no file, and a run that failed goes on with it from
// there; a host with no key store keeps it in a file only its user reads.
func TestUrAgentSignupKeepsTheWalletKeyInTheKeyStore(t *testing.T) {
	for _, hasStore := range []bool{true, false} {
		api := &urAgentSignupTestApi{t: t, fault: urAgentSignupTestKeyRefused}
		server := httptest.NewServer(api)
		defer server.Close()
		state := filepath.Join(t.TempDir(), "state")
		store := sidecar.NewSidecarMemoryKeyStore()
		change := func(cli *urCli) {
			if hasStore {
				cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return store, nil }
			}
		}
		if code, _, stderr := runTestAgentSignup(t, server.URL, state, change); code == urExitOk || !strings.Contains(stderr, "run ur signup --agent again") {
			t.Fatalf("key store %v: exit %d: %s", hasStore, code, stderr)
		}
		code, stdout, stderr := runTestAgentSignup(t, server.URL, state, change)
		if code != urExitOk || len(api.creates) != 1 || strings.Contains(stdout, "the system's key store") != hasStore {
			t.Fatalf("key store %v: exit %d, %d sign-ups, %q: %s", hasStore, code, len(api.creates), stdout, stderr)
		}
		wallet, err := readUrAgentWallet(urAgentFiles(state))
		if err != nil || wallet == nil {
			t.Fatalf("key store %v: no wallet: %v", hasStore, err)
		}
		kept := sidecar.SidecarKeyStore(nil)
		if hasStore {
			kept = store
		}
		key, err := wallet.key(kept)
		if err != nil || urAgentAddress(key) != testAgentCreateAddress(api.creates[0]) {
			t.Fatalf("key store %v: the key kept is not the network's wallet's: %v", hasStore, err)
		}
		secret := base64.StdEncoding.EncodeToString(key)
		holding := []string{}
		if err := filepath.WalkDir(state, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if strings.Contains(string(content), secret) || strings.Contains(string(content), string(key)) {
				holding = append(holding, entry.Name())
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if hasStore {
			if len(holding) != 0 {
				t.Errorf("the wallet key is in the key store and in %v", holding)
			}
			continue
		}
		if len(holding) != 1 || holding[0] != urAgentWalletName {
			t.Fatalf("with no key store the wallet key is in %v", holding)
		}
		info, err := os.Stat(filepath.Join(state, urAgentDirectoryName, urAgentWalletName))
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("the wallet's file %v: %v", info, err)
		}
	}
}

// A key store that is locked, or does not open, refuses the sign-up before anything is sent, and no file stands in for
// it; one that locks after the wallet was made keeps the wallet.
func TestUrAgentSignupNeedsAnOpenKeyStore(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()
	state := filepath.Join(t.TempDir(), "state")
	store := sidecar.NewSidecarMemoryKeyStore()
	locked := func(cli *urCli) {
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return &testLockedKeyStore{SidecarKeyStore: store}, nil }
	}
	broken := func(cli *urCli) {
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return nil, errors.New("synthetic") }
	}
	for _, change := range []func(cli *urCli){locked, broken} {
		code, _, stderr := runTestAgentSignup(t, server.URL, state, change)
		wallet, err := readUrAgentWallet(urAgentFiles(state))
		if code == urExitOk || !strings.Contains(stderr, "key store") || wallet != nil || err != nil || len(api.paths) != 0 {
			t.Fatalf("exit %d, asked %v, wallet %+v %v: %s", code, api.paths, wallet, err, stderr)
		}
	}

	open := func(cli *urCli) {
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) { return store, nil }
	}
	api.fault = urAgentSignupTestKeyRefused
	if code, _, _ := runTestAgentSignup(t, server.URL, state, open); code == urExitOk {
		t.Fatal("the refused key was minted")
	}
	requests := len(api.paths)
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, locked); code == urExitOk || !strings.Contains(stderr, "unlock it") || len(api.paths) != requests {
		t.Fatalf("locked: exit %d: %s", code, stderr)
	}
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, open); code != urExitOk || len(api.creates) != 1 {
		t.Fatalf("unlocked again: exit %d, %d sign-ups: %s", code, len(api.creates), stderr)
	}
}

// The sign-up's token, payment and key go to the host table's api, whatever UR_API_URL says.
func TestUrAgentSignupAsksTheHostTablesApi(t *testing.T) {
	api, stray := &urAgentSignupTestApi{t: t}, &urAgentSignupTestApi{t: t}
	server, strayServer := httptest.NewServer(api), httptest.NewServer(stray)
	defer server.Close()
	defer strayServer.Close()
	code, _, stderr := runTestAgentSignup(t, server.URL, filepath.Join(t.TempDir(), "state"), func(cli *urCli) {
		cli.getenv = func(name string) string {
			if name == "UR_API_URL" {
				return strayServer.URL
			}
			return ""
		}
	})
	if code != urExitOk || len(api.keys) != 1 || len(stray.paths) != 0 {
		t.Fatalf("exit %d, the host table's api asked %v, the variable's %v: %s", code, api.paths, stray.paths, stderr)
	}
}

// An api that takes no double key is signed nothing: it would drop the key and leave the network on the wallet's
// signature alone.
func TestUrAgentSignupNeedsAnApiThatTakesADoubleKey(t *testing.T) {
	api := &urAgentSignupTestApi{t: t, noDoubleKey: true}
	server := httptest.NewServer(api)
	defer server.Close()
	state := filepath.Join(t.TempDir(), "state")
	for range 2 {
		code, _, stderr := runTestAgentSignup(t, server.URL, state, nil)
		if code == urExitOk || !strings.Contains(stderr, "takes no double key") || len(api.creates) != 0 || slices.Contains(api.paths, "/auth/login") {
			t.Fatalf("exit %d, asked %v: %s", code, api.paths, stderr)
		}
	}
	api.noDoubleKey = false
	if code, _, stderr := runTestAgentSignup(t, server.URL, state, nil); code != urExitOk || len(api.creates) != 1 {
		t.Fatalf("exit %d, asked %v: %s", code, api.paths, stderr)
	}
}

// The wallet's exported secret alone brings its network back on another device: the double key comes with it, and what
// another wallet gives is refused.
func TestUrAgentSignupRecoversFromTheExportedWallet(t *testing.T) {
	api := &urAgentSignupTestApi{t: t}
	server := httptest.NewServer(api)
	defer server.Close()
	first := filepath.Join(t.TempDir(), "state")
	if code, _, stderr := runTestAgentSignup(t, server.URL, first, nil); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	exported, err := readUrAgentWallet(urAgentFiles(first))
	if err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(t.TempDir(), "state")
	content, err := json.Marshal(&urAgentWallet{Blockchain: urAgentBlockchain, WalletAddress: exported.WalletAddress, SecretKey: exported.SecretKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := urAgentFiles(second).write(urAgentWalletName, content); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runTestAgentSignup(t, server.URL, second, nil)
	if code != urExitOk || len(api.creates) != 1 || len(api.keys) != 2 || !strings.Contains(stdout, exported.WalletAddress) {
		t.Fatalf("exit %d, %d sign-ups, %d keys, %q: %s", code, len(api.creates), len(api.keys), stdout, stderr)
	}
	// the network holds the key it was made with, so another double key does not sign in beside the same wallet
	api.addressDoubleKeys[exported.WalletAddress] = base64.StdEncoding.EncodeToString(make([]byte, bridge.SigningPublicKeySize))
	third := filepath.Join(t.TempDir(), "state")
	if err := urAgentFiles(third).write(urAgentWalletName, content); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runTestAgentSignup(t, server.URL, third, nil); code == urExitOk || len(api.creates) != 1 || len(api.keys) != 2 {
		t.Fatalf("exit %d, %d sign-ups, %d keys: %s", code, len(api.creates), len(api.keys), stderr)
	}
}
