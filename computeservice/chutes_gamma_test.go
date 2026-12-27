// A synthetic SN64 service verifies the exact signed wire body, sender, receiver and nonce.
// Every request is consumed in memory. No production account or external host is used.
package computeservice

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Fixed test material. Altering the publisher must stop the next signature.
type testChutesGamma struct {
	key              ed25519.PrivateKey
	account          GammaAccountId
	service          GammaAccountId
	config           *GammaTreasuryConfig
	documents        int
	signed           int
	lastNonce        int64
	badBalance       string
	publisherChanged bool
	// what each call was permitted and signed for, and why neither is given
	permitted []ComputeHotkeySpend
	spends    []ComputeHotkeySpend
	limit     error
	// run while a request is signed; nil for none
	signing func()
}

// Public synthetic accounts and one test-only signing key.
func newTestChutesGamma(t *testing.T) *testChutesGamma {
	t.Helper()
	seed := sha256.Sum256([]byte("chutes test payer"))
	api := &testChutesGamma{key: ed25519.NewKeyFromSeed(seed[:]), service: GammaAccountId{9}}
	copy(api.account[:], api.key.Public().(ed25519.PublicKey))
	cold := GammaAccountId{8}
	config, err := ParseGammaTreasuryConfig([]byte(fmt.Sprintf(`mint_coldkey: %s
providers:
  chutes:
    method: gamma
    netuid: 64
    service_hotkey: %s
    api_key_hotkey: %s
    floor_usd: 200
`, cold.Ss58(), api.service.Ss58(), api.account.Ss58())), nil)
	if err != nil {
		t.Fatal(err)
	}
	api.config = config
	return api
}

// Never issue credentials for another provider.
func (self *testChutesGamma) Hotkey(provider ComputeProviderId) (*ComputeHotkey, error) {
	if provider != ComputeProviderIdChutes {
		return nil, errors.New("another provider")
	}
	return &ComputeHotkey{Ss58: self.account.Ss58(), PublicKey: self.account[:], Scheme: ComputeBtauthSchemeEd25519}, nil
}

// Keep what each permitted call may cost, or refuse as a passed limit does.
func (self *testChutesGamma) Permit(ctx context.Context, provider ComputeProviderId, spend ComputeHotkeySpend) error {
	if self.limit != nil {
		return self.limit
	}
	self.permitted = append(self.permitted, spend)
	return ctx.Err()
}

// Sign only request authorizations under the synthetic K_P. A read never names a cost.
func (self *testChutesGamma) SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte, spend *ComputeHotkeySpend) ([]byte, error) {
	if provider != ComputeProviderIdChutes || !strings.HasPrefix(string(message), "btauth/1\n") {
		return nil, errors.New("not an SN64 authorization")
	}
	if spend != nil {
		if strings.Split(string(message), "\n")[2] != http.MethodPost {
			return nil, errors.New("a read that names a cost")
		}
		if self.limit != nil {
			return nil, self.limit
		}
		self.spends = append(self.spends, *spend)
	}
	self.signed++
	if self.signing != nil {
		self.signing()
	}
	return ed25519.Sign(self.key, message), ctx.Err()
}

// The receiver reconstructs btauth/1 from the HTTP request without using the broker's message builder.
func (self *testChutesGamma) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		defer request.Body.Close()
	}
	if request.Header.Get("Authorization") != "" {
		return nil, errors.New("gamma sent an API key")
	}
	reply := func(body string) (*http.Response, error) {
		return &http.Response{Request: request, StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if request.URL.String() == computeChutesGammaServices {
		if request.Method != http.MethodGet || request.Header.Get(ComputeBtauthHeaderSignature) != "" {
			return nil, errors.New("signed public document request")
		}
		self.documents++
		service := self.service
		if self.publisherChanged {
			service[0]++
		}
		return reply(fmt.Sprintf(`{"publishers":[{"netuid":64,"hotkey":%q}],"payments":[{"type":"gamma","signature":"btauth/1","balance":%q}]}`, service.Ss58(), computeChutesGammaBalance))
	}
	var body []byte
	if request.Body != nil {
		data, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		body = data
	}
	nonce := request.Header.Get(ComputeBtauthHeaderNonce)
	value, err := strconv.ParseInt(nonce, 10, 64)
	if err != nil || value <= self.lastNonce {
		return nil, errors.New("repeated or missing nonce")
	}
	self.lastNonce = value
	digest := sha256.Sum256(body)
	message := strings.Join([]string{"btauth/1", "ed25519", request.Method, request.URL.RequestURI(), hex.EncodeToString(digest[:]), nonce, self.account.Ss58(), self.service.Ss58()}, "\n")
	signature, err := hex.DecodeString(strings.TrimPrefix(request.Header.Get(ComputeBtauthHeaderSignature), "0x"))
	if err != nil || request.Header.Get(ComputeBtauthHeaderHotkey) != self.account.Ss58() || request.Header.Get(ComputeBtauthHeaderReceiver) != self.service.Ss58() ||
		request.Header.Get(ComputeBtauthHeaderCrypto) != "ed25519" || request.Header.Get(ComputeBtauthHeaderVersion) != ComputeBtauthVersion ||
		!ed25519.Verify(self.account[:], []byte(message), signature) {
		return nil, errors.New("unverified request")
	}
	switch request.URL.Path {
	case "/gamma/balance":
		if request.URL.String() != computeChutesGammaBalance || request.Method != http.MethodGet {
			return nil, errors.New("balance redirected")
		}
		if self.badBalance != "" {
			return reply(self.badBalance)
		}
		return reply(fmt.Sprintf(`{"hotkey":%q,"balance_micro":12345}`, self.account.Ss58()))
	case "/e2e/instances/chute-test-0001":
		return reply(`{"instances":[{"instance_id":"first","e2e_pubkey":"Aw==","nonces":["same","second"]}]}`)
	case "/e2e/invoke":
		if string(body) != "sealed" {
			return nil, errors.New("changed envelope")
		}
		response, _ := reply("answer")
		response.Header.Set(testChutesTeeInvocationId, "served")
		return response, nil
	}
	return nil, errors.New("unexpected request")
}

// Construct the actual registry adapter over the signed fixture policy.
func (self *testChutesGamma) provider(t *testing.T, w *testTeeRelay) *chutesProvider {
	t.Helper()
	pinTestChutesTeeRoute(w)
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee = testChutesTeeSettings()
	settings.Gamma = self.config
	args := &ComputeProviderArgs{
		paymentStopped: func(context.Context) (bool, error) { return false, nil },
		Settings:       DefaultComputeProviderSettings(), Policy: func() *sidecar.ComputePolicy { return w.policy },
		HttpClient: &http.Client{Transport: self}, HotkeySigner: self, Clock: sidecartest.NewFakeClock(w.now),
		Credentials: func() ([]byte, error) { t.Fatal("gamma read USDC credentials"); return nil, nil },
	}
	provider, err := newChutesProvider(args, settings)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// Balance, instance list and opaque invocation each use their own signed request on one fixed clock.
func TestChutesGammaEachRelaySignsTheWireBody(t *testing.T) {
	w := newTestTeeRelay(t)
	api := newTestChutesGamma(t)
	provider := api.provider(t, w)
	payment := provider.Payment()
	if payment.Method != ComputeProviderPaymentGamma || payment.ServiceHotkey != api.service.Ss58() || payment.ApiKeyHotkey != api.account.Ss58() || payment.Netuid != 64 {
		t.Fatalf("payment %+v", payment)
	}
	ctx := t.Context()
	balance, err := provider.Balance(ctx)
	if err != nil || balance != 12_345_000 {
		t.Fatalf("balance %d: %v", balance, err)
	}
	keys, err := provider.InstanceKeys(ctx, w.pinned.modelId)
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %+v: %v", keys, err)
	}
	stream, err := provider.Invoke(ctx, &ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte("sealed")})
	if err != nil {
		t.Fatal(err)
	}
	stream.Body.Close()
	if api.documents != 3 || api.signed != 3 || stream.RequestId != "served" {
		t.Fatalf("documents %d, signatures %d, request %s", api.documents, api.signed, stream.RequestId)
	}
}

// A changed service or account fails closed, including at a gate just checked. No implicit fallback.
func TestChutesGammaGateRechecksPublisher(t *testing.T) {
	api := newTestChutesGamma(t)
	provider := api.provider(t, newTestTeeRelay(t))
	account := computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: api.account.Ss58(), unitId: ComputeChutesGammaUnit}
	if err := provider.checkAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	api.publisherChanged = true
	if err := provider.checkAccount(t.Context(), account); err == nil || api.documents != 2 {
		t.Fatal("reused a stale publisher")
	}
	if _, err := provider.Balance(t.Context()); err == nil || api.signed != 0 {
		t.Fatal("signed after rotation")
	}
	provider.settings.UsdcFallback = true
	if provider.Payment().Method != ComputeProviderPaymentNone || provider.settings.Validate() == nil {
		t.Fatal("two simultaneous payment methods")
	}
	provider.settings.Gamma = nil
	if err := provider.checkAccount(t.Context(), account); err == nil {
		t.Fatal("USDC reused a gamma balance")
	}
	provider.settings.UsdcFallback = false
	if provider.Payment().Method != ComputeProviderPaymentNone {
		t.Fatal("fallback without approval")
	}
}

// A malformed or wrong-account response may never replenish the account. Explicit zero remains a reading.
func TestChutesGammaBalanceNamesTheHotkey(t *testing.T) {
	api := newTestChutesGamma(t)
	provider := api.provider(t, newTestTeeRelay(t))
	for _, answer := range []string{`{}`, `{"hotkey":"other","balance_micro":123}`, fmt.Sprintf(`{"hotkey":%q,"balance_micro":9223372036854775807}`, api.account.Ss58()), `{}{}`} {
		api.badBalance = answer
		if _, err := provider.Balance(t.Context()); err == nil {
			t.Fatalf("accepted %s", answer)
		}
	}
	api.badBalance = fmt.Sprintf(`{"hotkey":%q,"balance_micro":0}`, api.account.Ss58())
	if value, err := provider.Balance(t.Context()); err != nil || value != 0 {
		t.Fatalf("zero %d: %v", value, err)
	}
}

// Two calls race the last eight units. The unsuccessful hold pages once, creates no second
// reservation, and cannot consume a USDC balance. No provider or signer runs on either reservation.
func TestChutesGammaConcurrentHoldsPageOnCapacity(t *testing.T) {
	api := newTestChutesGamma(t)
	ref := computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: api.account.Ss58(), unitId: ComputeChutesGammaUnit}
	ledger := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	ledger.ref = ref
	ledger.exposure.account = ref
	now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	policy := testChutesUsdcTeePolicy(now)
	evidence := computeChutesUsdcEvidence{account: ref, expiresAt: now.Add(time.Hour)}
	settings := DefaultComputeChutesUsdcSettings()
	settings.AccountId = ref.accountId
	settings.UnitId = ref.unitId
	store := newTestChutesUsdcStore(ledger)
	account, err := newComputeChutesUsdcAccount(&computeChutesUsdcAccountArgs{
		settings: settings, now: func() time.Time { return now }, policy: func() *sidecar.ComputePolicy { return policy }, store: store,
		verifyAccount: func(context.Context, computeUsdcAccountRef, time.Time) (computeChutesUsdcEvidence, error) {
			return evidence, nil
		},
		verifyTechnicalGate: func(context.Context, computeUsdcAccountRef, *sidecar.ComputePolicyProvider, time.Time) (computeChutesUsdcEvidence, error) {
			return evidence, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var pages atomic.Int64
	account.pageGamma = func() { pages.Add(1) }
	if err := account.observeGamma(t.Context(), nil, 8, now); err != nil {
		t.Fatal(err)
	}
	replies := make(chan *ComputeRefusal, 2)
	for range 2 {
		go func() {
			replies <- account.admit(t.Context(), sidecar.NewId(), sidecar.NewId(), 8)
		}()
	}
	refusals := 0
	for range 2 {
		if answer := <-replies; answer != nil {
			if answer.Code != ComputeRefusalCapacity || answer.RetryAfter <= 0 {
				t.Fatalf("refusal %+v", answer)
			}
			refusals++
		}
	}
	exposure, count := store.exposure()
	if pages.Load() != 1 || refusals != 1 || count != 1 || exposure.heldUnits != 8 {
		t.Fatalf("pages %d refusals %d holds %d units %d", pages.Load(), refusals, count, exposure.heldUnits)
	}
}

// A call through the broker is permitted and signed once, for its own reservation at the reserved amount. Past a limit
// it is refused before it is sent: nothing reaches Chutes, both holds are released and the person is charged nothing,
// whether the limit is met before the stream opens or only at the signature.
func TestChutesGammaCallsAreSignedWithinTheirReservation(t *testing.T) {
	for _, limited := range []bool{false, true} {
		w := newTestTeeRelay(t)
		api := newTestChutesGamma(t)
		provider := api.provider(t, w)
		adapter, err := provider.teeAdapter(w.pinned)
		if err != nil {
			t.Fatal(err)
		}
		w.terms.nanoUsdPerUnit = 1
		op := computeTeeOperation{opKey: sidecar.NewId(), grant: computeTeeGrant{pick: computeTeePick{terms: w.terms, instance: "first", nonceHash: testChutesTeeNonceHash("same")}}}
		op.grant.pick.terms.route = w.pinned
		want := ComputeHotkeySpend{RequestId: op.opKey, NanoUsd: int64(w.terms.reserveUnits) * w.terms.nanoUsdPerUnit}
		if limited {
			api.limit = errors.New("past day_max_usd")
		}
		if err := adapter.permitSpend(t.Context(), op.dispatch()); (err != nil) != limited {
			t.Fatalf("limited %t: permitted %v", limited, err)
		}
		call := ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte("sealed")}
		stream, submitted, err := adapter.invoke(t.Context(), op.dispatch(), w.now.Add(time.Minute), call)
		if limited {
			if stream != nil || submitted != (computeTeeDispatch{}) || !errors.Is(err, errComputeTeeRefused) || !strings.Contains(err.Error(), "day_max_usd") || api.lastNonce != 0 {
				t.Fatalf("a call past its limit answered %v, %+v, nonce %d", err, submitted, api.lastNonce)
			}
			continue
		}
		if err != nil || submitted != op.dispatch() {
			t.Fatalf("a call within its limits: %+v, %v", submitted, err)
		}
		stream.Body.Close()
		if len(api.permitted) != 1 || api.permitted[0] != want || len(api.spends) != 1 || api.spends[0] != want {
			t.Fatalf("permitted %+v and signed %+v, want %+v", api.permitted, api.spends, want)
		}
	}
}

// A send deadline that passes while the signature is made sends nothing and is a refusal before the send, on which the
// broker gives both holds back at once; one that has not passed sends the same call.
func TestChutesGammaDeadlineDuringTheSignatureIsARefusalBeforeTheSend(t *testing.T) {
	for _, late := range []bool{true, false} {
		w := newTestTeeRelay(t)
		api := newTestChutesGamma(t)
		adapter, err := api.provider(t, w).teeAdapter(w.pinned)
		if err != nil {
			t.Fatal(err)
		}
		now := w.now
		until := now.Add(time.Minute)
		adapter.now = func() time.Time { return now }
		api.signing = func() {
			if late {
				now = until
			}
		}
		dispatch := computeTeeDispatch{opKey: sidecar.NewId(), route: w.pinned, instance: "first", nonceHash: testChutesTeeNonceHash("same")}
		stream, submitted, err := adapter.invoke(t.Context(), dispatch, until,
			ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte("sealed")})
		if api.signed != 1 {
			t.Fatalf("late %v: signed %d times: %v", late, api.signed, err)
		}
		if late && (!errors.Is(err, errComputeTeeRefused) || stream != nil || submitted != (computeTeeDispatch{}) || api.lastNonce != 0) {
			t.Fatalf("a call past its deadline: %v, sent %t", err, api.lastNonce != 0)
		}
		if !late {
			if err != nil || api.lastNonce == 0 {
				t.Fatalf("a call before its deadline: %v", err)
			}
			stream.Body.Close()
		}
	}
}

// K_P's signer under the account's limits, which a host keeps before it (ComputeHotkeySigner).
type testChutesLimitedSigner struct {
	*GammaHotkeySigner
	account *testChutesGamma
}

func (self *testChutesLimitedSigner) Permit(ctx context.Context, provider ComputeProviderId, spend ComputeHotkeySpend) error {
	return self.account.Permit(ctx, provider, spend)
}

func (self *testChutesLimitedSigner) SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte, spend *ComputeHotkeySpend) ([]byte, error) {
	if spend != nil {
		if err := self.account.Permit(ctx, provider, *spend); err != nil {
			return nil, err
		}
	}
	return self.GammaHotkeySigner.SignBtauth(ctx, provider, message)
}

// K_P's signer signs what the adapter sends Chutes in gamma, its balance read, a pinned model's instance list and the
// post of a sealed call, to the reviewed service hotkey alone. Nothing else is signed for Chutes, and a caller that may
// only read has the balance and no call.
func TestSignerSignsChutesRelayedCalls(t *testing.T) {
	w := newTestTeeRelay(t)
	api := newTestChutesGamma(t)
	provider := api.provider(t, w)
	clock := sidecartest.NewFakeClock(w.now)
	settings := DefaultGammaSignerSettings()
	signer, err := NewGammaHotkeySigner(GammaHotkeySignerArgs{
		TreasuryConfig: api.config, Policy: func() *sidecar.ComputePolicy { return w.policy }, Clock: clock,
		NonceMaxSkew: DefaultComputeBrokerSettings().DirectNonceMaxSkew, MessageMaxByteCount: settings.MessageMaxByteCount,
		Bindings: map[ComputeProviderId]GammaBtauthBinding{ComputeProviderIdChutes: {
			PublicKey: api.account, Scheme: ComputeBtauthSchemeEd25519,
			MaxSignatures: settings.MaxSignatures, MaxReads: settings.MaxReads, RateWindow: settings.RateWindow,
			Sign: func(ctx context.Context, message []byte) ([]byte, error) {
				return api.SignBtauth(ctx, ComputeProviderIdChutes, message, nil)
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider.args.HotkeySigner = &testChutesLimitedSigner{GammaHotkeySigner: signer, account: api}
	if balance, err := provider.Balance(t.Context()); err != nil || balance != 12_345_000 {
		t.Fatalf("balance %d: %v", balance, err)
	}
	if keys, err := provider.InstanceKeys(t.Context(), w.pinned.modelId); err != nil || len(keys) != 1 {
		t.Fatalf("keys %+v: %v", keys, err)
	}
	stream, err := provider.Invoke(t.Context(), &ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte("sealed")})
	if err != nil {
		t.Fatal(err)
	}
	stream.Body.Close()
	if api.signed != 3 {
		t.Fatalf("%d signatures, want 3", api.signed)
	}

	message := func(method string, target string, body string, receiver GammaAccountId) []byte {
		t.Helper()
		digest := sha256.Sum256([]byte(body))
		message, err := computeBtauthMessage(ComputeBtauthSchemeEd25519, method, target, digest[:], clock.Now().UnixNano(), api.account.Ss58(), receiver.Ss58())
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	list, invoke := w.pinned.instances.Path, w.pinned.invoke.Path
	for name, refused := range map[string][]byte{
		"another receiver's call":    message(http.MethodPost, invoke, "sealed", GammaAccountId{10}),
		"another receiver's balance": message(http.MethodGet, computeChutesGammaBalancePath, "", GammaAccountId{10}),
		"a model the policy omits":   message(http.MethodGet, list+"-other", "", api.service),
		"a list with a body":         message(http.MethodGet, list, "a body", api.service),
		"a post to the list":         message(http.MethodPost, list, "sealed", api.service),
		"a get of the invoke route":  message(http.MethodGet, invoke, "", api.service),
		"a call without a TEE":       message(http.MethodPost, "/v1/chat/completions", "sealed", api.service),
		"a balance with a query":     message(http.MethodGet, computeChutesGammaBalancePath+"?hotkey="+api.account.Ss58(), "", api.service),
	} {
		if signature, err := signer.SignBtauth(t.Context(), ComputeProviderIdChutes, refused); signature != nil || !errors.Is(err, GammaSignerPolicyRefused) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, call := range map[string][]byte{"its list": message(http.MethodGet, list, "", api.service), "its invoke": message(http.MethodPost, invoke, "sealed", api.service)} {
		if signature, err := signer.SignAccountRead(t.Context(), ComputeProviderIdChutes, call); signature != nil || !errors.Is(err, GammaSignerPolicyRefused) {
			t.Fatalf("a caller that may only read had %s signed: %v", name, err)
		}
	}
	// the policy drops Chutes: no call more, and what stands there is still read
	w.policy.Providers = nil
	if _, err := signer.SignBtauth(t.Context(), ComputeProviderIdChutes, message(http.MethodPost, invoke, "sealed", api.service)); !errors.Is(err, GammaSignerPolicyRefused) {
		t.Fatalf("a call after the policy dropped Chutes: %v", err)
	}
	if _, err := signer.SignAccountRead(t.Context(), ComputeProviderIdChutes, message(http.MethodGet, computeChutesGammaBalancePath, "", api.service)); err != nil {
		t.Fatalf("the balance after the policy dropped Chutes: %v", err)
	}
	if api.signed != 4 {
		t.Fatalf("%d signatures, want 4: a refused message reached the key", api.signed)
	}
}
