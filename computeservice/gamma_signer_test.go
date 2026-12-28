package computeservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

type testGammaSignerFixture struct {
	args   GammaHotkeySignerArgs
	clock  *sidecartest.FakeClock
	policy *sidecar.ComputePolicy
	calls  atomic.Int64
}

func newTestGammaSignerFixture(t *testing.T) *testGammaSignerFixture {
	t.Helper()
	fixture := &testGammaSignerFixture{clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	fixture.policy = &sidecar.ComputePolicy{Version: 1, NotAfterMs: fixture.clock.Now().Add(time.Hour).UnixMilli()}
	fixture.args = GammaHotkeySignerArgs{
		Policy:              func() *sidecar.ComputePolicy { return fixture.policy },
		Bindings:            map[ComputeProviderId]GammaBtauthBinding{},
		Clock:               fixture.clock,
		NonceMaxSkew:        DefaultComputeBrokerSettings().DirectNonceMaxSkew,
		MessageMaxByteCount: 512,
	}
	config := fmt.Sprintf("mint_coldkey: %s\nproviders:\n", (GammaAccountId{1}).Ss58())
	for i, id := range []ComputeProviderId{ComputeProviderIdEngy, ComputeProviderIdSaygm} {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 10)}, ed25519.SeedSize))
		publicKey := GammaAccountId(key.Public().(ed25519.PublicKey))
		receiver := (GammaAccountId{byte(i + 20)}).Ss58()
		netuid := []uint32{53, 28}[i]
		config += fmt.Sprintf("  %s:\n    method: gamma\n    netuid: %d\n    service_hotkey: %s\n    api_key_hotkey: %s\n    floor_usd: 1\n",
			id, netuid, receiver, publicKey.Ss58())
		fixture.policy.Direct.Providers = append(fixture.policy.Direct.Providers, &sidecar.ComputePolicyDirect{
			Slug:           string(id),
			ApiHost:        "api." + string(id) + ".example",
			Netuid:         netuid,
			ReceiverHotkey: receiver,
			Targets:        []*sidecar.ComputePolicyDirectTarget{{Method: testDirectMethod, Path: testDirectPath}},
		})
		fixture.args.Bindings[id] = GammaBtauthBinding{
			PublicKey:     publicKey,
			Scheme:        ComputeBtauthSchemeEd25519,
			MaxSignatures: 2,
			MaxReads:      2,
			RateWindow:    time.Minute,
			Sign: func(ctx context.Context, message []byte) ([]byte, error) {
				fixture.calls.Add(1)
				return ed25519.Sign(key, message), nil
			},
		}
	}
	config += "  chutes:\n    method: manual\n    floor_usd: 1\n"
	var err error
	fixture.args.TreasuryConfig, err = ParseGammaTreasuryConfig([]byte(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (self *testGammaSignerFixture) signer(t *testing.T) *GammaHotkeySigner {
	t.Helper()
	signer, err := NewGammaHotkeySigner(self.args)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func (self *testGammaSignerFixture) message(t *testing.T, provider ComputeProviderId, nonce time.Time) []byte {
	t.Helper()
	binding := self.args.Bindings[provider]
	direct := self.policy.DirectProvider(string(provider))
	hash := sha256.Sum256([]byte("synthetic Gamma signer request"))
	message, err := computeBtauthMessage(binding.Scheme, testDirectMethod, testDirectPath, hash[:], nonce.UnixNano(),
		binding.PublicKey.Ss58(), direct.ReceiverHotkey)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func requireGammaSignerRefusal(t *testing.T, signer *GammaHotkeySigner, provider ComputeProviderId, message []byte, reason GammaSignerRefusal) {
	t.Helper()
	count := signer.RefusalCount(reason)
	signature, err := signer.SignBtauth(context.Background(), provider, message)
	if signature != nil || !errors.Is(err, reason) || signer.RefusalCount(reason) != count+1 {
		t.Fatalf("signing did not refuse and count %v, got %v", reason, err)
	}
}

func TestSignerRefusesANonBtauthMessage(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	message := fixture.message(t, ComputeProviderIdEngy, fixture.clock.Now())
	withLine := func(index int, value string) []byte {
		lines := strings.Split(string(message), "\n")
		lines[index] = value
		return []byte(strings.Join(lines, "\n"))
	}
	lines := strings.Split(string(message), "\n")
	for name, bad := range map[string][]byte{
		"arbitrary bytes":    {0x10, 0x02},
		"wrong protocol":     withLine(0, "btauth/2"),
		"wrong scheme":       withLine(1, ComputeBtauthSchemeSr25519),
		"lowercase method":   withLine(2, "post"),
		"absolute URL":       withLine(3, "https://api.engy.example/v1/chat/completions"),
		"uppercase hash":     withLine(4, strings.ToUpper(lines[4])),
		"short hash":         withLine(4, lines[4][:len(lines[4])-2]),
		"zero nonce":         withLine(5, "0"),
		"negative nonce":     withLine(5, "-1"),
		"nonce plus sign":    withLine(5, "+"+lines[5]),
		"nonce leading zero": withLine(5, "0"+lines[5]),
		"sender mismatch":    withLine(6, fixture.args.Bindings[ComputeProviderIdSaygm].PublicKey.Ss58()),
		"unbound receiver":   withLine(7, "-"),
		"empty receiver":     withLine(7, ""),
		"trailing newline":   append(bytes.Clone(message), '\n'),
		"carriage return":    withLine(7, lines[7]+"\r"),
		"oversize":           bytes.Repeat([]byte("x"), fixture.args.MessageMaxByteCount+1),
	} {
		t.Logf("case: %s", name)
		requireGammaSignerRefusal(t, signer, ComputeProviderIdEngy, bad, GammaSignerInvalidMessage)
	}
	if fixture.calls.Load() != 0 {
		t.Fatal("a malformed message reached the backend")
	}
}

func TestSignerGammaPolicyBinding(t *testing.T) {
	for name, change := range map[string]func(*testGammaSignerFixture){
		"unavailable policy": func(f *testGammaSignerFixture) { f.policy = nil },
		"expired policy":     func(f *testGammaSignerFixture) { f.policy.NotAfterMs = f.clock.Now().UnixMilli() },
		"missing provider":   func(f *testGammaSignerFixture) { f.policy.Direct.Providers = f.policy.Direct.Providers[1:] },
		"wrong receiver": func(f *testGammaSignerFixture) {
			f.policy.Direct.Providers[0].ReceiverHotkey = (GammaAccountId{42}).Ss58()
		},
		"wrong subnet":     func(f *testGammaSignerFixture) { f.policy.Direct.Providers[0].Netuid++ },
		"missing API host": func(f *testGammaSignerFixture) { f.policy.Direct.Providers[0].ApiHost = "" },
		"missing target":   func(f *testGammaSignerFixture) { f.policy.Direct.Providers[0].Targets = nil },
		"different method": func(f *testGammaSignerFixture) { f.policy.Direct.Providers[0].Targets[0].Method = "GET" },
		"different path":   func(f *testGammaSignerFixture) { f.policy.Direct.Providers[0].Targets[0].Path = "/other" },
	} {
		t.Logf("case: %s", name)
		fixture := newTestGammaSignerFixture(t)
		signer := fixture.signer(t)
		message := fixture.message(t, ComputeProviderIdEngy, fixture.clock.Now())
		change(fixture)
		requireGammaSignerRefusal(t, signer, ComputeProviderIdEngy, message, GammaSignerPolicyRefused)
		if fixture.calls.Load() != 0 {
			t.Fatal("a request outside current policy reached the backend")
		}
	}
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	message := fixture.message(t, ComputeProviderIdEngy, fixture.clock.Now())
	withQuery := bytes.Replace(message, []byte(testDirectPath), []byte(testDirectPath+"?extra=true"), 1)
	requireGammaSignerRefusal(t, signer, ComputeProviderIdEngy, withQuery, GammaSignerPolicyRefused)
	requireGammaSignerRefusal(t, signer, ComputeProviderIdChutes, message, GammaSignerUnknownProvider)
	requireGammaSignerRefusal(t, signer, ComputeProviderId("unknown-synthetic-provider"), message, GammaSignerUnknownProvider)
	fixture.policy.Direct.Providers[0].ReceiverHotkey = "invalid-synthetic-ss58"
	message = fixture.message(t, ComputeProviderIdEngy, fixture.clock.Now())
	requireGammaSignerRefusal(t, signer, ComputeProviderIdEngy, message, GammaSignerPolicyRefused)
	if fixture.calls.Load() != 0 {
		t.Fatal("an unpinned target, receiver, or provider reached the backend")
	}
}

func TestSignerGammaTreasuryBinding(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	binding := fixture.args.Bindings[ComputeProviderIdEngy]
	hotkey, err := signer.Hotkey(ComputeProviderIdEngy)
	if err != nil || hotkey.Ss58 != binding.PublicKey.Ss58() || !bytes.Equal(hotkey.PublicKey, binding.PublicKey[:]) {
		t.Fatal("the signer did not return the configured public hotkey")
	}
	hotkey.PublicKey[0] ^= 0xff
	next, err := signer.Hotkey(ComputeProviderIdEngy)
	if err != nil || !bytes.Equal(next.PublicKey, binding.PublicKey[:]) {
		t.Fatal("a caller mutated the signer's public hotkey")
	}
	for name, change := range map[string]func(*GammaBtauthBinding){
		"different public key": func(b *GammaBtauthBinding) { b.PublicKey[0] ^= 0xff },
		"unsupported scheme":   func(b *GammaBtauthBinding) { b.Scheme = ComputeBtauthSchemeHashed },
		"no backend":           func(b *GammaBtauthBinding) { b.Sign = nil },
		"no rate cap":          func(b *GammaBtauthBinding) { b.MaxSignatures = 0 },
		"no rate window":       func(b *GammaBtauthBinding) { b.RateWindow = 0 },
	} {
		t.Logf("case: %s", name)
		modified := binding
		change(&modified)
		fixture.args.Bindings[ComputeProviderIdEngy] = modified
		signer, err := NewGammaHotkeySigner(fixture.args)
		if signer != nil || !errors.Is(err, GammaSignerInvalidSetup) {
			t.Fatal("the signer accepted an invalid binding")
		}
	}
	fixture.args.Bindings = map[ComputeProviderId]GammaBtauthBinding{ComputeProviderIdChutes: binding}
	if signer, err := NewGammaHotkeySigner(fixture.args); signer != nil || !errors.Is(err, GammaSignerInvalidSetup) {
		t.Fatal("the signer accepted a manual provider")
	}
}

func TestSignerRateCap(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	engy := ComputeProviderIdEngy
	window := fixture.args.Bindings[engy].RateWindow
	sign := func(provider ComputeProviderId) {
		t.Helper()
		message := fixture.message(t, provider, fixture.clock.Now())
		if _, err := signer.SignBtauth(context.Background(), provider, message); err != nil {
			t.Fatal(err)
		}
	}
	sign(engy)
	fixture.clock.Advance(time.Second)
	sign(engy)
	fixture.clock.Advance(window - time.Second - time.Nanosecond)
	requireGammaSignerRefusal(t, signer, engy, fixture.message(t, engy, fixture.clock.Now()), GammaSignerRateLimited)
	sign(ComputeProviderIdSaygm)
	fixture.clock.Advance(time.Nanosecond)
	sign(engy)
	requireGammaSignerRefusal(t, signer, engy, fixture.message(t, engy, fixture.clock.Now()), GammaSignerRateLimited)
	fixture.clock.Advance(time.Second)
	sign(engy)
	if fixture.calls.Load() != 5 {
		t.Fatal("a capped request reached the backend")
	}
}

func TestSignerGammaConcurrentCap(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	provider := ComputeProviderIdEngy
	const attempts = 16
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range attempts {
		message := fixture.message(t, provider, fixture.clock.Now().Add(time.Duration(i)))
		group.Go(func() {
			<-start
			_, err := signer.SignBtauth(context.Background(), provider, message)
			if err != nil && !errors.Is(err, GammaSignerRateLimited) {
				t.Error(err)
			}
		})
	}
	close(start)
	group.Wait()
	if fixture.calls.Load() != 2 || signer.RefusalCount(GammaSignerRateLimited) != attempts-2 {
		t.Fatal("concurrent requests did not share one provider cap")
	}
}

func TestSignerGammaPolicyRotatesBeforeBackend(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	provider := ComputeProviderIdEngy
	message := fixture.message(t, provider, fixture.clock.Now())
	nextPolicy := *fixture.policy
	nextPolicy.Version++
	var latest atomic.Pointer[sidecar.ComputePolicy]
	latest.Store(fixture.policy)
	initialRead := make(chan struct{})
	var firstRead sync.Once
	fixture.args.Policy = func() *sidecar.ComputePolicy {
		policy := latest.Load()
		firstRead.Do(func() { close(initialRead) })
		return policy
	}
	signer := fixture.signer(t)
	binding := signer.provider(provider)
	type result struct {
		signature []byte
		err       error
	}
	done := make(chan result, 1)
	binding.calls.stateLock.Lock()
	go func() {
		signature, err := signer.SignBtauth(context.Background(), provider, message)
		done <- result{signature: signature, err: err}
	}()
	select {
	case <-initialRead:
		latest.Store(&nextPolicy)
	case early := <-done:
		binding.calls.stateLock.Unlock()
		t.Fatalf("signing finished before reading policy: %v", early.err)
	}
	binding.calls.stateLock.Unlock()
	got := <-done
	if len(binding.calls.attempts) != 1 {
		t.Fatal("the policy recheck did not follow a signing slot reservation")
	}
	if got.signature != nil || !errors.Is(got.err, GammaSignerPolicyRefused) ||
		signer.RefusalCount(GammaSignerPolicyRefused) != 1 || fixture.calls.Load() != 0 {
		t.Fatalf("a superseded policy reached the backend or returned the wrong result: %v", got.err)
	}
}

func TestSignerGammaNonceAndPolicyAtCompletion(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	provider := ComputeProviderIdEngy
	binding := fixture.args.Bindings[provider]
	originalSign := binding.Sign
	binding.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
		fixture.policy = &sidecar.ComputePolicy{Version: 2, NotAfterMs: fixture.policy.NotAfterMs}
		return originalSign(ctx, message)
	}
	fixture.args.Bindings[provider] = binding
	signer := fixture.signer(t)
	now := fixture.clock.Now()
	for _, nonce := range []time.Time{now.Add(-fixture.args.NonceMaxSkew - time.Nanosecond), now.Add(fixture.args.NonceMaxSkew + time.Nanosecond)} {
		requireGammaSignerRefusal(t, signer, provider, fixture.message(t, provider, nonce), GammaSignerNonceRefused)
	}
	if fixture.calls.Load() != 0 {
		t.Fatal("a nonce outside the window reached the backend")
	}
	requireGammaSignerRefusal(t, signer, provider, fixture.message(t, provider, now), GammaSignerPolicyRefused)
	if fixture.calls.Load() != 1 {
		t.Fatal("a fresh nonce did not reach the backend before the policy changed")
	}
}

func TestSignerGammaRejectsBackendResult(t *testing.T) {
	for _, test := range []struct {
		name   string
		finish func(*testGammaSignerFixture, context.CancelFunc, []byte) []byte
		want   GammaSignerRefusal
	}{
		{
			name: "policy expires during signing",
			finish: func(fixture *testGammaSignerFixture, _ context.CancelFunc, signature []byte) []byte {
				fixture.clock.Advance(time.Millisecond)
				return signature
			},
			want: GammaSignerPolicyRefused,
		},
		{
			name: "request canceled during signing",
			finish: func(_ *testGammaSignerFixture, cancel context.CancelFunc, signature []byte) []byte {
				cancel()
				return signature
			},
			want: GammaSignerCanceled,
		},
		{
			name: "backend reports success with a short signature",
			finish: func(_ *testGammaSignerFixture, _ context.CancelFunc, signature []byte) []byte {
				return signature[:len(signature)-1]
			},
			want: GammaSignerBackendFailed,
		},
	} {
		t.Logf("case: %s", test.name)
		fixture := newTestGammaSignerFixture(t)
		fixture.policy.NotAfterMs = fixture.clock.Now().Add(time.Millisecond).UnixMilli()
		ctx, cancel := context.WithCancel(context.Background())
		provider := ComputeProviderIdEngy
		binding := fixture.args.Bindings[provider]
		originalSign := binding.Sign
		binding.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
			signature, err := originalSign(ctx, message)
			return test.finish(fixture, cancel, signature), err
		}
		fixture.args.Bindings[provider] = binding
		signer := fixture.signer(t)
		signature, err := signer.SignBtauth(ctx, provider, fixture.message(t, provider, fixture.clock.Now()))
		if signature != nil || !errors.Is(err, test.want) || signer.RefusalCount(test.want) != 1 || fixture.calls.Load() != 1 {
			t.Fatalf("backend result did not refuse as %v: %v", test.want, err)
		}
		cancel()
	}
}

// The signer as the broker's ComputeHotkeySigner, whose limits a host keeps before it. It sets none.
type testGammaUnlimitedSigner struct {
	*GammaHotkeySigner
}

func (self *testGammaUnlimitedSigner) Permit(ctx context.Context, provider ComputeProviderId, spend ComputeHotkeySpend) error {
	return nil
}

func (self *testGammaUnlimitedSigner) SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte, spend *ComputeHotkeySpend) ([]byte, error) {
	return self.GammaHotkeySigner.SignBtauth(ctx, provider, message)
}

func newTestGammaAuthorizeWorld(t *testing.T, fixture *testGammaSignerFixture) (*testDirectWorld, *GammaHotkeySigner) {
	t.Helper()
	world := newTestDirectWorld(t, func(world *testDirectWorld) {
		world.policy.Direct.Providers[0].ReceiverHotkey = fixture.policy.Direct.Providers[0].ReceiverHotkey
		world.policy.NotAfterMs = fixture.policy.NotAfterMs
	})
	fixture.args.Clock = world.fixture.clock
	fixture.args.Policy = world.currentPolicy
	signer := fixture.signer(t)
	world.fixture.engine.deps.HotkeySigner = &testGammaUnlimitedSigner{signer}
	return world, signer
}

// A nonce the broker took just within its skew is past it once the signer signs, as an ask that the lb held up for a
// second has it. The broker says that the nonce is off its clock and holds nothing, and the same request under a new
// nonce is signed.
func TestNonceThatAgesBeforeItsSignatureIsAskedForAgain(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	provider := ComputeProviderIdEngy
	binding := fixture.args.Bindings[provider]
	sign, passes := binding.Sign, func() {}
	binding.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
		passes()
		return sign(ctx, message)
	}
	fixture.args.Bindings[provider] = binding
	world, signer := newTestGammaAuthorizeWorld(t, fixture)
	const body = `{"body":"synthetic"}`
	requestId := testComputeId("gamma-signer-aged-nonce")
	request := world.request(requestId, body)
	world.fixture.clock.Advance(fixture.args.NonceMaxSkew)
	passes = func() { world.fixture.clock.Advance(time.Millisecond) }
	requireDirectRefusal(t, world.authorize(request), ComputeRefusalInvalid, ComputeDirectInvalidNonce)
	if refused := signer.RefusalCount(GammaSignerNonceRefused); refused != 1 {
		t.Fatalf("the signer refused %d nonces, want the one", refused)
	}
	if holds, released, open := world.ledger.state(); len(holds) != 1 || len(released) != 1 || open != 0 {
		t.Fatalf("the refused ask left %d holds open of %d", open, len(holds))
	}
	passes = func() {}
	again := world.request(requestId, body)
	if headers := world.answer(world.authorize(again)).GetHeaders(); headers.GetNonce() != again.GetNonce() || headers.GetSignature() == "" {
		t.Fatalf("the ask under a new nonce was answered with %v", headers)
	}
}

func TestSignerKeysInNoErrorOrLog(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	provider := ComputeProviderIdEngy
	const canary = "gamma-signing-backend-synthetic-secret"
	binding := fixture.args.Bindings[provider]
	binding.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
		fixture.calls.Add(1)
		return []byte(canary), fmt.Errorf("%s: %s", canary, message)
	}
	fixture.args.Bindings[provider] = binding
	world, signer := newTestGammaAuthorizeWorld(t, fixture)
	message := fixture.message(t, provider, world.fixture.clock.Now())
	signature, err := signer.SignBtauth(context.Background(), provider, message)
	if signature != nil || !errors.Is(err, GammaSignerBackendFailed) {
		t.Fatal("a backend failure was not redacted")
	}
	request := world.request(testComputeId("gamma-signer-backend-failure"), `{"body":"synthetic"}`)
	response := world.authorize(request)
	requireDirectRefusal(t, response, ComputeRefusalCapacity, ComputeDirectCapacitySigner)
	holds, released, open := world.ledger.state()
	if len(holds) != 1 || len(released) != 1 || open != 0 {
		t.Fatal("the broker did not release the hold after the signer refused")
	}
	if signer.RefusalCount(GammaSignerBackendFailed) != 2 {
		t.Fatal("backend refusals were not counted")
	}
	lines := strings.Split(string(message), "\n")
	for _, output := range []string{err.Error(), world.logger.text(), response.Body.String()} {
		for _, rejected := range []string{canary, string(message), lines[4], lines[5], lines[6], lines[7]} {
			if strings.Contains(output, rejected) {
				t.Fatal("a diagnostic included signing input or backend error text")
			}
		}
	}
	requireGammaSignerRefusal(t, signer, provider, message, GammaSignerRateLimited)
	if fixture.calls.Load() != 2 {
		t.Fatal("failed backend attempts did not consume the cap")
	}
}

func TestEngineAuthorizesWithTheSigner(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	world, signer := newTestGammaAuthorizeWorld(t, fixture)
	request := world.request(testComputeId("gamma-signer-authorize"), `{"model":"glm-5.2"}`)
	answer := world.answer(world.authorize(request))
	key, err := signer.Hotkey(ComputeProviderIdEngy)
	if err != nil {
		t.Fatal(err)
	}
	headers := answer.GetHeaders()
	receiver := world.currentPolicy().Direct.Providers[0].ReceiverHotkey
	if headers.GetVersion() != ComputeBtauthVersion || headers.GetHotkey() != key.Ss58 || headers.GetReceiver() != receiver ||
		headers.GetNonce() != request.GetNonce() || headers.GetCrypto() != key.Scheme ||
		answer.GetMethod() != testDirectMethod || answer.GetTarget() != testDirectPath {
		t.Fatal("the broker did not reply with headers and the policy target")
	}
	message := strings.Join([]string{"btauth/1", "ed25519", testDirectMethod, testDirectPath,
		hex.EncodeToString(request.GetBodySha256()), strconv.FormatInt(request.GetNonce(), 10), key.Ss58, receiver}, "\n")
	signature, err := hex.DecodeString(strings.TrimPrefix(headers.GetSignature(), "0x"))
	if err != nil || !strings.HasPrefix(headers.GetSignature(), "0x") || !ed25519.Verify(key.PublicKey, []byte(message), signature) {
		t.Fatal("the fake signature did not verify over the eight request lines")
	}
	holds, _, open := world.ledger.state()
	if len(holds) != 1 || open != 1 || fixture.calls.Load() != 1 {
		t.Fatal("the broker did not reserve one hold and sign once")
	}
}

// The adapters' own reads are signed, each at its own provider, and no other GET is. A caller that may only read has no
// direct call signed, and each kind keeps its own rate.
func TestSignerAccountReads(t *testing.T) {
	fixture := newTestGammaSignerFixture(t)
	signer := fixture.signer(t)
	engy, saygm := ComputeProviderIdEngy, ComputeProviderIdSaygm
	emptySha256 := sha256.Sum256(nil)
	filledSha256 := sha256.Sum256([]byte("a body"))
	read := func(provider ComputeProviderId, target string, bodySha256 [sha256.Size]byte) []byte {
		t.Helper()
		message, err := computeBtauthMessage(ComputeBtauthSchemeEd25519, http.MethodGet, target, bodySha256[:], fixture.clock.Now().UnixNano(),
			fixture.args.Bindings[provider].PublicKey.Ss58(), fixture.policy.DirectProvider(string(provider)).ReceiverHotkey)
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	engyPublicKey := fixture.args.Bindings[engy].PublicKey
	engyHotkey, saygmHotkey := engyPublicKey.Ss58(), fixture.args.Bindings[saygm].PublicKey.Ss58()
	hash := strings.Repeat("ab", sha256.Size)
	for _, refused := range []struct {
		provider   ComputeProviderId
		target     string
		bodySha256 [sha256.Size]byte
	}{
		{provider: engy, target: "/v1/usage?nonce=1700000000000000000", bodySha256: filledSha256},
		{provider: engy, target: "/v1/usage", bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?nonce=", bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?nonce=-1", bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?nonce=01", bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?nonce=1&all=1", bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?body_sha256=" + strings.ToUpper(hash), bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?body_sha256=" + hash[2:], bodySha256: emptySha256},
		{provider: engy, target: "/v1/usage?all=1", bodySha256: emptySha256},
		{provider: engy, target: "/v1/keys?nonce=1", bodySha256: emptySha256},
		{provider: engy, target: testDirectPath, bodySha256: emptySha256},
		{provider: engy, target: "/balance?hotkey=" + engyHotkey, bodySha256: emptySha256},
		{provider: saygm, target: "/balance?hotkey=" + engyHotkey, bodySha256: emptySha256},
		{provider: saygm, target: "/v1/usage?nonce=1", bodySha256: emptySha256},
	} {
		requireGammaSignerRefusal(t, signer, refused.provider, read(refused.provider, refused.target, refused.bodySha256), GammaSignerPolicyRefused)
	}
	if signature, err := signer.SignAccountRead(context.Background(), engy, fixture.message(t, engy, fixture.clock.Now())); signature != nil || !errors.Is(err, GammaSignerPolicyRefused) {
		t.Fatalf("a caller that may only read had a direct call signed: %v", err)
	}
	if fixture.calls.Load() != 0 {
		t.Fatal("a refused read reached the backend")
	}
	byNonce, byHash := read(engy, "/v1/usage?nonce=1700000000000000000", emptySha256), read(engy, "/v1/usage?body_sha256="+hash, emptySha256)
	for _, message := range [][]byte{byNonce, byHash} {
		signature, err := signer.SignAccountRead(context.Background(), engy, message)
		if err != nil || !ed25519.Verify(engyPublicKey[:], message, signature) {
			t.Fatalf("engy's usage lookup was not signed: %v", err)
		}
	}
	if _, err := signer.SignBtauth(context.Background(), saygm, read(saygm, "/balance?hotkey="+saygmHotkey, emptySha256)); err != nil {
		t.Fatalf("SayGM's balance read was not signed: %v", err)
	}
	// engy's reads are spent, and its calls are not
	requireGammaSignerRefusal(t, signer, engy, byNonce, GammaSignerRateLimited)
	if _, err := signer.SignBtauth(context.Background(), engy, fixture.message(t, engy, fixture.clock.Now())); err != nil {
		t.Fatalf("a spent read rate stopped a direct call: %v", err)
	}
	// a receiver the policy does not pin has no read signed either
	fixture.policy.Direct.Providers[0].ReceiverHotkey = (GammaAccountId{42}).Ss58()
	fixture.clock.Advance(fixture.args.Bindings[engy].RateWindow)
	stale := bytes.Replace(read(engy, "/v1/usage?nonce=1", emptySha256), []byte((GammaAccountId{42}).Ss58()), []byte((GammaAccountId{43}).Ss58()), 1)
	requireGammaSignerRefusal(t, signer, engy, stale, GammaSignerPolicyRefused)
}

// The defaults are bounds a signer may run under, and one left out is refused.
func TestSignerSettings(t *testing.T) {
	if err := DefaultGammaSignerSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&GammaSignerSettings{MaxSignatures: 1, RateWindow: time.Minute, MessageMaxByteCount: 512}).Validate(); err == nil {
		t.Fatal("a signer with no read bound was allowed")
	}
}
