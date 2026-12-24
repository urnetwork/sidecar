package computeservice_test

// What the direct providers' external tests share (PROV-M12-02, PROV-M12-03): a world of computetest's fake provider of
// a kind, K_P's signer standing on the fake's trusted sender, the policy's direct entry the fake answers for, and the
// provider's model list served from testdata where the fake serves none (the fake is CTEST-M12-06's, the direct path's
// routes alone). Everything runs on one fake clock, which the fake's btauth/1 window reads.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// K_P's signer as a test holds it: the fake's trusted sender signs each btauth/1 message the adapter made, after the
// message is held to the guide's eight lines as the fake rebuilds them, so the adapter's lines and the fake's verifier
// agree byte for byte.
type testDirectHotkeys struct {
	fake *computetest.FakeBtauthSigner

	stateLock sync.Mutex
	messages  [][]byte
	refuse    bool
}

// See computeservice.ComputeHotkeySigner.
func (self *testDirectHotkeys) Hotkey(provider computeservice.ComputeProviderId) (*computeservice.ComputeHotkey, error) {
	return &computeservice.ComputeHotkey{Ss58: self.fake.Hotkey(), Scheme: self.fake.Scheme()}, nil
}

// See computeservice.ComputeHotkeySigner. It sets no limits.
func (self *testDirectHotkeys) Permit(ctx context.Context, provider computeservice.ComputeProviderId, spend computeservice.ComputeHotkeySpend) error {
	return ctx.Err()
}

// See computeservice.ComputeHotkeySigner.
func (self *testDirectHotkeys) SignBtauth(ctx context.Context, provider computeservice.ComputeProviderId, message []byte, spend *computeservice.ComputeHotkeySpend) ([]byte, error) {
	if spend != nil {
		return nil, errors.New("a read that names a cost")
	}
	self.stateLock.Lock()
	self.messages = append(self.messages, bytes.Clone(message))
	refuse := self.refuse
	self.stateLock.Unlock()
	if refuse {
		return nil, errors.New("the signer refused")
	}
	lines := strings.Split(string(message), "\n")
	if len(lines) != 8 {
		return nil, errors.New("a message that is not eight lines")
	}
	bodySha256, err := hex.DecodeString(lines[4])
	if err != nil {
		return nil, err
	}
	nonce, err := strconv.ParseInt(lines[5], 10, 64)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(computetest.FakeBtauthMessage(lines[1], lines[2], lines[3], bodySha256, nonce, lines[6], lines[7]), message) {
		return nil, errors.New("the adapter's eight lines differ from the guide's")
	}
	header, err := self.fake.Sign(lines[2], lines[3], bodySha256, nonce, lines[7])
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimPrefix(header.Get("X-Bittensor-Signature"), "0x"))
}

// The messages signed so far.
func (self *testDirectHotkeys) signed() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.messages)
}

// A transport that answers GET /v1/models from a test's bytes, which the fake does not serve, and sends everything
// else to the fake.
type testModelsTransport struct {
	models []byte
	next   http.RoundTripper
}

// See http.RoundTripper.
func (self *testModelsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method == http.MethodGet && request.URL.Path == "/v1/models" && self.models != nil {
		recorder := httptest.NewRecorder()
		recorder.Header().Set("Content-Type", "application/json")
		recorder.WriteHeader(http.StatusOK)
		recorder.Write(self.models)
		response := recorder.Result()
		response.Request = request
		return response, nil
	}
	return self.next.RoundTrip(request)
}

// One fake provider and what an adapter is built over.
type testDirectWorld struct {
	t        *testing.T
	clock    *sidecartest.FakeClock
	provider *computetest.FakeInferenceProvider
	sender   *computetest.FakeBtauthSigner
	hotkeys  *testDirectHotkeys
	// the policy the adapter reads, which a test may change before it calls
	policy *sidecar.ComputePolicy
	// the model list GET /v1/models answers, nil for the fake's 404
	models []byte
	// engy's section of compute-providers.yml, nil for none
	credentials []byte
	settings    *computeservice.ComputeProviderSettings
}

// The bytes of a testdata file, its path from testdata/infer.
func testDirectFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "infer", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A world of a fake provider of kind serving models, its sender trusted with a large balance, the policy's direct
// line its entry alone.
func newTestDirectWorld(t *testing.T, kind computetest.FakeInferenceProviderKind, models []*computetest.FakeInferenceModel) *testDirectWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	sender := computetest.NewFakeBtauthSigner("prov-m12-02", "k_p "+string(kind))
	provider, err := computetest.NewFakeInferenceProvider(&computetest.FakeInferenceProviderArgs{
		Kind:    kind,
		Seed:    "prov-m12-02 " + string(kind),
		Clock:   clock,
		Models:  models,
		Senders: []*computetest.FakeBtauthSigner{sender},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(sender.Hotkey(), 1_000_000_000)
	id := computeservice.ComputeProviderId(kind)
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Payments = map[computeservice.ComputeProviderId]*computeservice.ComputeProviderPayment{
		id: {Method: computeservice.ComputeProviderPaymentGamma, Netuid: provider.PolicyDirect().Netuid, ServiceHotkey: provider.ReceiverHotkey(), ApiKeyHotkey: sender.Hotkey()},
	}
	return &testDirectWorld{
		t:        t,
		clock:    clock,
		provider: provider,
		sender:   sender,
		hotkeys:  &testDirectHotkeys{fake: sender},
		policy:   &sidecar.ComputePolicy{Version: 1, Direct: sidecar.ComputePolicyDirectLine{Providers: []*sidecar.ComputePolicyDirect{provider.PolicyDirect()}}},
		settings: settings,
	}
}

// The args an adapter of the world's provider is built over.
func (self *testDirectWorld) args() *computeservice.ComputeProviderArgs {
	fakeClient := self.provider.HttpClient()
	return &computeservice.ComputeProviderArgs{
		Id:       computeservice.ComputeProviderId(self.provider.Kind()),
		Settings: self.settings,
		Policy:   func() *sidecar.ComputePolicy { return self.policy },
		Credentials: func() ([]byte, error) {
			if self.credentials == nil {
				return nil, errors.New("this block holds no credentials")
			}
			return self.credentials, nil
		},
		HttpClient: &http.Client{
			Transport:     &testModelsTransport{models: self.models, next: fakeClient.Transport},
			CheckRedirect: fakeClient.CheckRedirect,
		},
		HotkeySigner: self.hotkeys,
		Clock:        self.clock,
	}
}

// The policy's direct entry for the world's provider.
func (self *testDirectWorld) direct() *sidecar.ComputePolicyDirect {
	return self.policy.Direct.Providers[0]
}

// A chat completion's body for model, as a device would send it.
func testDirectBody(model string, text string, stream bool) []byte {
	streamText := "false"
	if stream {
		streamText = "true"
	}
	return []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"` + text + `"}],"stream":` + streamText + `,"user":"00112233445566778899aabbccddeeff","provider":{"zdr":true}}`)
}

// Sends body to the fake as a device sends a direct call, signed under K_P with nonce: its status and answer.
func (self *testDirectWorld) call(body []byte, nonce int64) (int, []byte) {
	self.t.Helper()
	bodySha256 := sha256.Sum256(body)
	header, err := self.sender.Sign(http.MethodPost, sidecar.InferProviderChatCompletionsPath, bodySha256[:], nonce, self.provider.ReceiverHotkey())
	if err != nil {
		self.t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, self.provider.Url()+sidecar.InferProviderChatCompletionsPath, bytes.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := self.provider.HttpClient().Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	return response.StatusCode, answer
}

// The next nonce a test's device call takes: the clock moved on a millisecond first, so no nonce of the adapter's and
// none of a call's share an instant.
func (self *testDirectWorld) nextNonce() int64 {
	self.clock.Advance(time.Millisecond)
	return self.clock.Now().UnixNano()
}

// The decimal text of nonce, as the broker hands DirectUsage a call's nonce.
func testDirectNonceText(nonce int64) []byte {
	return []byte(strconv.FormatInt(nonce, 10))
}
