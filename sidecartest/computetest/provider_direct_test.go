package computetest

// CTEST-M12-06's tests (DESIGN-COMPUTE §18's names-and-direct-path row): the fake provider verifies btauth/1 for real
// and refuses every request it cannot check, answers usage lookups in N2's three states, serves another model when
// the script says so, signs receipts that verify under its published key over the request's hash, and refuses a call
// its account cannot cover.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A provider of kind on a fake clock trusting the broker's signer, with two models (a cheap one with an alias and a
// costlier one) and a balance that covers any test call.
type testProviderWorld struct {
	provider *FakeInferenceProvider
	clock    *sidecartest.FakeClock
	signer   *FakeBtauthSigner
}

func newTestProviderWorld(t *testing.T, kind FakeInferenceProviderKind, extraSenders ...*FakeBtauthSigner) *testProviderWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	signer := NewFakeBtauthSigner("provider test", "k_p")
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{
		Kind:  kind,
		Seed:  "provider test " + string(kind),
		Clock: clock,
		Models: []*FakeInferenceModel{
			{
				ModelId: "fake-glm-5", Aliases: []string{"fake-glm-5-0731"}, ContextWindow: 262144, MaxOutput: 8192,
				InputMicroUsdPerMillion: 680000, OutputMicroUsdPerMillion: 1500000, CachedInputMicroUsdPerMillion: 180000, ZeroRetention: true,
			},
			{
				ModelId: "fake-kimi-3", ContextWindow: 1048576, MaxOutput: 32768,
				InputMicroUsdPerMillion: 1950000, OutputMicroUsdPerMillion: 9750000, CachedInputMicroUsdPerMillion: 195000,
			},
		},
		Senders: append([]*FakeBtauthSigner{signer}, extraSenders...),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(signer.Hotkey(), 1000000000)
	return &testProviderWorld{provider: provider, clock: clock, signer: signer}
}

// A chat completion body for model, with the 16 random bytes a device puts in user (§6.6).
func testProviderBody(t *testing.T, model string, stream bool, zeroRetention bool) []byte {
	t.Helper()
	value := map[string]any{
		"model":      model,
		"messages":   []map[string]string{{"role": "user", "content": "a synthetic prompt"}},
		"stream":     stream,
		"max_tokens": 1024,
		"user":       hex.EncodeToString(fakeBytes("provider test", "user "+sidecar.NewId().String(), 16)),
	}
	if zeroRetention {
		value["provider"] = map[string]bool{"zdr": true}
	}
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A signed request of method target with body, its nonce the clock's now less age.
type testProviderRequest struct {
	method string
	target string
	body   []byte
	// the time the nonce is from, relative to the clock's now
	nonceAge time.Duration
	signer   *FakeBtauthSigner
	// changes the headers after signing, a tamper
	mutate func(header http.Header)
	// sent in place of the body or target signed, a tamper
	sentBody   []byte
	sentTarget string
}

// Sends request to world's provider and answers the response, read whole, and the nonce it carried.
func (self *testProviderWorld) send(t *testing.T, request *testProviderRequest) (*http.Response, []byte, int64) {
	t.Helper()
	method := request.method
	if method == "" {
		method = http.MethodPost
	}
	target := request.target
	if target == "" {
		target = "/v1/chat/completions"
	}
	signer := request.signer
	if signer == nil {
		signer = self.signer
	}
	// each request a nonce of its own
	self.clock.Advance(time.Microsecond)
	nonce := self.clock.Now().Add(-request.nonceAge).UnixNano()
	header, err := signer.Sign(method, target, FakeBtauthBodySha256(request.body), nonce, self.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	sentBody := request.body
	if request.sentBody != nil {
		sentBody = request.sentBody
	}
	sentTarget := target
	if request.sentTarget != "" {
		sentTarget = request.sentTarget
	}
	httpRequest, err := http.NewRequestWithContext(context.Background(), method, self.provider.Url()+sentTarget, bytes.NewReader(sentBody))
	if err != nil {
		t.Fatal(err)
	}
	httpRequest.Header = header
	if request.mutate != nil {
		request.mutate(httpRequest.Header)
	}
	response, err := self.provider.HttpClient().Do(httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, body, nonce
}

// The provider's error word in body.
func testProviderError(body []byte) string {
	value := map[string]string{}
	json.Unmarshal(body, &value)
	return value["error"]
}

// btauth/1's eight lines as the guide gives them, over its vector's body hash, then a signed call that passes, and each
// tamper the guide's checks refuse, each 401 before anything is run: another key, a changed body, a changed target, a
// substituted scheme, another receiver, a nonce past the window either way, a replay, a sender the provider does not
// trust, an sr25519 sender it cannot check, a malformed signature and a missing version; a stopped hotkey is 403.
func TestFakeProviderRefusesABadSignature(t *testing.T) {
	// the guide's vector: sha256 of {"prompt": "hello"}, and the eight lines over it
	vectorHash := FakeBtauthBodySha256([]byte(`{"prompt": "hello"}`))
	if hex.EncodeToString(vectorHash) != "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc" {
		t.Fatalf("the guide's body hash: %x", vectorHash)
	}
	message := FakeBtauthMessage(FakeBtauthSchemeEd25519, "post", "/generate?stream=false", vectorHash, 1752076800000000000, "5SenderSs58", "5ReceiverSs58")
	want := "btauth/1\ned25519\nPOST\n/generate?stream=false\n341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc\n1752076800000000000\n5SenderSs58\n5ReceiverSs58"
	if string(message) != want {
		t.Fatalf("the eight lines:\n%s", message)
	}
	if unbound := FakeBtauthMessage(FakeBtauthSchemeEd25519, "GET", "/", vectorHash, 1, "s", ""); !strings.HasSuffix(string(unbound), "\ns\n-") {
		t.Fatalf("an unbound receiver: %q", unbound)
	}
	if hotkey := NewFakeBtauthSigner("provider test", "k_p").Hotkey(); !strings.HasPrefix(hotkey, "5") || len(hotkey) != 48 {
		t.Fatalf("an SS58 hotkey under prefix 42 is 48 characters from 5: %q", hotkey)
	}

	uncheckable := NewFakeSr25519Sender("provider test", "sr25519")
	world := newTestProviderWorld(t, FakeInferenceProviderEngy, uncheckable)
	body := testProviderBody(t, "fake-glm-5", false, false)
	world.provider.Script(&FakeInferenceTurn{Deltas: []string{"ok"}, Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 2}})
	response, answer, _ := world.send(t, &testProviderRequest{body: body})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a signed call answered %d %q", response.StatusCode, answer)
	}

	stranger := NewFakeBtauthSigner("provider test", "stranger")
	other, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Seed: "another provider", Clock: world.clock, Senders: []*FakeBtauthSigner{world.signer}})
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	forged := NewFakeBtauthSigner("provider test", "forger")
	forgedHeader, err := forged.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(body), world.clock.Now().UnixNano(), world.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	setHeader := func(name string, value string) func(header http.Header) {
		return func(header http.Header) {
			if value == "" {
				header.Del(name)
			} else {
				header.Set(name, value)
			}
		}
	}
	upperCase := func(header http.Header) {
		header.Set("X-Bittensor-Signature", "0x"+strings.ToUpper(strings.TrimPrefix(header.Get("X-Bittensor-Signature"), "0x")))
	}
	cases := []struct {
		label   string
		request *testProviderRequest
		status  int
		err     error
	}{
		{label: "another key's signature", request: &testProviderRequest{body: body, mutate: setHeader("X-Bittensor-Signature", forgedHeader.Get("X-Bittensor-Signature"))}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "a changed body", request: &testProviderRequest{body: body, sentBody: testProviderBody(t, "fake-kimi-3", false, false)}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "a changed target", request: &testProviderRequest{body: body, target: "/v1/chat/completions?stream=false", sentTarget: "/v1/chat/completions"}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "a substituted scheme", request: &testProviderRequest{body: body, mutate: setHeader("X-Bittensor-Crypto", "")}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "another receiver", request: &testProviderRequest{body: body, mutate: setHeader("X-Bittensor-Receiver", other.ReceiverHotkey())}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "a nonce 11 s old", request: &testProviderRequest{body: body, nonceAge: 11 * time.Second}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "a nonce 3 s ahead", request: &testProviderRequest{body: body, nonceAge: -3 * time.Second}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "an untrusted sender", request: &testProviderRequest{body: body, signer: stranger}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "an upper-case signature", request: &testProviderRequest{body: body, mutate: upperCase}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
		{label: "no version", request: &testProviderRequest{body: body, mutate: setHeader("X-Bittensor-Version", "")}, status: http.StatusUnauthorized, err: ErrFakeProviderBtauth},
	}
	for _, c := range cases {
		before := len(world.provider.Refusals())
		response, answer, _ := world.send(t, c.request)
		refusals := world.provider.Refusals()
		if response.StatusCode != c.status || len(refusals) != before+1 || !errors.Is(refusals[len(refusals)-1].Err, c.err) {
			t.Errorf("%s: answered %d %q, refusal %+v", c.label, response.StatusCode, answer, refusals[len(refusals)-1])
		}
	}

	// the same signed request twice: the second is a replay
	world.provider.Script(&FakeInferenceTurn{Deltas: []string{"once"}, Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 1}})
	world.clock.Advance(time.Microsecond)
	nonce := world.clock.Now().UnixNano()
	header, err := world.signer.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(body), nonce, world.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	statuses := []int{}
	for range 2 {
		request, err := http.NewRequest(http.MethodPost, world.provider.Url()+"/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header = header.Clone()
		response, err := world.provider.HttpClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		statuses = append(statuses, response.StatusCode)
	}
	if statuses[0] != http.StatusOK || statuses[1] != http.StatusUnauthorized {
		t.Fatalf("a request and its replay answered %v", statuses)
	}

	// an sr25519 sender the provider trusts but cannot check: refused, never accepted
	if _, err := uncheckable.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(body), nonce, world.provider.ReceiverHotkey()); !errors.Is(err, ErrFakeProviderUncheckable) {
		t.Fatalf("an sr25519 sender signed here: %v", err)
	}
	signed := world.signer
	world.clock.Advance(time.Microsecond)
	sr25519Header, err := signed.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(body), world.clock.Now().UnixNano(), world.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	sr25519Header.Set("X-Bittensor-Hotkey", uncheckable.Hotkey())
	sr25519Header.Del("X-Bittensor-Crypto")
	request, err := http.NewRequest(http.MethodPost, world.provider.Url()+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header = sr25519Header
	srResponse, err := world.provider.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	srResponse.Body.Close()
	refusals := world.provider.Refusals()
	if srResponse.StatusCode != http.StatusUnauthorized || !errors.Is(refusals[len(refusals)-1].Err, ErrFakeProviderUncheckable) {
		t.Fatalf("an sr25519 sender answered %d, %+v", srResponse.StatusCode, refusals[len(refusals)-1])
	}

	// a stopped hotkey
	world.provider.StopHotkey(world.signer.Hotkey())
	response, answer, _ = world.send(t, &testProviderRequest{body: body})
	if response.StatusCode != http.StatusForbidden || testProviderError(answer) != "hotkey_stopped" {
		t.Fatalf("a stopped hotkey answered %d %q", response.StatusCode, answer)
	}
	if world.provider.Remaining() != 0 || len(world.provider.Calls()) != 2 {
		t.Fatalf("refusals ran calls: %d turns left, %d calls", world.provider.Remaining(), len(world.provider.Calls()))
	}
}

// A usage lookup by nonce or body hash answers in progress while a call's stream is held, finished with its usage and
// charge once it ends, unknown for a call never made, another hotkey's or one past the retention; a scripted state or
// failure overrides the call's own, and failing lookups answer 503. A stream the device ends at 9 minutes bills
// nothing, as engy's, and leaves no receipt.
func TestFakeProviderLookupStates(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	stall := NewScriptedStall(1)
	t.Cleanup(stall.Release)
	world.provider.Script(
		&FakeInferenceTurn{Deltas: []string{"one ", "two"}, Usage: &FakeInferenceUsage{InputTokens: 1000, OutputTokens: 200}, Stall: stall},
		&FakeInferenceTurn{Deltas: []string{"x"}, Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 1}, Lookup: FakeInferenceLookupUnknown},
		&FakeInferenceTurn{Deltas: []string{"y"}, Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 1}, Lookup: FakeInferenceLookupFailing},
	)
	lookup := func(query string, signer *FakeBtauthSigner) (int, *FakeInferenceLookupAnswer) {
		t.Helper()
		response, body, _ := world.send(t, &testProviderRequest{method: http.MethodGet, target: "/v1/usage?" + query, body: nil, signer: signer})
		answer := &FakeInferenceLookupAnswer{}
		if response.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, answer); err != nil {
				t.Fatal(err)
			}
		}
		return response.StatusCode, answer
	}

	body := testProviderBody(t, "fake-glm-5", true, false)
	done := make(chan []byte, 1)
	nonce := world.clock.Now().UnixNano()
	header, err := world.signer.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(body), nonce, world.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		request, _ := http.NewRequest(http.MethodPost, world.provider.Url()+"/v1/chat/completions", bytes.NewReader(body))
		request.Header = header
		response, err := world.provider.HttpClient().Do(request)
		if err != nil {
			done <- nil
			return
		}
		defer response.Body.Close()
		streamed, _ := io.ReadAll(response.Body)
		done <- streamed
	}()
	<-stall.Reached()
	nonceQuery := "nonce=" + strings.TrimSpace(header.Get("X-Bittensor-Nonce"))
	if status, answer := lookup(nonceQuery, nil); status != http.StatusOK || answer.State != "in_progress" {
		t.Fatalf("a held call: %d %+v", status, answer)
	}
	stall.Release()
	streamed := <-done
	if !bytes.Contains(streamed, []byte("[DONE]")) {
		t.Fatalf("the stream: %q", streamed)
	}
	status, answer := lookup(nonceQuery, nil)
	calls := world.provider.Calls()
	if status != http.StatusOK || answer.State != "finished" || answer.Usage == nil || answer.Usage.PromptTokens != 1000 || answer.ChargedMicro != calls[0].ChargeMicro || calls[0].ChargeMicro == 0 {
		t.Fatalf("a finished call: %d %+v, call %+v", status, answer, calls[0])
	}
	bodyHash := sha256.Sum256(body)
	if status, byHash := lookup("body_sha256="+hex.EncodeToString(bodyHash[:]), nil); status != http.StatusOK || byHash.State != "finished" || byHash.RequestId != answer.RequestId {
		t.Fatalf("by body hash: %d %+v", status, byHash)
	}
	if status, unseen := lookup("nonce=1", nil); status != http.StatusOK || unseen.State != "unknown" {
		t.Fatalf("a call never made: %d %+v", status, unseen)
	}
	otherSigner := NewFakeBtauthSigner("provider test", "another network's k_p")
	world.provider.Trust(otherSigner)
	if status, others := lookup(nonceQuery, otherSigner); status != http.StatusOK || others.State != "unknown" {
		t.Fatalf("another hotkey's lookup: %d %+v", status, others)
	}

	// scripted overrides: unknown though finished, then a failing lookup
	scriptedNonces := []string{}
	for range 2 {
		response, _, nonce := world.send(t, &testProviderRequest{body: testProviderBody(t, "fake-glm-5", false, false)})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("a scripted call answered %d", response.StatusCode)
		}
		scriptedNonces = append(scriptedNonces, "nonce="+strconv.FormatInt(nonce, 10))
	}
	if status, unknown := lookup(scriptedNonces[0], nil); status != http.StatusOK || unknown.State != "unknown" {
		t.Fatalf("a scripted unknown: %d %+v", status, unknown)
	}
	if status, _ := lookup(scriptedNonces[1], nil); status != http.StatusServiceUnavailable {
		t.Fatalf("a scripted failing lookup: %d", status)
	}
	world.provider.SetLookupsFailing(true)
	if status, _ := lookup(nonceQuery, nil); status != http.StatusServiceUnavailable {
		t.Fatalf("failing lookups: %d", status)
	}
	world.provider.SetLookupsFailing(false)

	// a stream the device ends at 9 minutes from its nonce: nothing billed, no receipt, finished at no charge
	held := NewScriptedStall(1)
	t.Cleanup(held.Release)
	world.provider.Script(&FakeInferenceTurn{Deltas: []string{"a", "b"}, Usage: &FakeInferenceUsage{InputTokens: 500, OutputTokens: 900}, Stall: held})
	longBody := testProviderBody(t, "fake-glm-5", true, false)
	world.clock.Advance(time.Microsecond)
	longNonce := world.clock.Now().UnixNano()
	longHeader, err := world.signer.Sign(http.MethodPost, "/v1/chat/completions", FakeBtauthBodySha256(longBody), longNonce, world.provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, world.provider.Url()+"/v1/chat/completions", bytes.NewReader(longBody))
	if err != nil {
		t.Fatal(err)
	}
	request.Header = longHeader
	response, err := world.provider.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a long stream answered %d", response.StatusCode)
	}
	<-held.Reached()
	world.clock.Advance(9 * time.Minute)
	balanceBefore := world.provider.Balance(world.signer.Hotkey())
	// the device ends the stream; the provider, held, sees the close and ends the call, never released
	cancel()
	response.Body.Close()
	var closed *FakeInferenceCall
	for {
		ended := world.provider.CallEnded()
		calls := world.provider.Calls()
		closed = calls[len(calls)-1]
		if closed.State != FakeInferenceCallInProgress {
			break
		}
		<-ended
	}
	if closed.State != FakeInferenceCallClosed || closed.ChargeMicro != 0 || len(closed.Receipts) != 0 || world.provider.Balance(world.signer.Hotkey()) != balanceBefore {
		t.Fatalf("a stream closed at 9 minutes: %+v", closed)
	}
	if status, answer := lookup("nonce="+strconv.FormatInt(longNonce, 10), nil); status != http.StatusOK || answer.State != "finished" || answer.ChargedMicro != 0 {
		t.Fatalf("a closed stream's lookup: %d %+v", status, answer)
	}

	// past the retention, unknown
	world.clock.Advance(25 * time.Hour)
	if status, answer := lookup(nonceQuery, nil); status != http.StatusOK || answer.State != "unknown" {
		t.Fatalf("a call past the retention: %d %+v", status, answer)
	}
}

// The model a call declares serves unless the script names another: an alias of it is reported as the alias at its
// prices, a costlier model at the costlier's, engy's leading vendor segment selects the declared model, and a receipt
// may name a costlier charge than the served model's (R2-10).
func TestFakeProviderServesAnotherModelWhenScripted(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	usage := &FakeInferenceUsage{InputTokens: 2000, OutputTokens: 500, CachedInputTokens: 1000}
	world.provider.Script(
		&FakeInferenceTurn{Deltas: []string{"declared"}, Usage: usage},
		&FakeInferenceTurn{ServedModel: "fake-glm-5-0731", Deltas: []string{"alias"}, Usage: usage},
		&FakeInferenceTurn{ServedModel: "fake-kimi-3", Deltas: []string{"costlier"}, Usage: usage},
		&FakeInferenceTurn{Deltas: []string{"vendor segment"}, Usage: usage},
		&FakeInferenceTurn{Deltas: []string{"costlier receipt"}, Usage: usage, ReceiptChargeMicro: 99999},
	)
	models := []string{"fake-glm-5", "fake-glm-5", "fake-glm-5", "engy/fake-glm-5", "fake-glm-5"}
	served := []string{}
	for _, model := range models {
		response, body, _ := world.send(t, &testProviderRequest{body: testProviderBody(t, model, false, false)})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s answered %d %q", model, response.StatusCode, body)
		}
		answer := struct {
			Model string `json:"model"`
		}{}
		if err := json.Unmarshal(body, &answer); err != nil {
			t.Fatal(err)
		}
		served = append(served, answer.Model)
		world.clock.Advance(time.Millisecond)
	}
	want := []string{"fake-glm-5", "fake-glm-5-0731", "fake-kimi-3", "fake-glm-5", "fake-glm-5"}
	for index := range want {
		if served[index] != want[index] {
			t.Errorf("call %d served %q, want %q", index, served[index], want[index])
		}
	}
	calls := world.provider.Calls()
	cheap := (1000*680000 + 1000*180000 + 500*1500000 + 999999) / 1000000
	costly := (1000*1950000 + 1000*195000 + 500*9750000 + 999999) / 1000000
	if calls[0].ChargeMicro != int64(cheap) || calls[1].ChargeMicro != int64(cheap) || calls[2].ChargeMicro != int64(costly) || calls[3].ChargeMicro != int64(cheap) {
		t.Fatalf("charges %d %d %d %d, want %d, %d, %d, %d", calls[0].ChargeMicro, calls[1].ChargeMicro, calls[2].ChargeMicro, calls[3].ChargeMicro, cheap, cheap, costly, cheap)
	}
	if calls[1].DeclaredModel != "fake-glm-5" || calls[2].DeclaredModel != "fake-glm-5" {
		t.Fatalf("declared %q %q", calls[1].DeclaredModel, calls[2].DeclaredModel)
	}
	receipt, err := ParseFakeInferenceReceipt(calls[4].Receipts[0], world.provider.ReceiptKey(), calls[4].BodySha256)
	if err != nil || receipt.ChargedMicro != 99999 || calls[4].ChargeMicro != int64(cheap) {
		t.Fatalf("a costlier receipt: %+v %v, billed %d", receipt, err, calls[4].ChargeMicro)
	}
	// a model the provider does not serve
	response, body, _ := world.send(t, &testProviderRequest{body: testProviderBody(t, "fake-unknown", false, false)})
	if response.StatusCode != http.StatusNotFound || testProviderError(body) != "model_not_found" {
		t.Fatalf("an unknown model answered %d %q", response.StatusCode, body)
	}
}

// A scripted answer's reasoning streams before its text under the member the engines name it by, and an answer without any
// sends no such member.
func TestFakeProviderStreamsReasoningBeforeText(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	usage := &FakeInferenceUsage{InputTokens: 20, OutputTokens: 5}
	world.provider.Script(
		&FakeInferenceTurn{Reasoning: []string{"first the lid, ", "then the box"}, Deltas: []string{"opened"}, Usage: usage},
		&FakeInferenceTurn{Deltas: []string{"opened"}, Usage: usage},
	)
	for call, want := range []int{2, 0} {
		response, body, _ := world.send(t, &testProviderRequest{body: testProviderBody(t, "fake-glm-5", true, false)})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("call %d answered %d %q", call, response.StatusCode, body)
		}
		reasoning, text := bytes.LastIndex(body, []byte(`"reasoning_content":`)), bytes.Index(body, []byte(`"content":"opened"`))
		if bytes.Count(body, []byte(`"reasoning_content":`)) != want || text < 0 || text < reasoning {
			t.Fatalf("call %d streams its reasoning at %d and its text at %d:\n%s", call, reasoning, text, body)
		}
		world.clock.Advance(time.Millisecond)
	}
}

// The receipts verify under the key the provider publishes and bind the request's body hash, the response's bytes
// before them, the usage, the charge and served.zdr: a non-streaming body's last field and a stream's last comment,
// twice when scripted, none for a broken stream; a changed byte or another body's hash fails, provider.zdr no worker
// meets answers 503, and a SayGM-like provider signs none.
func TestFakeProviderReceiptsVerify(t *testing.T) {
	world := newTestProviderWorld(t, FakeInferenceProviderEngy)
	response, body, _ := world.send(t, &testProviderRequest{method: http.MethodGet, target: "/v1/receipts/key"})
	key := map[string]string{}
	if err := json.Unmarshal(body, &key); err != nil || response.StatusCode != http.StatusOK || key["key"] != hex.EncodeToString(world.provider.ReceiptKey()) || key["alg"] != "ed25519" {
		t.Fatalf("the receipt key: %d %q", response.StatusCode, body)
	}

	usage := &FakeInferenceUsage{InputTokens: 300, OutputTokens: 40, ReasoningTokens: 10}
	world.provider.Script(
		&FakeInferenceTurn{Deltas: []string{"whole"}, Usage: usage},
		&FakeInferenceTurn{Deltas: []string{"s1", "s2"}, Usage: usage, ReceiptTwice: true},
		&FakeInferenceTurn{Deltas: []string{"c1", "c2", "c3"}, Usage: usage, CutAfterDeltas: 2},
		&FakeInferenceTurn{Deltas: []string{"z"}, Usage: usage, ZeroRetentionBroken: true},
	)
	// a non-streaming answer
	callBody := testProviderBody(t, "fake-glm-5", false, false)
	response, answer, _ := world.send(t, &testProviderRequest{body: callBody})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("answered %d %q", response.StatusCode, answer)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(answer, &fields); err != nil {
		t.Fatal(err)
	}
	var receiptText string
	if err := json.Unmarshal(fields["x_engy_receipt"], &receiptText); err != nil {
		t.Fatal(err)
	}
	receipt, err := ParseFakeInferenceReceipt(receiptText, world.provider.ReceiptKey(), FakeBtauthBodySha256(callBody))
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := bytes.Cut(answer, []byte(`,"x_engy_receipt":`))
	responseHash := sha256.Sum256(append(before, '}'))
	calls := world.provider.Calls()
	if receipt.RespSha256 != hex.EncodeToString(responseHash[:]) || receipt.Model != "fake-glm-5" || receipt.UsageCounts().ReasoningTokens != 10 ||
		receipt.ChargedMicro != calls[0].ChargeMicro || !receipt.Served.Zdr || receipt.RequestId != calls[0].RequestId {
		t.Fatalf("the receipt %+v, call %+v", receipt, calls[0])
	}
	if _, err := ParseFakeInferenceReceipt(receiptText, world.provider.ReceiptKey(), FakeBtauthBodySha256([]byte("another body"))); !errors.Is(err, ErrFakeReceiptOtherBody) {
		t.Fatalf("another body's hash: %v", err)
	}
	tampered := []byte(receiptText)
	tampered[3] ^= 1
	if _, err := ParseFakeInferenceReceipt(string(tampered), world.provider.ReceiptKey(), FakeBtauthBodySha256(callBody)); !errors.Is(err, ErrFakeReceiptInvalid) {
		t.Fatalf("a changed byte: %v", err)
	}

	// a stream: its receipt twice, over the bytes before the first
	streamBody := testProviderBody(t, "fake-glm-5", true, true)
	world.clock.Advance(time.Millisecond)
	response, streamed, _ := world.send(t, &testProviderRequest{body: streamBody})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a stream answered %d", response.StatusCode)
	}
	receipts := []string{}
	var beforeReceipt []byte
	scanner := bufio.NewScanner(bytes.NewReader(streamed))
	offset := 0
	for scanner.Scan() {
		line := scanner.Text()
		if receiptLine, found := strings.CutPrefix(line, ": engy-receipt "); found {
			if beforeReceipt == nil {
				beforeReceipt = streamed[:offset]
			}
			receipts = append(receipts, receiptLine)
		}
		offset += len(line) + 1
	}
	if len(receipts) != 2 || receipts[0] != receipts[1] {
		t.Fatalf("a receipt twice: %q", receipts)
	}
	streamReceipt, err := ParseFakeInferenceReceipt(receipts[0], world.provider.ReceiptKey(), FakeBtauthBodySha256(streamBody))
	streamHash := sha256.Sum256(beforeReceipt)
	if err != nil || streamReceipt.RespSha256 != hex.EncodeToString(streamHash[:]) || !streamReceipt.Served.Zdr {
		t.Fatalf("a stream's receipt: %+v %v", streamReceipt, err)
	}

	// a broken stream: no receipt, nothing billed
	world.clock.Advance(time.Millisecond)
	balanceBefore := world.provider.Balance(world.signer.Hotkey())
	_, cut, _ := world.send(t, &testProviderRequest{body: testProviderBody(t, "fake-glm-5", true, false)})
	calls = world.provider.Calls()
	if bytes.Contains(cut, []byte("engy-receipt")) || calls[2].State != FakeInferenceCallCut || calls[2].DeltaCount != 2 || world.provider.Balance(world.signer.Hotkey()) != balanceBefore {
		t.Fatalf("a broken stream: %q, call %+v", cut, calls[2])
	}

	// provider.zdr asked, served.zdr false when scripted; and a model whose workers keep data refused
	world.clock.Advance(time.Millisecond)
	zdrBody := testProviderBody(t, "fake-glm-5", false, true)
	_, zdrAnswer, _ := world.send(t, &testProviderRequest{body: zdrBody})
	zdrFields := map[string]json.RawMessage{}
	json.Unmarshal(zdrAnswer, &zdrFields)
	var zdrReceiptText string
	json.Unmarshal(zdrFields["x_engy_receipt"], &zdrReceiptText)
	zdrReceipt, err := ParseFakeInferenceReceipt(zdrReceiptText, world.provider.ReceiptKey(), FakeBtauthBodySha256(zdrBody))
	if err != nil || zdrReceipt.Served.Zdr {
		t.Fatalf("served.zdr broken: %+v %v", zdrReceipt, err)
	}
	world.clock.Advance(time.Millisecond)
	response, refused, _ := world.send(t, &testProviderRequest{body: testProviderBody(t, "fake-kimi-3", false, true)})
	if response.StatusCode != http.StatusServiceUnavailable || testProviderError(refused) != "no_worker_meets_provider" {
		t.Fatalf("provider.zdr no worker meets: %d %q", response.StatusCode, refused)
	}

	// a SayGM-like provider signs none
	saygm := newTestProviderWorld(t, FakeInferenceProviderSaygm)
	saygm.provider.Script(&FakeInferenceTurn{Deltas: []string{"plain"}, Usage: usage})
	response, plain, _ := saygm.send(t, &testProviderRequest{body: testProviderBody(t, "fake-glm-5", false, false)})
	if response.StatusCode != http.StatusOK || bytes.Contains(plain, []byte("receipt")) || bytes.Contains(plain, []byte("x_engy")) {
		t.Fatalf("SayGM's answer: %d %q", response.StatusCode, plain)
	}
	if response, _, _ := saygm.send(t, &testProviderRequest{method: http.MethodGet, target: "/v1/receipts/key"}); response.StatusCode != http.StatusNotFound {
		t.Fatalf("SayGM's receipt key: %d", response.StatusCode)
	}
}

// A call whose worst case, the prompt and max_tokens at the declared model's prices, the balance cannot cover answers
// 402 insufficient_balance with nothing run or billed, so the broker answers capacity (§10.4); the balance reads show
// it, engy's public and SayGM's signed, and once covered the call runs and debits its charge.
func TestFakeProviderAnswersCapacity(t *testing.T) {
	for _, kind := range []FakeInferenceProviderKind{FakeInferenceProviderEngy, FakeInferenceProviderSaygm} {
		world := newTestProviderWorld(t, kind)
		world.provider.SetBalance(world.signer.Hotkey(), 100)
		world.provider.Script(&FakeInferenceTurn{Deltas: []string{"covered"}, Usage: &FakeInferenceUsage{InputTokens: 100, OutputTokens: 20}})
		body := testProviderBody(t, "fake-glm-5", false, false)
		response, answer, _ := world.send(t, &testProviderRequest{body: body})
		if response.StatusCode != http.StatusPaymentRequired || testProviderError(answer) != "insufficient_balance" || world.provider.Remaining() != 1 || len(world.provider.Calls()) != 0 {
			t.Fatalf("%s: an uncovered call answered %d %q", kind, response.StatusCode, answer)
		}
		balanceTarget := "/gamma/balance?hotkey=" + world.signer.Hotkey()
		if kind == FakeInferenceProviderSaygm {
			balanceTarget = "/balance"
		}
		response, balanceBody, _ := world.send(t, &testProviderRequest{method: http.MethodGet, target: balanceTarget})
		balance := struct {
			BalanceMicro int64 `json:"balance_micro"`
		}{}
		if err := json.Unmarshal(balanceBody, &balance); err != nil || response.StatusCode != http.StatusOK || balance.BalanceMicro != 100 {
			t.Fatalf("%s: the balance read %d %q", kind, response.StatusCode, balanceBody)
		}
		world.provider.SetBalance(world.signer.Hotkey(), 50000)
		world.clock.Advance(time.Millisecond)
		response, answer, _ = world.send(t, &testProviderRequest{body: body})
		calls := world.provider.Calls()
		if response.StatusCode != http.StatusOK || len(calls) != 1 || world.provider.Balance(world.signer.Hotkey()) != 50000-calls[0].ChargeMicro || calls[0].ChargeMicro == 0 {
			t.Fatalf("%s: a covered call answered %d %q, calls %+v", kind, response.StatusCode, answer, calls)
		}
	}
}
