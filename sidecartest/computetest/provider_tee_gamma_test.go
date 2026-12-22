//go:build sidecar_testhooks && !js

package computetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
)

// The two answers of a provider's gamma service, every member of them.
type testGammaServices struct {
	Publishers []struct {
		Netuid uint32 `json:"netuid"`
		Hotkey string `json:"hotkey"`
	} `json:"publishers"`
	Payments []struct {
		Type      string `json:"type"`
		Signature string `json:"signature"`
		Balance   string `json:"balance"`
	} `json:"payments"`
}

type testGammaBalance struct {
	Hotkey       string `json:"hotkey"`
	BalanceMicro int64  `json:"balance_micro"`
}

// Reads url, signed by signer where there is one, into answer: the status.
func (self *testTeeProviderWorld) gamma(service *FakeTeeService, url string, signer *FakeBtauthSigner, answer any) int {
	self.t.Helper()
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err == nil && signer != nil {
		err = self.sign(service, request, nil, signer)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	read := self.do(request)
	if read.err != nil {
		self.t.Fatal(read.err)
	}
	if read.status == http.StatusOK {
		decoder := json.NewDecoder(bytes.NewReader(read.body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(answer); err != nil {
			self.t.Fatalf("%s answered %s: %v", url, read.body, err)
		}
	}
	return read.status
}

// A provider on a subnet names its hotkey and its terms, and shows a hotkey it trusts that hotkey's balance. The balance
// pays for each call the hotkey signs: with nothing left a call is refused unserved, and a payment opens the way again.
func TestFakeTeeProviderGammaPaysForSignedCalls(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	provider, service := world.chutes.provider, world.chutes
	payer, stranger := NewFakeBtauthSigner(t.Name(), "payer"), NewFakeBtauthSigner(t.Name(), "stranger")
	provider.Trust(payer)

	services := &testGammaServices{}
	if status := world.gamma(service, "https://"+service.GammaHost()+"/gamma/services.json", nil, services); status != http.StatusOK ||
		len(services.Publishers) != 1 || services.Publishers[0].Netuid != 64 || services.Publishers[0].Hotkey != provider.receiverHotkey ||
		len(services.Payments) != 1 || services.Payments[0].Type != "gamma" || services.Payments[0].Signature != "btauth/1" {
		t.Fatalf("the services document: %d %+v", status, services)
	}
	balanceUrl := services.Payments[0].Balance
	for _, signer := range []*FakeBtauthSigner{nil, stranger} {
		if status := world.gamma(service, balanceUrl, signer, nil); status != http.StatusUnauthorized {
			t.Fatalf("a balance read by no trusted hotkey: %d", status)
		}
	}
	next := service.GammaRead()
	balance := func(want int64) {
		t.Helper()
		read := &testGammaBalance{}
		if status := world.gamma(service, balanceUrl, payer, read); status != http.StatusOK || read.Hotkey != payer.Hotkey() || read.BalanceMicro != want {
			t.Fatalf("the balance: %d %+v, want %d", status, read, want)
		}
	}
	balance(0)
	select {
	case <-next:
	default:
		t.Fatal("the read was not told")
	}

	call := func(signer *FakeBtauthSigner, wanted int) *testTeeListed {
		t.Helper()
		listed := world.list(service, testTeeModelId)[0]
		frame, _, err := envelope.Seal(service.Instance(listed.InstanceId).PublicKey(), listed.Nonces[0], testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		if answer := world.send(service, testTeeModelId, listed.InstanceId, listed.Nonces[0], frame, signer); answer.err != nil || answer.status != wanted {
			t.Fatalf("a call: %d %s, %v, want %d", answer.status, answer.body, answer.err, wanted)
		}
		return listed
	}
	charged := make(chan int64, 8)
	provider.OnCharged(func(hotkey string, chargeMicro int64) {
		if hotkey == payer.Hotkey() {
			charged <- chargeMicro
		} else {
			charged <- -1
		}
	})
	// 1050 tokens in at $0.40 and 105 out at $1.60 a million: 588 micro-USD
	usage := &FakeInferenceUsage{InputTokens: 1050, OutputTokens: 105}
	turn := &FakeTeeTurn{Text: "an answer", Usage: usage}
	if err := service.Script(turn, turn, turn); err != nil {
		t.Fatal(err)
	}
	refused := call(payer, http.StatusPaymentRequired)
	refusals := service.Refusals()
	if !service.Records().Unserved(sha256Of(refused.Nonces[0])) || len(service.Calls()) != 0 || !errors.Is(refusals[len(refusals)-1].Err, ErrFakeTeeBalance) {
		t.Fatal("a call nothing paid for was served, or not vouched unserved")
	}
	call(stranger, http.StatusUnauthorized)
	provider.AddBalance(payer.Hotkey(), 600)
	call(payer, http.StatusOK)
	balance(12)
	// the size of a sealed call is not the provider's to see, so the last may cost more than is left
	call(payer, http.StatusOK)
	balance(-576)
	call(payer, http.StatusPaymentRequired)
	// a call under the API key is no hotkey's
	call(nil, http.StatusOK)
	balance(-576)
	calls := service.Calls()
	if len(calls) != 3 || calls[0].Hotkey != payer.Hotkey() || calls[1].Hotkey != payer.Hotkey() || calls[2].Hotkey != "" || service.Remaining() != 0 {
		t.Fatalf("%d calls, %d turns left", len(calls), service.Remaining())
	}
	// what a gamma service mirrored to the provider bills: the hotkey's two calls alone
	if len(charged) != 2 || <-charged != 588 || <-charged != 588 {
		t.Fatalf("%d charges told", len(charged))
	}

	service.SetGammaFailing(true)
	for _, url := range []string{balanceUrl, "https://" + service.GammaHost() + "/gamma/services.json"} {
		if status := world.gamma(service, url, payer, nil); status != http.StatusServiceUnavailable {
			t.Fatalf("a failing gamma service: %d", status)
		}
	}
	service.SetGammaFailing(false)
	provider.StopHotkey(payer.Hotkey())
	if status := world.gamma(service, balanceUrl, payer, nil); status != http.StatusForbidden {
		t.Fatalf("a stopped hotkey: %d", status)
	}
	if status := world.gamma(world.second, "https://"+world.second.GammaHost()+"/gamma/services.json", nil, nil); status != http.StatusNotFound {
		t.Fatalf("a provider on no subnet: %d", status)
	}
	reads := service.GammaReads()
	failed := slices.DeleteFunc(slices.Clone(reads), func(read *FakeTeeGammaRead) bool { return read.Err == nil })
	if len(reads) != 10 || len(failed) != 5 || reads[3].Hotkey != payer.Hotkey() || reads[4].BalanceMicroUsd != 12 || !errors.Is(failed[2].Err, ErrFakeTeeGammaFailing) {
		t.Fatalf("%d gamma reads, %d refused", len(reads), len(failed))
	}
}

// A gamma service on a host of its own answers there alone, and names itself.
func TestFakeTeeProviderGammaHost(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderChutes, Seed: t.Name(), Clock: world.clock, Host: "e2e.chutes.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	service, err := provider.ServeTee(&FakeTeeServeArgs{Tee: world.tee, GammaHost: "gamma.chutes.example", Models: []*FakeTeeModel{testTeeModel(testTeeModelId, "testmodel", &FakeTeeInstanceArgs{})}})
	if err != nil {
		t.Fatal(err)
	}
	world.net = NewFakeEvidenceNet(provider)
	services := &testGammaServices{}
	if status := world.gamma(service, "https://gamma.chutes.example/gamma/services.json", nil, services); status != http.StatusOK ||
		services.Payments[0].Balance != "https://gamma.chutes.example/gamma/balance" {
		t.Fatalf("its own host: %d %+v", status, services)
	}
	if status := world.gamma(service, "https://e2e.chutes.example/gamma/services.json", nil, nil); status != http.StatusNotFound {
		t.Fatalf("the API's host: %d", status)
	}
	if status := world.gamma(service, "https://gamma.chutes.example/e2e/instances/"+testTeeModelId, nil, nil); status != http.StatusNotFound {
		t.Fatalf("the instance list on the gamma host: %d", status)
	}
}

// An account of gamma is billed in nano-USD, the same charges as one of micro-USD in a thousand times the units.
func TestFakeTeeAuthorityBillsGammaUnits(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	ctx := context.Background()
	usage := computeservice.ComputeUsage{State: computeservice.ComputeUsageFinished, ModelId: testTeeModelId, InputTokens: 1050, OutputTokens: 105}
	reserved := map[string]int64{}
	for unit, want := range map[string]int64{"test-micro-usd": 588, computeservice.ComputeChutesGammaUnit: 588_000} {
		authority, err := NewFakeTeeAuthority(&FakeTeeAuthorityArgs{Service: world.chutes, AccountId: "test-account", UnitId: unit})
		if err != nil {
			t.Fatal(err)
		}
		quote, err := authority.Quote(ctx, testTeeModelId, 1)
		if err != nil {
			t.Fatal(err)
		}
		units, err := authority.Price(ctx, quote.ContractId, usage)
		if err != nil || units != want || units*quote.NanoUsdPerUnit != 588_000 {
			t.Fatalf("%s: %d units of %d nano-USD: %v", unit, units, quote.NanoUsdPerUnit, err)
		}
		reserved[unit] = quote.ReserveUnits * quote.NanoUsdPerUnit
	}
	if reserved["test-micro-usd"] == 0 || reserved["test-micro-usd"] != reserved[computeservice.ComputeChutesGammaUnit] {
		t.Fatalf("the worst cases differ: %v", reserved)
	}
}

// What a turn says of its answer is what the caller gets: held at a stall while the instance has no room for another
// call, held for the instance's first token on the clock, an error with nothing billed, or an answer that names another
// model, calls tools, and leaves its usage or its invocation id out.
func TestFakeTeeTurnShapesAct(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	instance := world.chutes.Instances(testTeeModelId)[0]
	usage := &FakeInferenceUsage{InputTokens: 10, OutputTokens: 5}
	stall := NewScriptedStall(0)
	seen := make(chan []byte, 1)
	if err := world.chutes.Script(
		&FakeTeeTurn{Text: "stalled", Usage: usage, Stall: stall, OnOpen: func(body []byte) { seen <- body }},
		&FakeTeeTurn{Text: "late", Usage: usage},
		&FakeTeeTurn{ErrorStatus: http.StatusServiceUnavailable, ErrorBody: "test overload"},
		&FakeTeeTurn{
			ServedModel: "another-model", Reasoning: "test reasoning", UsageNone: true, RecordNone: true, InvocationIdNone: true,
			ToolCalls: []*FakeTeeToolCall{{Id: "call-1", Name: "test_tool", Arguments: `{"a":1}`}},
		},
	); err != nil {
		t.Fatal(err)
	}
	// an answer, and the JSON inside it where it opened
	start := func() (<-chan testTeeAnswer, string, func(testTeeAnswer) []byte) {
		t.Helper()
		listed := world.list(world.chutes, testTeeModelId)[0]
		frame, opener, err := envelope.Seal(instance.PublicKey(), listed.Nonces[0], testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		answered := make(chan testTeeAnswer, 1)
		go func() {
			answered <- world.send(world.chutes, testTeeModelId, listed.InstanceId, listed.Nonces[0], frame, nil)
		}()
		return answered, listed.Nonces[0], func(answer testTeeAnswer) []byte {
			t.Helper()
			if answer.err != nil || answer.status != http.StatusOK {
				t.Fatalf("answered %d %s: %v", answer.status, answer.body, answer.err)
			}
			reader, err := opener.Open(bytes.NewReader(answer.body))
			if err != nil {
				t.Fatal(err)
			}
			opened, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			return opened
		}
	}
	wait := func(answered <-chan testTeeAnswer) testTeeAnswer {
		t.Helper()
		select {
		case answer := <-answered:
			return answer
		case <-ctx.Done():
			t.Fatal("no answer came")
			return testTeeAnswer{}
		}
	}

	instance.SetCapacity(1)
	stalled, _, open := start()
	select {
	case <-stall.Reached():
	case <-ctx.Done():
		t.Fatal("the call never reached its stall")
	}
	if body := <-seen; !bytes.Contains(body, []byte("a synthetic question")) {
		t.Fatalf("the turn saw %s", body)
	}
	crowded, nonce, _ := start()
	if answer := wait(crowded); answer.status != http.StatusTooManyRequests || !world.chutes.Records().Unserved(sha256Of(nonce)) {
		t.Fatalf("a second call at an instance of one: %d %v", answer.status, answer.err)
	}
	select {
	case answer := <-stalled:
		t.Fatalf("the stalled call answered %d", answer.status)
	default:
	}
	stall.Release()
	if opened := open(wait(stalled)); !bytes.Contains(opened, []byte("stalled")) {
		t.Fatalf("the stalled call: %s", opened)
	}
	instance.SetCapacity(0)

	instance.SetFirstToken(2 * time.Second)
	timerCount := len(world.clock.PendingTimers())
	late, _, open := start()
	if err := world.clock.AwaitTimers(ctx, timerCount+1); err != nil {
		t.Fatal(err)
	}
	select {
	case answer := <-late:
		t.Fatalf("a first token before its time: %d", answer.status)
	default:
	}
	world.clock.Advance(2 * time.Second)
	if opened := open(wait(late)); !bytes.Contains(opened, []byte("late")) {
		t.Fatalf("the late call: %s", opened)
	}
	instance.SetFirstToken(0)

	failed, nonce, _ := start()
	if answer := wait(failed); answer.status != http.StatusServiceUnavailable || !bytes.Contains(answer.body, []byte("test overload")) || !world.chutes.Records().Unserved(sha256Of(nonce)) {
		t.Fatalf("a scripted error: %d %s %v", answer.status, answer.body, answer.err)
	}

	odd, nonce, open := start()
	answer := wait(odd)
	opened := &struct {
		Model   string          `json:"model"`
		Usage   json.RawMessage `json:"usage"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				ReasoningContent string `json:"reasoning_content"`
				ToolCalls        []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}{}
	if err := json.Unmarshal(open(answer), opened); err != nil || len(opened.Choices) != 1 {
		t.Fatalf("the answer inside does not read: %v", err)
	}
	choice := opened.Choices[0]
	if opened.Model != "another-model" || opened.Usage != nil || choice.FinishReason != "tool_calls" || choice.Message.ReasoningContent != "test reasoning" ||
		len(choice.Message.ToolCalls) != 1 || choice.Message.ToolCalls[0].Function.Name != "test_tool" || answer.header.Get(world.chutes.Settings().InvocationIdHeader) != "" {
		t.Fatalf("the answer inside: %+v", opened)
	}
	if _, err := world.chutes.Records().ByNonceDigest(sha256Of(nonce)); !errors.Is(err, ErrFakeUsageRecordUnknown) || len(world.chutes.Records().All()) != 2 {
		t.Fatalf("a call that records nothing: %v, %d records", err, len(world.chutes.Records().All()))
	}
	calls := world.chutes.Calls()
	if len(calls) != 4 || calls[1].Ended.Sub(calls[1].Started) != 2*time.Second || calls[2].Err == nil {
		t.Fatalf("%d calls", len(calls))
	}
}
