// FakeInferenceProvider's direct path (CTEST-M12-06; DESIGN-COMPUTE §6.6): the routes a provider without a TEE serves,
// as engy's and SayGM's documented APIs read in the research notes (2026-11-23), each paid route behind btauth/1.
//
//	POST <target>               an OpenAI chat completion on each target the policy pins (POST /v1/chat/completions
//	                            unless the args name others), streaming or not, its answer from the script
//	GET /v1/receipts/key        engy: the receipt key, {"alg":"ed25519","key":<hex>,"receipt":"engy-receipt v2"}
//	GET /v1/usage               engy, signed: a call of the signing hotkey's by ?nonce=<btauth/1 nonce> or
//	                            ?body_sha256=<hex>, in N2's three states; the fake's reading of G-PROV-engy's ask
//	GET /gamma/balance          engy, public: ?hotkey=<ss58>'s balance, zeros for a hotkey it never saw
//	GET /balance                SayGM, signed: the signing hotkey's balance
//
// A refusal answers JSON {"error": <word>} with the provider's status: 401 for a btauth/1 that does not verify, 402
// insufficient_balance, 403 for a stopped hotkey, 404 for a route or model it does not serve, 413 for a body past its
// cap, 503 for provider.zdr no worker can meet or a failing lookup, 500 for a call the script does not cover.

package computetest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The receipt's identifiers: its kind, version and the SSE comment it rides in.
const (
	fakeReceiptKind      = "engy-receipt"
	fakeReceiptVersion   = 2
	fakeReceiptKeyName   = "engy-receipt v2"
	fakeReceiptComment   = "engy-receipt"
	fakeReceiptAlgorithm = "ed25519"
)

// The provider's error words.
const (
	fakeProviderErrorUnauthorized        = "unauthorized"
	fakeProviderErrorInsufficientBalance = "insufficient_balance"
	fakeProviderErrorStopped             = "hotkey_stopped"
	fakeProviderErrorNotFound            = "not_found"
	fakeProviderErrorModelNotFound       = "model_not_found"
	fakeProviderErrorTooLarge            = "request_too_large"
	fakeProviderErrorNoZdrWorker         = "no_worker_meets_provider"
	fakeProviderErrorLookupFailing       = "lookup_unavailable"
	fakeProviderErrorInvalidRequest      = "invalid_request"
)

// The usage a provider reports in its answers, its receipts and its lookups.
type fakeProviderUsageJson struct {
	PromptTokens            uint64                       `json:"prompt_tokens"`
	CompletionTokens        uint64                       `json:"completion_tokens"`
	TotalTokens             uint64                       `json:"total_tokens"`
	PromptTokensDetails     *fakeProviderPromptDetails   `json:"prompt_tokens_details,omitempty"`
	CompletionTokensDetails *fakeProviderCompletionUsage `json:"completion_tokens_details,omitempty"`
}

type fakeProviderPromptDetails struct {
	CachedTokens uint64 `json:"cached_tokens"`
}

type fakeProviderCompletionUsage struct {
	ReasoningTokens uint64 `json:"reasoning_tokens"`
}

func fakeProviderUsageOf(usage *FakeInferenceUsage) *fakeProviderUsageJson {
	return &fakeProviderUsageJson{
		PromptTokens:            usage.InputTokens,
		CompletionTokens:        usage.OutputTokens,
		TotalTokens:             usage.InputTokens + usage.OutputTokens,
		PromptTokensDetails:     &fakeProviderPromptDetails{CachedTokens: usage.CachedInputTokens},
		CompletionTokensDetails: &fakeProviderCompletionUsage{ReasoningTokens: usage.ReasoningTokens},
	}
}

// engy's x_engy block.
type fakeProviderEngyJson struct {
	RequestId    string `json:"request_id"`
	ChargedMicro int64  `json:"charged_micro"`
}

// A receipt's served block.
type FakeInferenceReceiptServed struct {
	Zdr bool `json:"zdr"`
}

// A receipt as its JSON carries it (engy-receipt v2's fields that bind a call).
type FakeInferenceReceipt struct {
	Version      int                        `json:"v"`
	Kind         string                     `json:"kind"`
	EngyKey      string                     `json:"engy_key"`
	TimeMs       int64                      `json:"time"`
	Path         string                     `json:"path"`
	Status       int                        `json:"status"`
	ReqSha256    string                     `json:"req_sha256"`
	RespSha256   string                     `json:"resp_sha256"`
	RequestId    string                     `json:"request_id"`
	Model        string                     `json:"model"`
	Usage        *fakeProviderUsageJson     `json:"usage"`
	ChargedMicro int64                      `json:"charged_micro"`
	KeyId        string                     `json:"key_id"`
	Served       FakeInferenceReceiptServed `json:"served"`
}

// The usage the receipt vouches for.
func (self *FakeInferenceReceipt) UsageCounts() *FakeInferenceUsage {
	if self.Usage == nil {
		return &FakeInferenceUsage{}
	}
	usage := &FakeInferenceUsage{InputTokens: self.Usage.PromptTokens, OutputTokens: self.Usage.CompletionTokens}
	if self.Usage.PromptTokensDetails != nil {
		usage.CachedInputTokens = self.Usage.PromptTokensDetails.CachedTokens
	}
	if self.Usage.CompletionTokensDetails != nil {
		usage.ReasoningTokens = self.Usage.CompletionTokensDetails.ReasoningTokens
	}
	return usage
}

// A receipt's errors: one that does not parse or verify, and one that covers another body.
var (
	ErrFakeReceiptInvalid   = errors.New("computetest: the receipt does not verify")
	ErrFakeReceiptOtherBody = errors.New("computetest: the receipt covers another request body")
)

// receipt, as a stream's comment or a body's x_engy_receipt carries it (base64url of its JSON, a dot, the hex Ed25519
// signature over the JSON's bytes), verified under key and held to bodySha256: the receipt, or ErrFakeReceiptInvalid
// for one that does not verify, ErrFakeReceiptOtherBody for one over another body. What PROV's engy adapter's
// VerifyReceipt is held to.
func ParseFakeInferenceReceipt(receipt string, key ed25519.PublicKey, bodySha256 []byte) (*FakeInferenceReceipt, error) {
	token, signatureHex, found := strings.Cut(strings.TrimSpace(receipt), ".")
	if !found {
		return nil, fmt.Errorf("%w: no signature", ErrFakeReceiptInvalid)
	}
	payload, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFakeReceiptInvalid, err)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: a signature that is not %d hex bytes", ErrFakeReceiptInvalid, ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, payload, signature) {
		return nil, fmt.Errorf("%w: the signature", ErrFakeReceiptInvalid)
	}
	parsed := &FakeInferenceReceipt{}
	if err := json.Unmarshal(payload, parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFakeReceiptInvalid, err)
	}
	if parsed.Kind != fakeReceiptKind || parsed.Version != fakeReceiptVersion {
		return nil, fmt.Errorf("%w: kind %q version %d", ErrFakeReceiptInvalid, parsed.Kind, parsed.Version)
	}
	if parsed.ReqSha256 != hex.EncodeToString(bodySha256) {
		return nil, ErrFakeReceiptOtherBody
	}
	return parsed, nil
}

// What a usage lookup answers.
type FakeInferenceLookupAnswer struct {
	State        string                     `json:"state"`
	RequestId    string                     `json:"request_id,omitempty"`
	Model        string                     `json:"model,omitempty"`
	Usage        *fakeProviderUsageJson     `json:"usage,omitempty"`
	ChargedMicro int64                      `json:"charged_micro"`
	Served       FakeInferenceReceiptServed `json:"served"`
}

// One request's way in: a route by method and path.
func (self *FakeInferenceProvider) serveHttp(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	if err != nil {
		self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, err)
		return
	}
	if self.settings.RequestMaxByteCount < int64(len(body)) {
		self.refuse(writer, request, http.StatusRequestEntityTooLarge, fakeProviderErrorTooLarge, nil)
		return
	}
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/v1/receipts/key" && self.kind == FakeInferenceProviderEngy:
		self.answerJson(writer, http.StatusOK, map[string]string{"alg": fakeReceiptAlgorithm, "key": hex.EncodeToString(self.ReceiptKey()), "receipt": fakeReceiptKeyName})
	case request.Method == http.MethodGet && request.URL.Path == "/gamma/balance" && self.kind == FakeInferenceProviderEngy:
		self.serveBalance(writer, request.URL.Query().Get("hotkey"))
	case request.Method == http.MethodGet && request.URL.Path == "/balance" && self.kind == FakeInferenceProviderSaygm:
		signer, _, ok := self.authorize(writer, request, body)
		if ok {
			self.serveBalance(writer, signer.Hotkey())
		}
	case request.Method == http.MethodGet && request.URL.Path == "/v1/usage" && self.kind == FakeInferenceProviderEngy:
		signer, _, ok := self.authorize(writer, request, body)
		if ok {
			self.serveLookup(writer, request, signer.Hotkey())
		}
	case slices.ContainsFunc(self.targets, func(target *sidecar.ComputePolicyDirectTarget) bool {
		return target.Method == request.Method && target.Path == request.URL.Path
	}):
		signer, nonce, ok := self.authorize(writer, request, body)
		if ok {
			self.serveCall(writer, request, body, signer, nonce)
		}
	default:
		self.refuse(writer, request, http.StatusNotFound, fakeProviderErrorNotFound, nil)
	}
}

// Writes the provider's refusal and records it.
func (self *FakeInferenceProvider) refuse(writer http.ResponseWriter, request *http.Request, status int, word string, err error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refusals = append(self.refusals, &FakeInferenceRefusal{Method: request.Method, Target: request.RequestURI, Status: status, Reason: word, Err: err})
	}()
	self.answerJson(writer, status, map[string]string{"error": word})
}

func (self *FakeInferenceProvider) answerJson(writer http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	writer.Write(body)
}

// btauth/1 for request over body, in the guide's order: the headers' shape, the sender and its trusted scheme, the
// receiver, the window, the signature, then the replay, and the stopped hotkey; each refusal answered 401 (403 for a
// stopped hotkey). The sender and its nonce on a pass.
func (self *FakeInferenceProvider) authorize(writer http.ResponseWriter, request *http.Request, body []byte) (*FakeBtauthSigner, int64, bool) {
	signer, nonce, err := self.verifyBtauth(request, body)
	if err != nil {
		self.refuse(writer, request, http.StatusUnauthorized, fakeProviderErrorUnauthorized, err)
		return nil, 0, false
	}
	self.stateLock.Lock()
	stopped := self.stopped[signer.Hotkey()]
	self.stateLock.Unlock()
	if stopped {
		self.refuse(writer, request, http.StatusForbidden, fakeProviderErrorStopped, nil)
		return nil, 0, false
	}
	return signer, nonce, true
}

func (self *FakeInferenceProvider) verifyBtauth(request *http.Request, body []byte) (*FakeBtauthSigner, int64, error) {
	header := request.Header
	if header.Get(fakeBtauthHeaderVersion) != fakeBtauthVersion {
		return nil, 0, fmt.Errorf("%w: version %q", ErrFakeProviderBtauth, header.Get(fakeBtauthHeaderVersion))
	}
	hotkey := header.Get(fakeBtauthHeaderHotkey)
	self.stateLock.Lock()
	signer := self.senders[hotkey]
	self.stateLock.Unlock()
	if signer == nil {
		return nil, 0, fmt.Errorf("%w: a sender the provider does not trust", ErrFakeProviderBtauth)
	}
	if signer.key == nil {
		return nil, 0, fmt.Errorf("%w: %s", ErrFakeProviderUncheckable, signer.scheme)
	}
	// the scheme is the trusted one; the header, which the sender controls, only has to agree, absent meaning sr25519
	scheme := header.Get(fakeBtauthHeaderCrypto)
	if scheme == "" {
		scheme = FakeBtauthSchemeSr25519
	}
	if scheme != signer.scheme {
		return nil, 0, fmt.Errorf("%w: scheme %q where the sender's is %q", ErrFakeProviderBtauth, scheme, signer.scheme)
	}
	receiver := header.Get(fakeBtauthHeaderReceiver)
	if receiver != self.receiverHotkey {
		return nil, 0, fmt.Errorf("%w: receiver %q", ErrFakeProviderBtauth, receiver)
	}
	nonceText := header.Get(fakeBtauthHeaderNonce)
	nonce, err := strconv.ParseInt(nonceText, 10, 64)
	if err != nil || nonceText != strconv.FormatInt(nonce, 10) {
		return nil, 0, fmt.Errorf("%w: nonce %q", ErrFakeProviderBtauth, nonceText)
	}
	now := self.clock.Now()
	signedAt := time.Unix(0, nonce)
	if self.settings.BtauthMaxAge < now.Sub(signedAt) || self.settings.BtauthAllowedSkew < signedAt.Sub(now) {
		return nil, 0, fmt.Errorf("%w: nonce %s outside the window at %s", ErrFakeProviderBtauth, signedAt.UTC(), now.UTC())
	}
	signatureText, found := strings.CutPrefix(header.Get(fakeBtauthHeaderSignature), "0x")
	signature, err := hex.DecodeString(signatureText)
	if !found || err != nil || signatureText != strings.ToLower(signatureText) || len(signature) != ed25519.SignatureSize {
		return nil, 0, fmt.Errorf("%w: a signature that is not 0x and %d lower-case hex bytes", ErrFakeProviderBtauth, ed25519.SignatureSize)
	}
	// the target as sent, its percent-encoded wire form, over the raw body's hash, recomputed here
	message := FakeBtauthMessage(scheme, request.Method, request.RequestURI, FakeBtauthBodySha256(body), nonce, hotkey, receiver)
	if !ed25519.Verify(signer.key.Public().(ed25519.PublicKey), message, signature) {
		return nil, 0, fmt.Errorf("%w: the signature", ErrFakeProviderBtauth)
	}
	nonceKey := hotkey + " " + nonceText
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, acceptedAt := range self.nonces {
		if self.settings.NonceRetention < now.Sub(acceptedAt) {
			delete(self.nonces, key)
		}
	}
	if _, replayed := self.nonces[nonceKey]; replayed {
		return nil, 0, fmt.Errorf("%w: nonce %s replayed", ErrFakeProviderBtauth, nonceText)
	}
	self.nonces[nonceKey] = now
	return signer, nonce, nil
}

// A balance read: micro-USD and USD, zeros for a hotkey the provider never saw.
func (self *FakeInferenceProvider) serveBalance(writer http.ResponseWriter, hotkey string) {
	balance := self.Balance(hotkey)
	self.answerJson(writer, http.StatusOK, map[string]any{
		"hotkey":        hotkey,
		"balance_micro": balance,
		"balance_usd":   strconv.FormatFloat(float64(balance)/1e6, 'f', 6, 64),
	})
}

// What a chat completion request names, as the fake reads it.
type fakeProviderChatRequest struct {
	Model     string `json:"model"`
	Stream    bool   `json:"stream"`
	MaxTokens int64  `json:"max_tokens"`
	User      string `json:"user"`
	Provider  *struct {
		Zdr bool `json:"zdr"`
	} `json:"provider"`
	// Responses' name for the output bound, and Messages' for the caller.
	MaxOutputTokens int64 `json:"max_output_tokens"`
	Metadata        *struct {
		UserId string `json:"user_id"`
	} `json:"metadata"`
}

// One call: the model and the account, then the next scripted turn.
func (self *FakeInferenceProvider) serveCall(writer http.ResponseWriter, request *http.Request, body []byte, signer *FakeBtauthSigner, nonce int64) {
	api := fakeProviderFormOf(request.URL.Path)
	chat, err := fakeProviderReadRequest(api, body)
	if err != nil || chat.Model == "" {
		self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, err)
		return
	}
	zeroRetentionAsked := chat.Provider != nil && chat.Provider.Zdr
	var responded *FakeInferenceTurn
	if self.respond != nil {
		responded = self.respond(&FakeInferenceCall{Hotkey: signer.Hotkey(), Nonce: nonce, BodySha256: FakeBtauthBodySha256(body),
			Method: request.Method, Target: request.RequestURI, Api: api, DeclaredModel: chat.Model, Stream: chat.Stream,
			MaxTokens: chat.MaxTokens, ZeroRetentionAsked: zeroRetentionAsked, User: chat.User, Body: slices.Clone(body), Started: self.clock.Now()})
	}
	call, turn, served, refusalStatus, refusalWord := func() (*FakeInferenceCall, *FakeInferenceTurn, *FakeInferenceModel, int, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		declared := self.modelWithLock(chat.Model)
		if declared == nil {
			return nil, nil, nil, http.StatusNotFound, fakeProviderErrorModelNotFound
		}
		if zeroRetentionAsked && !declared.ZeroRetention {
			return nil, nil, nil, http.StatusServiceUnavailable, fakeProviderErrorNoZdrWorker
		}
		maxTokens := chat.MaxTokens
		if maxTokens <= 0 {
			maxTokens = declared.MaxOutput
		}
		// the prompt read as one token a body byte, an upper bound, plus max_tokens, at the declared model's prices
		worstCase := declared.chargeMicro(&FakeInferenceUsage{InputTokens: uint64(len(body)), OutputTokens: uint64(maxTokens)})
		if self.balances[signer.Hotkey()] < worstCase {
			return nil, nil, nil, http.StatusPaymentRequired, fakeProviderErrorInsufficientBalance
		}
		scripted := slices.IndexFunc(self.turns, func(turn *FakeInferenceTurn) bool { return bytes.Contains(body, []byte(turn.Match)) })
		turn := responded
		if 0 <= scripted {
			turn = self.turns[scripted]
			self.turns = slices.Delete(slices.Clone(self.turns), scripted, scripted+1)
		}
		if turn == nil {
			return nil, nil, nil, http.StatusInternalServerError, ErrFakeProviderUnscripted.Error()
		}
		served := declared
		servedId := declared.ModelId
		if turn.ServedModel != "" {
			servedId = turn.ServedModel
			if model := self.modelWithLock(turn.ServedModel); model != nil {
				served = model
			}
		}
		self.requestCount += 1
		call := &FakeInferenceCall{
			RequestId:           fmt.Sprintf("req-%s-%06d", hex.EncodeToString(fakeBytes(self.seed, "request id", 4)), self.requestCount),
			Hotkey:              signer.Hotkey(),
			Nonce:               nonce,
			BodySha256:          FakeBtauthBodySha256(body),
			Method:              request.Method,
			Target:              request.RequestURI,
			Api:                 api,
			DeclaredModel:       chat.Model,
			ServedModel:         servedId,
			Stream:              chat.Stream,
			MaxTokens:           maxTokens,
			ZeroRetentionAsked:  zeroRetentionAsked,
			ZeroRetentionServed: served.ZeroRetention && !turn.ZeroRetentionBroken,
			User:                chat.User,
			State:               FakeInferenceCallInProgress,
			Usage:               &FakeInferenceUsage{},
			Started:             self.clock.Now(),
			turn:                turn,
		}
		call.Body = slices.Clone(body)
		call.Instance = turn.Instance
		if turn.Usage != nil {
			usage := *turn.Usage
			call.Usage = &usage
		}
		self.calls = append(self.calls, call)
		return call, turn, served, 0, ""
	}()
	if call == nil {
		var err error
		if refusalStatus == http.StatusInternalServerError {
			err = ErrFakeProviderUnscripted
		}
		self.refuse(writer, request, refusalStatus, refusalWord, err)
		return
	}
	if turn.OnAccept != nil {
		turn.OnAccept(request.RemoteAddr, slices.Clone(body))
	}
	if cache := self.CacheOf(api); cache != nil && turn.ErrorStatus == 0 {
		// the input side is the cache's, read from the bytes sent; the turn gives the output
		cached, err := cache.Observe(FakePrefixCacheKey{Instance: turn.Instance, Account: signer.Hotkey(), Model: call.ServedModel}, body)
		if err != nil {
			self.endCall(call, FakeInferenceCallFailed, 0)
			self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, err)
			return
		}
		self.stateLock.Lock()
		call.Usage.InputTokens = uint64(cached.InputTokenCount)
		call.Usage.CachedInputTokens = uint64(cached.ReadTokenCount)
		call.Usage.CacheWriteTokens = uint64(cached.WriteTokenCount)
		call.Usage.CacheLongWriteTokens = uint64(cached.LongWriteTokenCount)
		self.stateLock.Unlock()
	}
	if turn.ErrorStatus != 0 {
		self.endCall(call, FakeInferenceCallFailed, 0)
		errorBody := turn.ErrorBody
		if errorBody == "" {
			errorBody = http.StatusText(turn.ErrorStatus)
		}
		self.answerJson(writer, turn.ErrorStatus, map[string]string{"error": errorBody})
		return
	}
	chargeMicro := served.chargeMicro(call.Usage)
	writer.Header().Set("X-Engy-Request-Id", call.RequestId)
	if call.Stream {
		self.streamCall(writer, request, call, turn, chargeMicro)
		return
	}
	if !self.refuseUnstreamed(writer, request, call) {
		self.answerCall(writer, call, turn, chargeMicro)
	}
}

// Takes one finished call's charge from hotkey's balance and tells OnCharged's listeners; a call that cost nothing does
// neither.
func (self *FakeInferenceProvider) debit(hotkey string, chargeMicro int64) {
	if chargeMicro == 0 {
		return
	}
	listeners := func() []func(hotkey string, chargeMicro int64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.balances[hotkey] -= chargeMicro
		return slices.Clone(self.chargeListeners)
	}()
	// a listener is the test's, so it runs with no lock held
	for _, listener := range listeners {
		listener(hotkey, chargeMicro)
	}
}

// Ends call in state, debiting chargeMicro where it finished and telling OnCharged's listeners before the call reads as
// ended.
func (self *FakeInferenceProvider) endCall(call *FakeInferenceCall, state FakeInferenceCallState, chargeMicro int64) {
	if state == FakeInferenceCallFinished {
		self.debit(call.Hotkey, chargeMicro)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	call.State = state
	call.Ended = self.clock.Now()
	if state == FakeInferenceCallFinished {
		call.ChargeMicro = chargeMicro
	}
	close(self.callEnded)
	self.callEnded = make(chan struct{})
}

// The receipt over call's request and response, signed (see the file header's receipts row).
func (self *FakeInferenceProvider) receipt(call *FakeInferenceCall, turn *FakeInferenceTurn, responseBytes []byte, chargeMicro int64) (string, error) {
	charged := chargeMicro
	if turn.ReceiptChargeMicro != 0 {
		charged = turn.ReceiptChargeMicro
	}
	if call.Api != sidecar.InferApiChatCompletions {
		return self.formReceipt(call, charged)
	}
	responseHash := sha256.Sum256(responseBytes)
	payload, err := json.Marshal(&FakeInferenceReceipt{
		Version:      fakeReceiptVersion,
		Kind:         fakeReceiptKind,
		EngyKey:      hex.EncodeToString(self.ReceiptKey()),
		TimeMs:       self.clock.Now().UnixMilli(),
		Path:         strings.SplitN(call.Target, "?", 2)[0],
		Status:       http.StatusOK,
		ReqSha256:    hex.EncodeToString(call.BodySha256),
		RespSha256:   hex.EncodeToString(responseHash[:]),
		RequestId:    call.RequestId,
		Model:        call.ServedModel,
		Usage:        fakeProviderUsageOf(call.Usage),
		ChargedMicro: charged,
		KeyId:        hex.EncodeToString(self.ReceiptKey()[:8]),
		Served:       FakeInferenceReceiptServed{Zdr: call.ZeroRetentionServed},
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(ed25519.Sign(self.receiptKey, payload)), nil
}

// A non-streaming answer: the whole text, the usage, engy's block and, last, its receipt.
func (self *FakeInferenceProvider) answerCall(writer http.ResponseWriter, call *FakeInferenceCall, turn *FakeInferenceTurn, chargeMicro int64) {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	type choice struct {
		Index        int     `json:"index"`
		Message      message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	}
	type answer struct {
		Id      string                 `json:"id"`
		Object  string                 `json:"object"`
		Created int64                  `json:"created"`
		Model   string                 `json:"model"`
		Choices []choice               `json:"choices"`
		Usage   *fakeProviderUsageJson `json:"usage"`
		XEngy   *fakeProviderEngyJson  `json:"x_engy,omitempty"`
	}
	value := &answer{
		Id:      "chatcmpl-" + call.RequestId,
		Object:  "chat.completion",
		Created: call.Started.Unix(),
		Model:   call.ServedModel,
		Choices: []choice{{Message: message{Role: "assistant", Content: strings.Join(turn.Deltas, "")}, FinishReason: "stop"}},
		Usage:   fakeProviderUsageOf(call.Usage),
	}
	if self.kind == FakeInferenceProviderEngy {
		value.XEngy = &fakeProviderEngyJson{RequestId: call.RequestId, ChargedMicro: chargeMicro}
		writer.Header().Set("X-Engy-Charged-Micro", strconv.FormatInt(chargeMicro, 10))
	}
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	if self.kind == FakeInferenceProviderEngy && !turn.ReceiptNone {
		receipt, err := self.receipt(call, turn, body, chargeMicro)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		// the receipt is the body's last top-level field, over the bytes before it
		body = append(append(bytes.TrimSuffix(body, []byte("}")), []byte(`,"x_engy_receipt":`)...), strconv.Quote(receipt)...)
		body = append(body, '}')
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			call.Receipts = append(call.Receipts, receipt)
		}()
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.DeltaCount = len(turn.Deltas)
	}()
	self.endCall(call, FakeInferenceCallFinished, chargeMicro)
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	writer.Write(body)
}

// A streaming answer: a chunk a delta, flushed each, then the usage chunk, the receipt comment and [DONE]; held at a
// stall, ended early at a cut, and billing nothing for a client that closes first.
func (self *FakeInferenceProvider) streamCall(writer http.ResponseWriter, request *http.Request, call *FakeInferenceCall, turn *FakeInferenceTurn, chargeMicro int64) {
	flusher, _ := writer.(http.Flusher)
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.Header().Set("Cache-Control", "no-cache")
	writer.WriteHeader(http.StatusOK)
	sent := &bytes.Buffer{}
	write := func(frame []byte) bool {
		sent.Write(frame)
		if _, err := writer.Write(frame); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}
	var engy *fakeProviderEngyJson
	if self.kind == FakeInferenceProviderEngy {
		engy = &fakeProviderEngyJson{RequestId: call.RequestId, ChargedMicro: chargeMicro}
	}
	frames := fakeProviderFramesOf(call, engy)
	writeAll := func(batch [][]byte) bool {
		for _, frame := range batch {
			if !write(frame) {
				return false
			}
		}
		return true
	}
	setDeltas := func(count int) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.DeltaCount = count
	}
	if !writeAll(frames.start()) {
		self.endCall(call, FakeInferenceCallClosed, 0)
		return
	}
	if chat, ok := frames.(*fakeProviderChatFrames); ok {
		for _, delta := range turn.Reasoning {
			if !writeAll(chat.reasoning(delta)) {
				self.endCall(call, FakeInferenceCallClosed, 0)
				return
			}
		}
	}
	for index, delta := range turn.Deltas {
		if 0 < turn.CutAfterDeltas && index == turn.CutAfterDeltas {
			self.endCall(call, FakeInferenceCallCut, 0)
			return
		}
		if turn.Stall != nil && index == turn.Stall.AfterDeltas {
			if err := turn.Stall.hold(request.Context()); err != nil {
				self.endCall(call, FakeInferenceCallClosed, 0)
				return
			}
		}
		if !writeAll(frames.text(delta)) {
			self.endCall(call, FakeInferenceCallClosed, 0)
			return
		}
		setDeltas(index + 1)
	}
	if turn.Stall != nil && len(turn.Deltas) <= turn.Stall.AfterDeltas {
		if err := turn.Stall.hold(request.Context()); err != nil {
			self.endCall(call, FakeInferenceCallClosed, 0)
			return
		}
	}
	ending, err := frames.finish(turn.ToolCalls)
	if err != nil {
		self.endCall(call, FakeInferenceCallCut, 0)
		return
	}
	if !writeAll(ending) {
		self.endCall(call, FakeInferenceCallClosed, 0)
		return
	}
	if self.kind == FakeInferenceProviderEngy && !turn.ReceiptNone {
		receipt, err := self.receipt(call, turn, sent.Bytes(), chargeMicro)
		if err != nil {
			self.endCall(call, FakeInferenceCallCut, 0)
			return
		}
		count := 1
		if turn.ReceiptTwice {
			count = 2
		}
		for range count {
			if !write([]byte(": " + fakeReceiptComment + " " + receipt + "\n\n")) {
				self.endCall(call, FakeInferenceCallClosed, 0)
				return
			}
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				call.Receipts = append(call.Receipts, receipt)
			}()
		}
	}
	write(frames.last())
	self.endCall(call, FakeInferenceCallFinished, chargeMicro)
}

// A usage lookup of hotkey's calls by ?nonce= or ?body_sha256=, in N2's three states, a failure scripted or set.
func (self *FakeInferenceProvider) serveLookup(writer http.ResponseWriter, request *http.Request, hotkey string) {
	query := request.URL.Query()
	var nonce int64
	var bodySha256 []byte
	if nonceText := query.Get("nonce"); nonceText != "" {
		parsed, err := strconv.ParseInt(nonceText, 10, 64)
		if err != nil {
			self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, err)
			return
		}
		nonce = parsed
	} else if hashText := query.Get("body_sha256"); hashText != "" {
		parsed, err := hex.DecodeString(hashText)
		if err != nil || len(parsed) != sha256.Size {
			self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, err)
			return
		}
		bodySha256 = parsed
	} else {
		self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, nil)
		return
	}
	answer, failing := func() (*FakeInferenceLookupAnswer, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.lookupsFailing {
			return nil, true
		}
		now := self.clock.Now()
		for index := len(self.calls) - 1; 0 <= index; index -= 1 {
			call := self.calls[index]
			if call.Hotkey != hotkey || self.settings.UsageRetention < now.Sub(call.Started) {
				continue
			}
			if (bodySha256 == nil && call.Nonce != nonce) || (bodySha256 != nil && !bytes.Equal(call.BodySha256, bodySha256)) {
				continue
			}
			lookup := call.turn.Lookup
			if lookup == FakeInferenceLookupFailing {
				return nil, true
			}
			answer := &FakeInferenceLookupAnswer{
				RequestId: call.RequestId,
				Model:     call.ServedModel,
				Served:    FakeInferenceReceiptServed{Zdr: call.ZeroRetentionServed},
			}
			switch {
			case lookup == FakeInferenceLookupUnknown || (lookup == FakeInferenceLookupNatural && call.State == FakeInferenceCallFailed):
				return &FakeInferenceLookupAnswer{State: string(FakeInferenceLookupUnknown)}, false
			case lookup == FakeInferenceLookupInProgress || (lookup == FakeInferenceLookupNatural && call.State == FakeInferenceCallInProgress):
				answer.State = string(FakeInferenceLookupInProgress)
			default:
				answer.State = string(FakeInferenceLookupFinished)
				answer.Usage = fakeProviderUsageOf(call.Usage)
				// a closed or broken stream bills nothing (engy)
				answer.ChargedMicro = call.ChargeMicro
			}
			return answer, false
		}
		return &FakeInferenceLookupAnswer{State: string(FakeInferenceLookupUnknown)}, false
	}()
	if failing {
		self.refuse(writer, request, http.StatusServiceUnavailable, fakeProviderErrorLookupFailing, nil)
		return
	}
	self.answerJson(writer, http.StatusOK, answer)
}
