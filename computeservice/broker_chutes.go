// Chutes' broker half of the TEE path (DESIGN-COMPUTE §6.6's steps 2 and 5, §4.4's Chutes row; R-INFER-3, R-INFER-5;
// PROV-M15-01's server half as M12b's teep-m12b-chutes-adapter builds it): the computeTeeAdapter the broker's prepare
// and invoke (broker_tee_prepare.go, broker_tee_settle.go) call for Chutes, bound at construction to the one route the
// signed policy pins, which the broker's admission compares with the policy at every step.
//
//	instances  GET https://<instance_list.host><instance_list.path>, the path's {model} already the chute_id the policy
//	           pins, with btauth/1 or the K-112 bearer token; the answer {"instances": [{"instance_id",
//	           "e2e_pubkey", "nonces"}]} as chutes-e2ee-transport's discovery reads it, every member it reads required
//	           at its type, the key in standard base64, read within InstanceListMaxByteCount; the nonces' lifetime
//	           Chutes' documented client-side one, counted from before the request left, so no grant outlives it
//	invoke     POST https://<invoke.host><invoke.path> once, the sealed envelope its application/octet-stream body,
//	           unread, with X-Chute-Id, X-Instance-Id, X-E2E-Nonce and X-E2E-Stream from the call and X-E2E-Path the
//	           API route the instance runs it as: no redirect followed, no retry and no other route; the exclusive
//	           deadline checked at the send; a 200's body handed back for the bounded relay. A 4xx, a 503 and a 529 are
//	           Chutes' refusal, for which nothing ran
//	usage      as Usage says. ComputeChutesUsageStream: the running counts a streamed answer carries in clear,
//	           data: {"usage": ...}, one before each piece, the last of which is the call's (computeChutesMeter). The
//	           instance writes them for every sealed stream, whatever the sealed body asks, and Chutes' API passes them on
//	           only under X-E2EE-Usage-Passthrough: true, which every such call carries. The answer is then read to its
//	           end even when the device has gone, and one that was cut off is settled by what was made of it (owner
//	           decision 1283). Else by the id in InvocationIdHeader
//
// What stays unconfirmed: each shape above is the provider's published source (research notes of 2026-11-23,
// chutes-e2ee-transport 874061f0), and none has met the live API. Chutes documents no response header that names its
// invocation, so InvocationIdHeader is empty by default, and with Usage empty too the adapter does not build. Under
// ComputeChutesUsageStream the header is optional: a call without it is known by the broker's own lookup id. Chutes'
// provider adapter (provider_chutes.go) builds this one for a signed route over its key, transport and clock, and
// refuses to build on the defaults. A deployment must supply account and technical authorities for the selected
// payment, whose gate stays closed until one real call confirmed the counts, the payment and the sealed route.
// G-PROV-chutes gates gamma. The K-112 USDC fallback requires a separate approval.
//
// Safe for concurrent use: an adapter holds only its immutable route, settings and dependencies.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/urnetwork/sidecar"
)

// The provider's request and response words this adapter writes and reads: identifiers of Chutes' API.
const (
	computeChutesHeaderChuteId    = "X-Chute-Id"
	computeChutesHeaderInstanceId = "X-Instance-Id"
	computeChutesHeaderNonce      = "X-E2E-Nonce"
	computeChutesHeaderStream     = "X-E2E-Stream"
	computeChutesHeaderPath       = "X-E2E-Path"
	computeChutesHeaderUsage      = "X-E2EE-Usage-Passthrough"
	computeChutesCallPath         = "/v1/chat/completions"
	computeChutesEnvelopeType     = "application/octet-stream"
	computeChutesListType         = "application/json"
)

// What the adapter refuses before anything is sent: another route, call or deadline than the one it is bound to. The
// broker releases both holds on it at once.
var errComputeChutesRefused = fmt.Errorf("chutes TEE adapter refused the call before sending it: %w", errComputeTeeRefused)

// Chutes' broker half's bounds and the provider's documented facts it reads by (QD-702).
type ComputeChutesTeeSettings struct {
	// The longest instance-list answer read, in bytes: 1 MiB, the broker's own bound on a list's ids, keys and nonces,
	// past which no list could be copied. A longer one refuses the prepare. It must be positive.
	InstanceListMaxByteCount int
	// How long Chutes' one-use nonces stay usable: 60 s, the client-side lifetime Chutes documents (75 s on its own
	// side), counted from before the list was asked for. It must be positive.
	NonceLifetime time.Duration
	// How Chutes tells what a call used. ComputeChutesUsageStream: the token counts in the answer's stream. Empty: a
	// lookup by the id in InvocationIdHeader, which Chutes documents nowhere. Empty by default.
	Usage string
	// The response header that carries Chutes' id for an invocation. Chutes documents none on this route, so it is empty
	// by default. Without it and without Usage the adapter does not build; with Usage it may be empty, and an answer
	// without it is served all the same.
	InvocationIdHeader string
	// The longest provider invocation id taken, in bytes: 512, the broker's IdMaxByteCount. It must be positive.
	InvocationIdMaxByteCount int
	// How an answer without a usable count is measured (computeChutesMeter), all of it on the person's side and all
	// positive. The shortest piece that can hold a token: 100 bytes, less than the JSON around one, so an end mark or a
	// comment counts nothing. How much longer than the answer's shortest a piece of one token gets: 16 bytes. And how many
	// more bytes make a further token: 4.
	PieceMinByteCount   int
	PieceSlackByteCount int
	PieceBytesPerToken  float64
	// The sealed request's bytes that are no input: 2,300, its keys, nonce and tag; and how many of the rest, which is
	// compressed, make a token: 1.5.
	RequestFixedByteCount int
	RequestBytesPerToken  float64
}

// ComputeChutesTeeSettings.Usage's one word, as compute_gamma.yml writes it.
const ComputeChutesUsageStream = "stream"

// The defaults, the only place one is set.
func DefaultComputeChutesTeeSettings() *ComputeChutesTeeSettings {
	return &ComputeChutesTeeSettings{
		InstanceListMaxByteCount: 1024 * 1024,
		NonceLifetime:            60 * time.Second,
		InvocationIdHeader:       "",
		InvocationIdMaxByteCount: 512,
		PieceMinByteCount:        100,
		PieceSlackByteCount:      16,
		PieceBytesPerToken:       4,
		RequestFixedByteCount:    2300,
		RequestBytesPerToken:     1.5,
	}
}

// An error for settings no adapter may call Chutes under: a bound or lifetime not positive, a way of telling usage this
// build does not know, a header that is no header's name, or neither, as by default.
func (self *ComputeChutesTeeSettings) Validate() error {
	switch {
	case self == nil || self.InstanceListMaxByteCount <= 0 || self.NonceLifetime <= 0 || self.InvocationIdMaxByteCount <= 0:
		return errors.New("chutes TEE adapter: every bound and the nonce lifetime must be positive")
	case self.PieceMinByteCount <= 0 || self.PieceSlackByteCount <= 0 || !(1 <= self.PieceBytesPerToken) ||
		self.RequestFixedByteCount <= 0 || !(1 <= self.RequestBytesPerToken):
		return errors.New("chutes TEE adapter: an answer without a count has no measure")
	case self.Usage != "" && self.Usage != ComputeChutesUsageStream:
		return errors.New("chutes TEE adapter: usage is told in a way this build does not know")
	case self.InvocationIdHeader == "" && self.Usage == "":
		return errors.New("chutes TEE adapter: no confirmed usage in the stream and no confirmed invocation id header")
	case self.InvocationIdHeader != "" && (!computePrepareTokenValid(self.InvocationIdHeader, self.InvocationIdMaxByteCount) ||
		strings.ContainsAny(self.InvocationIdHeader, " :")):
		return errors.New("chutes TEE adapter: the invocation id header is no header's name")
	}
	return nil
}

// What newComputeChutesTeeAdapter builds on. Every member is required.
type computeChutesTeeArgs struct {
	settings *ComputeChutesTeeSettings
	// The signed policy's route for one Chutes model, resolved to its chute_id.
	route computeTeeRoute
	// URnetwork's Chutes API key, read at each request from the deployment's vault.
	apiKey func(ctx context.Context) (string, error)
	// btauth/1's, in place of the API key, and whether its signer signs a call of this cost. Nil for the fallback.
	authorize func(context.Context, *http.Request, []byte, *ComputeHotkeySpend) error
	permit    func(context.Context, ComputeHotkeySpend) error
	canInvoke func(context.Context) bool
	// The HTTPS transport to Chutes' API; the adapter's client follows no redirect over it.
	transport http.RoundTripper
	// The broker's clock.
	now func() time.Time
	// Where an answer without the configured header is told; nil for nowhere.
	log sidecar.Logger
}

// Chutes' adapter for one signed route. See the file header.
type computeChutesTeeAdapter struct {
	settings  ComputeChutesTeeSettings
	pinned    computeTeeRoute
	apiKey    func(ctx context.Context) (string, error)
	authorize func(context.Context, *http.Request, []byte, *ComputeHotkeySpend) error
	permit    func(context.Context, ComputeHotkeySpend) error
	canInvoke func(context.Context) bool
	client    *http.Client
	now       func() time.Time
	log       sidecar.Logger
}

var _ computeTeeAdapter = (*computeChutesTeeAdapter)(nil)

// An adapter over args, refused where a member is missing, the settings do not validate or the route is not whole.
func newComputeChutesTeeAdapter(args *computeChutesTeeArgs) (*computeChutesTeeAdapter, error) {
	if args == nil || args.apiKey == nil || args.canInvoke == nil || args.transport == nil || args.now == nil {
		return nil, errors.New("chutes TEE adapter: settings, a route, an API key, a stop check, a transport and a clock")
	}
	if err := args.settings.Validate(); err != nil {
		return nil, err
	}
	route := args.route
	if route.modelId == "" || route.envelope == "" || route.instances.Host == "" || route.instances.Path == "" ||
		route.invoke.Host == "" || route.invoke.Path == "" {
		return nil, errors.New("chutes TEE adapter: the route is not whole")
	}
	return &computeChutesTeeAdapter{
		settings:  *args.settings,
		pinned:    route,
		apiKey:    args.apiKey,
		authorize: args.authorize,
		permit:    args.permit,
		canInvoke: args.canInvoke,
		client: &http.Client{
			Transport: args.transport,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: args.now,
		log: args.log,
	}, nil
}

// See computeTeeAdapter: the route the adapter was bound to.
func (self *computeChutesTeeAdapter) route() computeTeeRoute {
	return self.pinned
}

// See computeTeeSpendAdapter.
func (self *computeChutesTeeAdapter) permitSpend(ctx context.Context, dispatch computeTeeDispatch) error {
	if self.permit == nil {
		return nil
	}
	spend := dispatch.spend()
	if spend == nil {
		return errComputeChutesRefused
	}
	return self.permit(ctx, *spend)
}

// Chutes' instance list as far as the adapter reads it.
type computeChutesInstanceList struct {
	Instances []*struct {
		InstanceId *string  `json:"instance_id"`
		E2ePubkey  *string  `json:"e2e_pubkey"`
		Nonces     []string `json:"nonces"`
	} `json:"instances"`
}

// See computeTeeAdapter: the chute's instances, keys and one-use nonces from the pinned instance list (the file
// header's instances row), and the nonces' expiry. Nothing is asked for another route or past until; an answer that is
// not whole refuses the prepare.
func (self *computeChutesTeeAdapter) instanceKeys(ctx context.Context, route computeTeeRoute, until time.Time,
	limits computePrepareInstanceLimits) ([]*ComputeInstanceKey, time.Time, error) {
	start := self.now()
	if route != self.pinned || start.IsZero() || !start.Before(until) || ctx.Err() != nil {
		return nil, time.Time{}, errComputeChutesRefused
	}
	expires := start.Add(self.settings.NonceLifetime)
	request, err := self.request(ctx, http.MethodGet, route.instances, nil, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	request.Header.Set("Accept", computeChutesListType)
	response, err := self.client.Do(request)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("chutes instance list: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("chutes instance list answered %d", response.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.InstanceListMaxByteCount)+1))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("chutes instance list: %w", err)
	}
	if self.settings.InstanceListMaxByteCount < len(document) {
		return nil, time.Time{}, errors.New("chutes instance list past its bound")
	}
	list := &computeChutesInstanceList{}
	decoder := json.NewDecoder(bytes.NewReader(document))
	if err := decoder.Decode(list); err != nil {
		return nil, time.Time{}, errors.New("chutes instance list is not its JSON")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, time.Time{}, errors.New("chutes instance list has data after its value")
	}
	if list.Instances == nil || limits.InstanceMaxCount < len(list.Instances) {
		return nil, time.Time{}, errors.New("chutes instance list has no instances, or too many")
	}
	keys := make([]*ComputeInstanceKey, 0, len(list.Instances))
	for _, instance := range list.Instances {
		if instance == nil || instance.InstanceId == nil || instance.E2ePubkey == nil || instance.Nonces == nil {
			return nil, time.Time{}, errors.New("chutes instance list has an instance without its id, key or nonces")
		}
		key, err := base64.StdEncoding.Strict().DecodeString(*instance.E2ePubkey)
		if err != nil {
			return nil, time.Time{}, errors.New("chutes instance list has a key that is not base64")
		}
		keys = append(keys, &ComputeInstanceKey{InstanceId: *instance.InstanceId, E2ePublicKey: key, Nonces: instance.Nonces})
	}
	if now := self.now(); !now.Before(expires) || !now.Before(until) {
		return nil, time.Time{}, errors.New("chutes instance list arrived after its nonces lapsed")
	}
	return keys, expires, nil
}

// See computeTeeAdapter: the call once on the pinned invoke route (the file header's invoke row). A call for another
// route, chute, instance or nonce than the dispatch names, one whose usage nothing would tell, or past until, is refused
// before anything is sent. Once sent, a status that says Chutes refused the call answers that (computeTeeRefusal), and
// any other failure the dispatch it was sent under, since the provider may have run the call.
func (self *computeChutesTeeAdapter) invoke(ctx context.Context, dispatch computeTeeDispatch, until time.Time,
	call ComputeInvoke) (*ComputeInvokeStream, computeTeeDispatch, error) {
	var none computeTeeDispatch
	if dispatch.route != self.pinned || call.ModelId != self.pinned.modelId || call.InstanceId == "" ||
		call.InstanceId != dispatch.instance || call.E2eNonce == "" || sha256.Sum256([]byte(call.E2eNonce)) != dispatch.nonceHash ||
		len(call.Envelope) == 0 || ctx.Err() != nil {
		return nil, none, errComputeChutesRefused
	}
	metered := self.settings.Usage == ComputeChutesUsageStream
	if metered && !call.Stream {
		return nil, none, fmt.Errorf("%w: a whole answer tells no usage, and the policy asks for one", errComputeChutesRefused)
	}
	request, err := self.request(ctx, http.MethodPost, self.pinned.invoke, call.Envelope, dispatch.spend())
	if err != nil {
		// nothing was sent, so the broker keeps both holds and releases them
		return nil, none, fmt.Errorf("%w: %w", errComputeTeeRefused, err)
	}
	request.Header.Set("Content-Type", computeChutesEnvelopeType)
	request.Header.Set(computeChutesHeaderChuteId, call.ModelId)
	request.Header.Set(computeChutesHeaderInstanceId, call.InstanceId)
	request.Header.Set(computeChutesHeaderNonce, call.E2eNonce)
	request.Header.Set(computeChutesHeaderStream, strconv.FormatBool(call.Stream))
	request.Header.Set(computeChutesHeaderPath, computeChutesCallPath)
	if metered {
		request.Header.Set(computeChutesHeaderUsage, "true")
	}
	// Recheck after waiting for either the gamma signature or the approved fallback's key.
	if !self.canInvoke(ctx) {
		return nil, none, errComputeTeeRefused
	}
	// the exclusive deadline, at the send
	if now := self.now(); now.IsZero() || !now.Before(until) {
		return nil, none, errComputeChutesRefused
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, dispatch, fmt.Errorf("chutes invoke: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		if computeTeeRefusedStatus(response.StatusCode) {
			return nil, none, &computeTeeRefusal{status: response.StatusCode}
		}
		return nil, dispatch, fmt.Errorf("chutes invoke answered %d", response.StatusCode)
	}
	id, named := self.invocationId(response.Header)
	if !named && !metered {
		response.Body.Close()
		return nil, dispatch, errors.New("chutes invoke named no single invocation id")
	}
	if !metered {
		return &ComputeInvokeStream{Body: response.Body, RequestId: id}, dispatch, nil
	}
	if !named {
		if self.settings.InvocationIdHeader != "" && self.log != nil {
			self.log.Warningf("[compute] a Chutes answer carried no single %s, so the call is known by the broker's own id", self.settings.InvocationIdHeader)
		}
		id = dispatch.lookupId
	}
	return &ComputeInvokeStream{Body: response.Body, RequestId: id, meter: &computeChutesMeter{settings: &self.settings, requestByteCount: len(call.Envelope)}}, dispatch, nil
}

// Chutes' id for an invocation from its one configured header: false where none is configured, or the answer has none,
// several or no plain one.
func (self *computeChutesTeeAdapter) invocationId(header http.Header) (string, bool) {
	if self.settings.InvocationIdHeader == "" {
		return "", false
	}
	values := header.Values(self.settings.InvocationIdHeader)
	if len(values) != 1 || !computePrepareTokenValid(values[0], self.settings.InvocationIdMaxByteCount) {
		return "", false
	}
	return values[0], true
}

// The counts of one of Chutes' clear usage lines, in the API's members.
type computeChutesUsage struct {
	PromptTokens     *uint64 `json:"prompt_tokens"`
	CompletionTokens *uint64 `json:"completion_tokens"`
	TotalTokens      *uint64 `json:"total_tokens"`
	// Reasoning, where an engine writes it beside the details.
	ReasoningTokens     uint64 `json:"reasoning_tokens"`
	PromptTokensDetails *struct {
		CachedTokens uint64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails *struct {
		ReasoningTokens uint64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

// Reads Chutes' running usage lines, data: {"usage": ...}, out of a streamed answer. The last one holds the call's
// counts, once every one before it was one the same call could have had: the same prompt, and never fewer tokens
// written. One that does not read, does not add up or falls ends the counting there.
//
// What no count covers is measured by its bytes, the one thing the broker sees of a sealed answer (passed): one token a
// piece, and more for a piece longer than the answer's shortest. That is for an answer whose counts never came or stopped
// making sense; one that was cut off has the count before its last piece, and is settled by it. For one relay.
type computeChutesMeter struct {
	settings *ComputeChutesTeeSettings
	// the sealed request's length
	requestByteCount int
	// the last count that stood, and what ended the counting
	last ComputeUsage
	err  error
	// whether the next piece is the one last covers, the tokens of the pieces no count covers, the shortest piece's
	// length, and whether any piece came
	covered   bool
	uncounted uint64
	shortest  int
	came      bool
}

var _ computeTeeMeter = (*computeChutesMeter)(nil)

// See computeTeeMeter.
func (self *computeChutesMeter) frame(frame []byte) {
	for line := range bytes.Lines(frame) {
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue
		}
		read := struct {
			Chunk json.RawMessage `json:"e2e"`
			Usage json.RawMessage `json:"usage"`
		}{}
		if json.Unmarshal(data, &read) != nil {
			continue
		}
		if read.Chunk != nil {
			self.piece(read.Chunk)
			continue
		}
		if self.err != nil || len(read.Usage) == 0 || string(read.Usage) == "null" {
			continue
		}
		if self.err = self.take(read.Usage); self.err == nil {
			self.covered, self.uncounted = true, 0
		}
	}
}

// Measures one sealed piece: base64 of a nonce, the instance's own text and a tag.
func (self *computeChutesMeter) piece(text json.RawMessage) {
	var sealed string
	if json.Unmarshal(text, &sealed) != nil {
		return
	}
	byteCount := base64.RawStdEncoding.DecodedLen(len(strings.TrimRight(sealed, "="))) - chacha20poly1305.NonceSize - chacha20poly1305.Overhead
	if byteCount < self.settings.PieceMinByteCount {
		return
	}
	self.came = true
	if self.shortest == 0 || byteCount < self.shortest {
		self.shortest = byteCount
	}
	if self.covered {
		self.covered = false
		return
	}
	more := max(0, byteCount-self.shortest-self.settings.PieceSlackByteCount)
	self.uncounted += 1 + uint64(float64(more)/self.settings.PieceBytesPerToken)
}

// Takes one line's counts.
func (self *computeChutesMeter) take(text json.RawMessage) error {
	read := &computeChutesUsage{}
	if json.Unmarshal(text, read) != nil || read.PromptTokens == nil || read.CompletionTokens == nil {
		return errors.New("a usage line of Chutes' does not read")
	}
	usage := ComputeUsage{State: ComputeUsageFinished, InputTokens: *read.PromptTokens, OutputTokens: *read.CompletionTokens,
		ReasoningTokens: read.ReasoningTokens}
	if read.PromptTokensDetails != nil {
		usage.CachedInputTokens = read.PromptTokensDetails.CachedTokens
	}
	if read.CompletionTokensDetails != nil {
		usage.ReasoningTokens = max(usage.ReasoningTokens, read.CompletionTokensDetails.ReasoningTokens)
	}
	total := usage.InputTokens + usage.OutputTokens
	switch {
	case total < usage.InputTokens || read.TotalTokens != nil && *read.TotalTokens != total:
		return errors.New("a usage line of Chutes' does not add up")
	case usage.InputTokens < usage.CachedInputTokens || usage.OutputTokens < usage.ReasoningTokens:
		return errors.New("a usage line of Chutes' counts a part past its whole")
	case self.last.State != 0 && (usage.InputTokens != self.last.InputTokens || usage.OutputTokens < self.last.OutputTokens):
		return errors.New("Chutes' usage lines contradict each other")
	}
	self.last = usage
	return nil
}

// See computeTeeMeter.
func (self *computeChutesMeter) counted() (ComputeUsage, error) {
	if self.err == nil && self.last.State == 0 {
		return ComputeUsage{}, errors.New("Chutes' answer carried no usage")
	}
	return self.last, self.err
}

// See computeTeeMeter.
func (self *computeChutesMeter) passed() (ComputeUsage, bool) {
	usage := self.last
	if usage.State == 0 {
		if !self.came {
			return ComputeUsage{}, false
		}
		input := max(0, self.requestByteCount-self.settings.RequestFixedByteCount)
		usage = ComputeUsage{State: ComputeUsageFinished, InputTokens: 1 + uint64(float64(input)/self.settings.RequestBytesPerToken)}
	}
	usage.OutputTokens += self.uncounted
	return usage, true
}

// Send exactly the policy route and body, for the call spend names or as a read, under btauth/1, or under the explicitly approved fallback's API key.
func (self *computeChutesTeeAdapter) request(ctx context.Context, method string, endpoint sidecar.ComputePolicyTeeEndpoint, body []byte, spend *ComputeHotkeySpend) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, "https://"+endpoint.Host+endpoint.Path, bytes.NewReader(body))
	if err != nil || request.URL.Host != endpoint.Host || request.URL.Path != endpoint.Path || request.URL.RawQuery != "" {
		return nil, errors.New("chutes TEE adapter: the route does not make a request")
	}
	if body == nil {
		request.Body = http.NoBody
		request.ContentLength = 0
	}
	if self.authorize != nil {
		if err := self.authorize(ctx, request, body, spend); err != nil {
			return nil, err
		}
		return request, nil
	}
	key, err := self.apiKey(ctx)
	if err != nil || !computePrepareTokenValid(key, len(key)) || strings.Contains(key, " ") {
		return nil, errors.New("chutes TEE adapter: no API key")
	}
	request.Header.Set("Authorization", "Bearer "+key)
	return request, nil
}
