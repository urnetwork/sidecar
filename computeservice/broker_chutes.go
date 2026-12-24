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
//	           unread, with X-Chute-Id, X-Instance-Id, X-E2E-Nonce and X-E2E-Stream from the call: no redirect
//	           followed, no retry and no other route; the exclusive deadline checked at the send; a 200's body handed
//	           back for the bounded relay, the provider's id for the call read from InvocationIdHeader
//
// What stays unconfirmed: each shape above is the provider's published source (research notes of 2026-11-23,
// chutes-e2ee-transport 874061f0), and none has met the live API. Chutes documents no response header that names its
// invocation, so InvocationIdHeader is empty by default and the adapter does not build until a provider capture
// names it. Nothing here binds the broker's recovery identity (an operation's lookup id) to Chutes' submission: the
// billing authority's lookup (computeTeeAuthority) must supply that, and none is built. Chutes' provider adapter
// (provider_chutes.go) builds this one for a signed route over its key, transport and clock, and refuses to build on
// the defaults. A deployment must supply account and technical authorities for the selected payment.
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

	"github.com/urnetwork/sidecar"
)

// The provider's request and response words this adapter writes and reads: identifiers of Chutes' API.
const (
	computeChutesHeaderChuteId    = "X-Chute-Id"
	computeChutesHeaderInstanceId = "X-Instance-Id"
	computeChutesHeaderNonce      = "X-E2E-Nonce"
	computeChutesHeaderStream     = "X-E2E-Stream"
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
	// by default. Without it and without Usage the adapter does not build; with Usage it may be empty.
	InvocationIdHeader string
	// The longest provider invocation id taken, in bytes: 512, the broker's IdMaxByteCount. It must be positive.
	InvocationIdMaxByteCount int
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
	}
}

// An error for settings no adapter may call Chutes under: a bound or lifetime not positive, a way of telling usage this
// build does not know, a header that is no header's name, or neither, as by default.
func (self *ComputeChutesTeeSettings) Validate() error {
	switch {
	case self == nil || self.InstanceListMaxByteCount <= 0 || self.NonceLifetime <= 0 || self.InvocationIdMaxByteCount <= 0:
		return errors.New("chutes TEE adapter: every bound and the nonce lifetime must be positive")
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
// route, chute, instance or nonce than the dispatch names, or past until, is refused before anything is sent. Once
// sent, any failure answers the dispatch it was sent under, since the provider may have run the call.
func (self *computeChutesTeeAdapter) invoke(ctx context.Context, dispatch computeTeeDispatch, until time.Time,
	call ComputeInvoke) (*ComputeInvokeStream, computeTeeDispatch, error) {
	var none computeTeeDispatch
	if dispatch.route != self.pinned || call.ModelId != self.pinned.modelId || call.InstanceId == "" ||
		call.InstanceId != dispatch.instance || call.E2eNonce == "" || sha256.Sum256([]byte(call.E2eNonce)) != dispatch.nonceHash ||
		len(call.Envelope) == 0 || ctx.Err() != nil {
		return nil, none, errComputeChutesRefused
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
		return nil, dispatch, fmt.Errorf("chutes invoke answered %d", response.StatusCode)
	}
	values := response.Header.Values(self.settings.InvocationIdHeader)
	if len(values) != 1 || !computePrepareTokenValid(values[0], self.settings.InvocationIdMaxByteCount) {
		response.Body.Close()
		return nil, dispatch, errors.New("chutes invoke named no single invocation id")
	}
	return &ComputeInvokeStream{Body: response.Body, RequestId: values[0]}, dispatch, nil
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
