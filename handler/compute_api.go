// The api/compute/* routes' frame (DESIGN-COMPUTE §14.3; BAL-M12-06): sidecar/handler, the api half of owner decision
// 594, so CSRV's mount (C§14.3) binds every route of §14.3's api/compute rows at once, each answering not_built until
// its task registers a handler (BAL-M12-08, 11, 13, 14, 15, BAL-M13-03).
//
// The routes, as api serves them (host api, path /compute/x for api/compute/x), each with who may call it, which the
// frame checks before any handler runs:
//
//	GET  /compute/balance       a sidecar or the network's credential
//	POST /compute/checkout      MayBuy
//	GET  /compute/tiers         plans, with account information for member devices
//	POST /compute/request       an untagged member device
//	GET  /compute/paygo         member read, signed-in web payer setup
//	POST /compute/paygo         member read, signed-in web payer setup
//	GET  /compute/charges       SeesNetwork, or a Member's own (SeesMember); ?cursor=&limit=, as the device pages
//	GET  /compute/overruns      untagged member devices, filtered by role and device (§44.5)
//	POST /compute/overruns      a policy writer's confirmed choice on an untagged device (§44.7)
//	GET  /compute/statement     as charges
//	GET  /compute/spend         as charges, and only from the person's consented device, on Community the network's
//	                            credential (D-CACL-9); ?by=&days=
//	POST /compute/refund        an Owner or a Billing admin
//	POST /compute/promo/redeem  MayBuy
//	GET  /compute/terms         a member device or the network's credential
//	POST /compute/terms         an Owner or an Admin, from an untagged sidecar or the network's credential
//	GET  /compute/reserve       a member device or the network's credential; ?enclave_id= (DESIGN-SECOND-PASS.md
//	                            §48.17)
//	POST /compute/reserve       an untagged member device, never an agent's, an enclave's or the network's credential;
//	                            its handler checks the enclave's sponsor, or an Owner or Admin for the indexer
//
// A handler takes the process's global Env (operator.GlobalEnv, owner decision 594), the caller, and the request: a
// GET's query, which the frame holds to the route's own keys, or a POST's JSON body, which the frame holds to its size
// and to JSON, a POST taking no query at all, so a code, a card or any other secret never travels in a query string.
// It answers a value the frame writes as JSON, or a *ComputeApiRefusal, written as the device's client reads one
// (sidecar/api_client.go): its status and {"code", "retry_after_ms"}. Any other error answers 500 internal, with none
// of its text.
//
// Rights come from the verified state the api holds, never from the request: the mount fills ComputeApiCaller
// (compute_caller.go) and the frame reads nothing of the request for them.

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §14.3's and the frame's refusal codes, as the device's client reads them (sidecar/compute_client_api.go).
const (
	// The route's handler is not built yet.
	ComputeApiRefusalNotBuilt = "not_built"
	// The caller may not buy (§9.10).
	ComputeApiRefusalMayNotBuy = "may_not_buy"
	// The buyer has no sign-in, so nothing could sign them back in to what they buy (support 7334; UI-88): the app adds
	// one and buys again. The host's other purchase routes answer the same word.
	ComputeApiRefusalGuestSignInRequired = "guest_sign_in_required"
	// The caller sees no charges or spend view (§9.10).
	ComputeApiRefusalMayNotSee = "may_not_see"
	// The spend view asks for the person's consented device (§14.3; Q-BAL-11).
	ComputeApiRefusalConsentedDeviceRequired = "consented_device_required"
	// The route asks for a role the caller lacks: an Owner or Billing admin to refund, an Owner or Admin to accept
	// terms.
	ComputeApiRefusalRoleRequired = "role_required"
	// The route takes no agent's or MCP's credential.
	ComputeApiRefusalCredentialRefused = "credential_refused"
	// The query names a key the route does not take, a POST carries a query, or the body is no JSON object or is
	// past its bound.
	ComputeApiRefusalBadRequest = "bad_request"
	// The handler failed; its text stays in the server.
	ComputeApiRefusalInternal = "internal"
)

// A route's refusal: its status and code, with a retry hint where it has one.
type ComputeApiRefusal struct {
	Status       int
	Code         string
	RetryAfterMs uint32
	// Beside balance_cap and daily_limit, what the limits still let through, zero for nothing: the device fills it in.
	// Named only where it is one.
	MaxNanoUsd int64
}

// The status and code, nothing else.
func (self *ComputeApiRefusal) Error() string {
	return fmt.Sprintf("compute api refused: %d %s", self.Status, self.Code)
}

// The frame's settings.
type ComputeApiSettings struct {
	// The most a POST's JSON body may hold: 64 KiB, past every compute route's request (a checkout's pack and its
	// auto-renew, a code, a lot id).
	BodyMaxByteCount int
}

// The frame's defaults, the only place one is set.
func DefaultComputeApiSettings() *ComputeApiSettings {
	return &ComputeApiSettings{
		BodyMaxByteCount: 64 * 1024,
	}
}

// A request as a handler reads it.
type ComputeApiRequest struct {
	// A GET's query, held to the route's keys; empty for a POST.
	Query url.Values
	// A POST's JSON body; empty for a GET.
	Body []byte
}

// A route's handler: env is the process's global Env, caller the verified caller, request what the frame let
// through. It answers a value written as JSON, or a *ComputeApiRefusal.
type ComputeApiHandler func(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error)

// What a route answers: a status and a JSON body.
type ComputeApiAnswer struct {
	Status int
	Body   []byte
	// Why the answer is internal, for the server's own log: the caller hears the code alone.
	Err error
}

// The answer to a call that failed for a reason of this server's own.
func computeApiInternalAnswer(err error) *ComputeApiAnswer {
	answer := computeApiRefusalAnswer(computeApiRefusal(http.StatusInternalServerError, ComputeApiRefusalInternal))
	answer.Err = err
	return answer
}

// One of §14.3's api/compute routes.
type ComputeApiRoute struct {
	// GET or POST.
	Method string
	// As api serves it: /compute/balance.
	Path string
	// The query keys a GET takes.
	queryKeys []string
	// Who may call it, before its handler runs: nil where the caller may, else the refusal.
	authorize func(caller *ComputeApiCaller) *ComputeApiRefusal
	settings  *ComputeApiSettings
}

// A refusal with its status.
func computeApiRefusal(status int, code string) *ComputeApiRefusal {
	return &ComputeApiRefusal{Status: status, Code: code}
}

// A conflict's refusal, 409: for a purchase past a limit, with the most the limits let through now, or the wait until
// openTime, when they let any through, nil for none. The wait is at most what the field holds, some 49 days.
func ComputeApiLimitRefusal(code string, maxNanoUsd int64, openTime *time.Time, now time.Time) *ComputeApiRefusal {
	refusal := computeApiRefusal(http.StatusConflict, code)
	refusal.MaxNanoUsd = max(maxNanoUsd, 0)
	if openTime != nil && now.Before(*openTime) {
		refusal.RetryAfterMs = uint32(min(openTime.Sub(now).Milliseconds(), math.MaxUint32))
	}
	return refusal
}

// The checks §14.3's Auth column names, by the caller's rights.
var (
	computeApiSidecarOrNetwork = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential == ComputeApiCredentialSidecar && caller.SidecarId != nil {
			return nil
		}
		if caller.Credential == ComputeApiCredentialNetwork {
			return nil
		}
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
	}
	// The network's balance is no enclave's to read (§9.7, §9.10): it spends its sponsor's money under caps and learns no
	// more of the account than a refusal of its own call says.
	computeApiMayReadBalance = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Enclave {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalMayNotSee)
		}
		return computeApiSidecarOrNetwork(caller)
	}
	computeApiMayBuy = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if !caller.MayBuy() {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalMayNotBuy)
		}
		return nil
	}
	computeApiMaySee = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if _, member := caller.SeesMember(); !caller.SeesNetwork() && !member && !caller.readsAsOwner() {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalMayNotSee)
		}
		return nil
	}
	computeApiMaySeeFromConsentedDevice = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Community && caller.Credential == ComputeApiCredentialNetwork && caller.CommunityOwnerSignedIn &&
			caller.MemberId != nil && caller.Role == bridge.MemberRole_MEMBER_ROLE_OWNER {
			return computeApiMaySee(caller)
		}
		if !caller.ConsentedDevice() && !caller.readsAsOwner() {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalConsentedDeviceRequired)
		}
		return computeApiMaySee(caller)
	}
	computeApiMayRefund = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if !caller.managesBilling() {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalRoleRequired)
		}
		return nil
	}
	computeApiMemberDeviceOrNetwork = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential == ComputeApiCredentialNetwork {
			return nil
		}
		if caller.Credential == ComputeApiCredentialSidecar && caller.SidecarId != nil && caller.MemberId != nil && !caller.Tagged {
			return nil
		}
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
	}
	// Read the terms: a member's device or the network's credential, and a device of a network that keeps its own storage,
	// for which api knows no member; never one that api knows as tagged, an enclave or admitted by a Delegation.
	computeApiTermsRead = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Tagged || caller.Enclave || caller.DelegationAdmitted {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
		}
		if caller.Community && caller.Credential == ComputeApiCredentialSidecar && caller.SidecarId != nil {
			return nil
		}
		return computeApiMemberDeviceOrNetwork(caller)
	}
	computeApiUntaggedMemberDevice = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential == ComputeApiCredentialSidecar && caller.SidecarId != nil && caller.MemberId != nil &&
			!caller.Tagged && !caller.Enclave && !caller.DelegationAdmitted {
			return nil
		}
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
	}
	// Send request: a member's own device, or the member signed in on ur.io
	computeApiMayRequest = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential == ComputeApiCredentialNetwork && caller.WebSignedIn && caller.MemberId != nil {
			return nil
		}
		return computeApiUntaggedMemberDevice(caller)
	}
	computeApiTiersMember = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential == ComputeApiCredentialNetwork && !caller.CommunityOwnerSignedIn && !caller.WebSignedIn {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
		}
		return computeApiPaygoRead(caller)
	}
	computeApiPaygoRead = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.personSurface() || caller.Community && caller.Credential == ComputeApiCredentialSidecar && caller.SidecarId != nil && !caller.Tagged && !caller.Enclave && !caller.DelegationAdmitted {
			return nil
		}
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
	}
	computeApiPaygoSetup = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if caller.Credential != ComputeApiCredentialNetwork || !caller.WebSignedIn || caller.MemberId == nil {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
		}
		return computeApiMayRefund(caller)
	}
	computeApiMayAcceptTerms = func(caller *ComputeApiCaller) *ComputeApiRefusal {
		if !caller.hasRole(bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN) {
			return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalRoleRequired)
		}
		return nil
	}
)

// §14.3's api/compute rows, in its order.
func computeApiRouteTable(settings *ComputeApiSettings) []*ComputeApiRoute {
	route := func(method string, path string, authorize func(caller *ComputeApiCaller) *ComputeApiRefusal, queryKeys ...string) *ComputeApiRoute {
		return &ComputeApiRoute{Method: method, Path: path, queryKeys: queryKeys, authorize: authorize, settings: settings}
	}
	return []*ComputeApiRoute{
		route(http.MethodGet, "/compute/balance", computeApiMayReadBalance, "with"),
		route(http.MethodPost, "/compute/checkout", computeApiMayBuy),
		route(http.MethodPost, "/compute/credits/crypto", computeApiInvoiceDevice),
		route(http.MethodGet, "/compute/tiers", computeApiTiersMember),
		route(http.MethodPost, "/compute/request", computeApiMayRequest),
		route(http.MethodGet, "/compute/paygo", computeApiPaygoRead),
		route(http.MethodPost, "/compute/paygo", computeApiPaygoSetup),
		route(http.MethodGet, "/compute/charges", computeApiMaySee, "cursor", "limit"),
		route(http.MethodGet, "/compute/overruns", computeApiOverrunRead, "cursor"),
		route(http.MethodPost, "/compute/overruns", computeApiOverrunWrite),
		route(http.MethodGet, "/compute/statement", computeApiMaySee, "month", "part"),
		route(http.MethodGet, "/compute/spend", computeApiMaySeeFromConsentedDevice, "by", "days"),
		route(http.MethodPost, "/compute/refund", computeApiMayRefund),
		route(http.MethodPost, "/compute/promo/redeem", computeApiMayBuy),
		route(http.MethodGet, "/compute/terms", computeApiTermsRead),
		route(http.MethodPost, "/compute/terms", computeApiMayAcceptTerms),
		route(http.MethodGet, "/compute/reserve", computeApiMemberDeviceOrNetwork, "enclave_id"),
		route(http.MethodPost, "/compute/reserve", computeApiUntaggedMemberDevice),
	}
}

// The routes' handlers as registered, by method and path.
var (
	computeApiStateLock sync.Mutex
	computeApiHandlers  = map[string]ComputeApiHandler{}
)

// A route's registry key.
func computeApiRouteKey(method string, path string) string {
	return method + " " + path
}

// Binds a route of §14.3's table to its handler, from an init function in the handler's own file. A route the table
// does not name, a second registration, or a nil handler is a build error, which panics.
func RegisterComputeApiHandler(method string, path string, handler ComputeApiHandler) {
	if handler == nil {
		panic("compute api: a nil handler")
	}
	if !slices.ContainsFunc(computeApiRouteTable(DefaultComputeApiSettings()), func(route *ComputeApiRoute) bool {
		return route.Method == method && route.Path == path
	}) {
		panic(fmt.Sprintf("compute api: %s %s is no route of §14.3", method, path))
	}
	computeApiStateLock.Lock()
	defer computeApiStateLock.Unlock()
	key := computeApiRouteKey(method, path)
	if _, registered := computeApiHandlers[key]; registered {
		panic(fmt.Sprintf("compute api: %s registered twice", key))
	}
	computeApiHandlers[key] = handler
}

// The registered handler of a route, nil until one registers.
func computeApiHandlerOf(method string, path string) ComputeApiHandler {
	computeApiStateLock.Lock()
	defer computeApiStateLock.Unlock()
	return computeApiHandlers[computeApiRouteKey(method, path)]
}

// Every route of §14.3's api/compute rows, for the mount to bind at once; nil settings take the defaults.
func ComputeApiRoutes(settings *ComputeApiSettings) []*ComputeApiRoute {
	if settings == nil {
		settings = DefaultComputeApiSettings()
	}
	return computeApiRouteTable(settings)
}

// A refusal as the client reads one.
func computeApiRefusalAnswer(refusal *ComputeApiRefusal) *ComputeApiAnswer {
	fields := map[string]any{"code": refusal.Code, "retry_after_ms": refusal.RetryAfterMs}
	if 0 < refusal.MaxNanoUsd {
		fields["max_nano_usd"] = refusal.MaxNanoUsd
	}
	body, _ := json.Marshal(fields)
	return &ComputeApiAnswer{Status: refusal.Status, Body: body}
}

// Serves one call of the route: the caller's rights first, then the request's shape, then the registered handler,
// with the process's global Env, or not_built.
func (self *ComputeApiRoute) Serve(ctx context.Context, caller *ComputeApiCaller, query url.Values, body []byte) *ComputeApiAnswer {
	if caller == nil {
		return computeApiRefusalAnswer(computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused))
	}
	if refusal := self.authorize(caller); refusal != nil {
		return computeApiRefusalAnswer(refusal)
	}
	request := &ComputeApiRequest{Query: url.Values{}}
	switch self.Method {
	case http.MethodGet:
		for key, values := range query {
			if !slices.Contains(self.queryKeys, key) || len(values) != 1 {
				return computeApiRefusalAnswer(computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest))
			}
			request.Query.Set(key, values[0])
		}
		if 0 < len(body) {
			return computeApiRefusalAnswer(computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest))
		}
	case http.MethodPost:
		trimmed := bytes.TrimSpace(body)
		if 0 < len(query) || self.settings.BodyMaxByteCount < len(body) || len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return computeApiRefusalAnswer(computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest))
		}
		request.Body = trimmed
	}
	handler := computeApiHandlerOf(self.Method, self.Path)
	if handler == nil {
		return computeApiRefusalAnswer(computeApiRefusal(http.StatusNotImplemented, ComputeApiRefusalNotBuilt))
	}
	answer, err := handler(operator.GlobalEnv(), ctx, caller, request)
	if err != nil {
		var refusal *ComputeApiRefusal
		if errors.As(err, &refusal) {
			return computeApiRefusalAnswer(refusal)
		}
		return computeApiInternalAnswer(err)
	}
	encoded, err := json.Marshal(answer)
	if err != nil {
		return computeApiInternalAnswer(err)
	}
	return &ComputeApiAnswer{Status: http.StatusOK, Body: encoded}
}
