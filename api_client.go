// SidecarApi, §5.4's net/http client of api: enrollment, bind, refresh, the token exchange, and the
// sidecar routes §6-§20 add, on every leg, the page Worker's included. It holds the sidecar's jwt, its
// DPoP signer and its transport, and nothing else of the sidecar. api_routes_core.go holds §5's and
// §7's routes, and each later section adds its own in api_routes_<prefix>.go on sendJson and send.
//
// The transport is the leg's (api_transport_connect.go, api_transport_http.go), always behind
// absoluteUrlTransport, so no request reaches net/http's defaults, which on a connect leg dial
// unbound sockets that can follow a tunnel's default route back into this process and in the page
// Worker send a relative url to the page's own host.
//
// Credentials stay in this process (I-7): an error carries a route's method and path template, its
// status, structured code and retry hint, and never a url, a request or response body, or a token,
// and logs say no more. A redirect is never followed, since following one would repeat a bearer or a
// form holding the subject token to wherever the answer pointed. Every call sends one request and
// retries nothing, with one exception below: a proof's jti is single use, so a retry is a new call
// with a new proof, which the caller decides.
//
// A proof's iat is signed by the api's clock, not this device's (§7.4, QD-757): api holds iat within
// its window of its own clock, so a device whose clock is minutes off would be refused at every
// renewal and exchange. Each answer of api's own origins gives its clock in its Date header, and the
// client keeps the offset from this device's, as §9.6's socket registrar keeps the sockets
// service's; api_dpop.go signs iat at this device's time plus it. A request whose proof is refused
// while the refusal's own Date shows the offset it was signed by was off, as the first after a start
// or after the device's clock was set is, goes once more with a new proof on the newer offset, and
// never a third time. The refused proof spent no jti and reached no handler, so the second request
// is the first api acts on.
//
// SidecarApi is safe for concurrent use. A request reads the token, signer and transport once, when
// it starts, so one that SetByJwt races finishes on the token it began with, and its proof and its
// body name the same token.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// The call presents the client's jwt and none is installed. Nothing was sent.
	ErrSidecarApiNoToken = errors.New("sidecar api: no token")
	// The call carries a DPoP proof (§7.4) and no signer is installed. Nothing was sent: a strict_exp
	// refresh without a proof leaves the sidecar unenrolled, never proofless.
	ErrSidecarApiNoDpopSigner = errors.New("sidecar api: no dpop signer")
	// A request would carry an auth key's client-only bundle, or a key enrollment refuses (§7.8).
	// Nothing was sent.
	ErrSidecarApiBundle = errors.New("sidecar api: auth key refused before sending")
	// Arguments the route cannot take. Nothing was sent.
	ErrSidecarApiArgs = errors.New("sidecar api: invalid arguments")
	// An answer with an invalid shape or past the route's response byte limit.
	ErrSidecarApiReply = errors.New("sidecar api: malformed reply")
	// No transport is installed on this connect leg. Nothing was sent.
	errSidecarApiNoTransport = errors.New("sidecar api: no transport")
)

// The structured codes the core acts on. Each is a format value api answers with, in a refusal's
// code or a 200's error object.
const (
	// Refresh's answer after a Postgres restore lacks this sidecar's identity, binding or registration
	// (§5.6, §19.10): re-register and refresh again. It is not a refusal.
	SidecarApiCodeRestoreRequired = "restore_required"
	// A 401's code for a session the server ended, which §18.5 maps to session_ended.
	SidecarApiCodeSessionRevoked = "session_revoked"
	// A 401's code for a token api itself signed whose network was deleted with its account, which §18.5 maps to
	// network_deleted. api says it to nobody else.
	SidecarApiCodeNetworkDeleted = "network_deleted"
	// POST /sidecar/bind's 403 for a revoked sidecar.
	SidecarApiCodeSidecarRevoked = "sidecar_revoked"
	// POST /sidecar/bind's 400 for a bad signature, a malformed body, or a binding that names
	// another client or network than the token's.
	SidecarApiCodeBindingInvalid = "binding_invalid"
	// POST /sidecar/bind's 409 for a generation that is not the newest plus one under the same
	// identity key.
	SidecarApiCodeGenerationConflict = "generation_conflict"
	// POST /sidecar/bind's 409 for a client already bound with other bytes: a client binds once.
	SidecarApiCodeClientBound = "client_bound"
	// POST /sidecar/bind's 403 for the next generation on a client of another member than the one bound now
	// (identity_member.go), as ErrSidecarOtherMember.
	SidecarApiCodeOtherMember = "other_member"
	// POST /sidecar/bind's 409 for the first device of a network that was made a Team and isn't paid for yet: nothing is
	// set up, and trying again once the plan is bought works.
	SidecarApiCodeTeamUnpaid = "team_unpaid"
	// POST /oauth/token's 400 for a DPoP proof that did not verify (§7.4), whichever check failed.
	sidecarApiCodeInvalidDpopProof = "invalid_dpop_proof"
)

// Whether a set-up was refused because the network is a Team that isn't paid for yet.
func SidecarTeamUnpaid(err error) bool {
	var refusal *SidecarApiError
	return errors.As(err, &refusal) && refusal.Code == SidecarApiCodeTeamUnpaid
}

// The longest structured code read from an answer. A longer one is not a code.
const sidecarApiMaxCodeByteCount = 64

// A request api answered with a refusal. It carries what the caller acts on and never a url, a body
// or a token (I-7), so it may be logged and shown as it is.
type SidecarApiError struct {
	// The route as its method and path template, such as "GET /sidecar/identity/<sidecar_id>".
	Route string
	// The HTTP status. 200 also stands for any 2xx whose body held an error object, as refresh,
	// auth-client and remove-client answer a refusal.
	Status int
	// The structured code: the body's code, or an RFC 6749 error code, such as restore_required,
	// session_revoked, binding_invalid or invalid_grant. Empty when the answer held none, as a plain
	// text refusal holds none. Only lowercase letters, digits and _ are read as a code, so no text
	// of the server's reaches here.
	Code string
	// How long the server asked the caller to wait: the body's retry_after_ms, else Retry-After's
	// delay-seconds, or its HTTP-date less the api's clock, a date already past asking for no wait.
	// Zero: no hint. Past a uint32 is its largest.
	RetryAfterMs uint32
	// For a purchase past a limit, the most that can be bought now, in nano-USD: the body's max_nano_usd. Zero: none
	// was said.
	MaxNanoUsd int64
	// A refusal by a sidecar limit (§20.7): the body's QuotaRefusal, whatever the status, 402 and 429
	// alike, read whole only where its limit_key is a well formed key and each field its type (api_limits.go).
	// Nil for any other refusal. It holds numbers and a key, nothing of the server's text.
	QuotaRefusal *QuotaRefusal
	// remove-client's refusal storage_taken: the device that went on with the network's storage before. Nil for any other.
	SuccessorId *Id
	// When the answer was read, on the api's clock: a refusal's words say its times from then.
	ToldAt time.Time
}

// The local-store-moved disposition (§7.9). The reply does not identify a verified holder or
// authorize another origin.
func (self *SidecarApiError) localStoreMoved() bool {
	return self.Status == http.StatusConflict && self.Code == "local_store_moved"
}

// api's answer that a local store holds the network's log and api does not (§7.9; D-TEAM-36).
func (self *SidecarApiError) localStore() bool {
	return self.Status == http.StatusConflict && self.Code == "local_store"
}

// Whether err is a store's answer that the network's log takes no entry there: it went to another store, or, by api, is with
// a local one or still on its way here. It refuses no statement, which waits with its signer (§7.9's downgrade row).
func sidecarLogIsElsewhere(err error) bool {
	refused := &SidecarApiError{}
	return errors.As(err, &refused) && (refused.localStoreMoved() || refused.localStore())
}

// The route, status and code: nothing the server wrote but its code. A limit's refusal is the
// sentence a person reads of it (quota_refusal_text.go), since ur prints it as it is.
func (self *SidecarApiError) Error() string {
	if self.QuotaRefusal != nil {
		return self.quotaWords()
	}
	if self.Code == "" {
		return fmt.Sprintf("sidecar api %s refused: %d", self.Route, self.Status)
	}
	return fmt.Sprintf("sidecar api %s refused: %d %s", self.Route, self.Status, self.Code)
}

// The net/http client of api (§5.4). Construct with newSidecarApi.
type SidecarApi struct {
	settings *SidecarSettings
	log      Logger
	// this device's clock, which the api's is read against; set once, at construction
	now func() time.Time

	stateLock sync.Mutex
	// the api's clock less this device's, at the newest answer whose Date gave it; zero until one
	apiClockOffset time.Duration
	// The same Date measured at receipt, a lower bound for deadlines the sequencer caps against its own clock.
	apiClockLowerOffset time.Duration
	// The last accepted Date and its local receipt. Keep the monotonic reading for release age across clock changes.
	apiDate           time.Time
	apiDateReceivedAt time.Time
	// the authenticated jwt
	byJwt       string
	bearerEpoch uint64
	// the ClientKey's proof (§7.4), newDpopSigner's; nil until the core installs one, and then a call
	// that needs a proof is not sent
	dpopSigner func(method string, url string, ath string) (string, error)
	// absoluteUrlTransport over the leg's: a connect leg dials by its client strategy's
	// ConnectSettings().DialContext (connect/net_http.go:777, connect/net.go:232), egress-bound as
	// connect/net_http.go:3663-3668 requires; sidecar_http's is net/http's fetch
	transport http.RoundTripper
	// the sockets service token the /socket/* routes present, nil for none yet (api_routes_socket.go)
	socketsToken *sidecarApiServiceToken
	// api refused an entry with local_store: its log of the network takes none until it is handed back
	// (storage_log_handback.go)
	logStopped bool
}

// Whether api refused an entry since the log was last handed back.
func (self *SidecarApi) hostedLogStopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.logStopped
}

// Notes whether api's log of the network is stopped, which logStopped keeps.
func (self *SidecarApi) setHostedLogStopped(stopped bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logStopped = stopped
}

// Keeps that api's log takes no entry, where an append's error says so, and answers whether it did.
func (self *SidecarApi) noteHostedLogStopped(err error) bool {
	refused := &SidecarApiError{}
	if !errors.As(err, &refused) || !refused.localStore() {
		return false
	}
	self.setHostedLogStopped(true)
	return true
}

// A service token this api exchanged, and for whom: the sockets token its /socket/* routes keep
// (api_routes_socket.go), on the legs that call them.
type sidecarApiServiceToken struct {
	accessToken string
	// the client the exchange's subject token named, or that token itself when it names none readable
	subject   string
	keepUntil time.Time
}

// A client of api on settings, which must pass validate, so no route builds a url on an empty or
// relative service url. transport carries every request; nil is the leg's default, which on
// sidecar_http is fetch and on a connect leg refuses until the core installs its client strategy's
// with setTransport. Whatever transport is given goes behind absoluteUrlTransport. now is this
// device's clock, which the api's is read against, and which a test fixes; nil is real time.
func newSidecarApi(settings *SidecarSettings, transport http.RoundTripper, now func() time.Time) (*SidecarApi, error) {
	if err := settings.validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &SidecarApi{
		settings:  settings,
		log:       loggerOrDefault(settings.Log),
		now:       now,
		transport: wrapSidecarApiTransport(transport),
	}, nil
}

// transport behind absoluteUrlTransport, once, with nil as the leg's default.
func wrapSidecarApiTransport(transport http.RoundTripper) http.RoundTripper {
	if transport == nil {
		transport = defaultSidecarApiTransport()
	}
	if _, ok := transport.(*absoluteUrlTransport); ok {
		return transport
	}
	return &absoluteUrlTransport{transport: transport}
}

// Installs the token every later call presents. The token manager calls it only after persisting
// the token to the keychain (D-CORE-8), and calls in flight keep the token they started with. An
// empty token, a generation's end, removes it, and is no secret to report.
func (self *SidecarApi) SetByJwt(byJwt string) {
	if byJwt != "" {
		testHookSecret("by_client_jwt", []byte(byJwt))
	}
	testHookBarrier("api.set_by_jwt.before", "")
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.byJwt != byJwt {
			self.byJwt = byJwt
			self.bearerEpoch++
		}
	}()
	testHookBarrier("api.set_by_jwt.after", "")
}

// The installed token, for the token manager's schedule, which reads its claims. Never for a reply,
// a log or an environment (I-7).
func (self *SidecarApi) currentByJwt() string {
	token, _ := self.currentBearer()
	return token
}

// A client of api on the same settings and transport presenting byJwt, with no proof signer: an enrollment's calls
// for a client this sidecar does not keep yet, or one it is leaving.
func (self *SidecarApi) withByJwt(byJwt string) *SidecarApi {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &SidecarApi{
		settings:  self.settings,
		log:       self.log,
		now:       self.now,
		byJwt:     byJwt,
		transport: self.transport,
	}
}

// The token and its installation epoch. Live authenticated state can detect replacement without retaining a bearer.
func (self *SidecarApi) currentBearer() (string, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.byJwt, self.bearerEpoch
}

// Installs the ClientKey's proof signer, newDpopSigner's. nil removes it, after which no call that
// needs a proof is sent.
func (self *SidecarApi) setDpopSigner(dpopSigner func(method string, url string, ath string) (string, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dpopSigner = dpopSigner
}

// The api's clock less this device's, as the newest answer's Date gave it: what a DPoP proof's iat
// is signed by (newDpopSigner's apiClockOffset). Zero until an answer gives one, which is this
// device's clock alone.
func (self *SidecarApi) currentApiClockOffset() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.apiClockOffset
}

// Snapshot the last accepted Date together with its receipt, both zero before the first answer.
func (self *SidecarApi) lastApiTime() (time.Time, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.apiDate, self.apiDateReceivedAt
}

// The time now by the api's clock: the newest accepted Date and the time since its receipt, false before the first. A
// device whose clock is set after the receipt moves nothing here, since both of its readings carry Go's monotonic one.
// That one may stop while the device sleeps, so after a sleep, until the next answer, this is early and never late.
func (self *SidecarApi) serverTime() (time.Time, bool) {
	date, receivedAt := self.lastApiTime()
	if date.IsZero() {
		return time.Time{}, false
	}
	return date.Add(max(self.now().Sub(receivedAt), 0)), true
}

// The api's clock by this device's and the newest offset: what a Retry-After given as a date is
// read against.
func (self *SidecarApi) apiNow() time.Time {
	return self.now().Add(self.currentApiClockOffset())
}

// Dates statements using the sequencer's clock offset at receipt, or local time before the first sample.
func (self *SidecarApi) statementTime() time.Time {
	return self.now().Add(self.statementOffset())
}

// The sequencer's clock less this device's as statementTime adds it, zero before the first sample.
func (self *SidecarApi) statementOffset() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.apiClockLowerOffset
}

// Whether an answer of api's has given its clock, which statementOffset then goes by.
func (self *SidecarApi) clockRead() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.apiDateReceivedAt.IsZero()
}

// Whether requestUrl is on one of api's own origins, whose answers give api's clock. Another
// service's answer, such as sockets', gives its own, which the registrar keeps.
func (self *SidecarApi) isApiOrigin(requestUrl string) bool {
	return strings.HasPrefix(requestUrl, self.settings.ApiUrl+"/") || strings.HasPrefix(requestUrl, self.settings.AuthUrl+"/")
}

// Keeps the api's clock from an answer's Date, in place of what the answer before gave. sentAt and
// receivedAt are this device's clock around the round trip: api read its clock somewhere inside it,
// so the midpoint halves the error the round trip leaves, and an answer that took longer than
// ApiClockMaxRoundTrip leaves too much to keep. A Date is whole seconds, so the offset reads up to
// 1 s low, far inside §7.4's window. An answer with no Date, or one that is not an HTTP-date, as a
// page Worker's fetch hides it unless api exposes it, changes nothing.
func (self *SidecarApi) keepApiClock(response *http.Response, sentAt time.Time, receivedAt time.Time) {
	// by the wall clock, as the monotonic one leaves out a sleep that api's reading may lie on either side of
	roundTrip := receivedAt.Round(0).Sub(sentAt.Round(0))
	if roundTrip < 0 || self.settings.ApiClockMaxRoundTrip < roundTrip {
		return
	}
	apiTime, err := http.ParseTime(response.Header.Get("Date"))
	if err != nil {
		return
	}
	offset := apiTime.Sub(sentAt.Add(roundTrip / 2))
	testHookBarrier("api.clock_offset.before", "")
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.apiClockOffset = offset
		self.apiClockLowerOffset = apiTime.Sub(receivedAt)
		// Concurrent requests can reach this lock in the opposite order to receipt.
		if !apiTime.IsZero() && !receivedAt.IsZero() && !receivedAt.Before(self.apiDateReceivedAt) {
			self.apiDate, self.apiDateReceivedAt = apiTime, receivedAt
		}
	}()
	testHookBarrier("api.clock_offset.after", "")
}

// Whether apiErr is how api refuses a DPoP proof: the exchange's invalid_dpop_proof, or the
// strict_exp proof gate's 403, which is plain text and so holds no code. Neither says which check
// failed, so a refusal for iat is told from the others by the clock (send).
func isSidecarApiProofRefusal(apiErr *SidecarApiError) bool {
	return apiErr.Code == sidecarApiCodeInvalidDpopProof || apiErr.Status == http.StatusForbidden && apiErr.Code == ""
}

// The transport every call goes through, behind absoluteUrlTransport: what another client of a service, such as
// evs's (EvsClientArgs.Transport), dials with, so it binds to the same egress and never reaches net/http's default.
func (self *SidecarApi) Transport() http.RoundTripper {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.transport
}

// Replaces the transport, as a connect leg does with each client strategy's
// (newSidecarApiTransport), and drops the old one's idle connections. nil is the leg's default.
func (self *SidecarApi) setTransport(transport http.RoundTripper) {
	transport = wrapSidecarApiTransport(transport)
	var oldTransport http.RoundTripper
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		oldTransport = self.transport
		self.transport = transport
	}()
	if closer, ok := oldTransport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Says what it is and nothing it holds, so a %v of it cannot print the token.
func (self *SidecarApi) String() string {
	return "SidecarApi"
}

// As String, for %#v.
func (self *SidecarApi) GoString() string {
	return "SidecarApi"
}

// One request of a route.
type sidecarApiRequest struct {
	// The route's method and path template, for errors and logs: never the url.
	route string
	// A literal naming the route for testHookBarrier's key, such as "refresh".
	operation string
	method    string
	// The absolute url, built on a validated service url.
	url string
	// The body and its type. Empty for none.
	body        []byte
	contentType string
	// Builds the body from the jwt the call presents, in place of body, so a body that carries the
	// token, as the exchange's subject token does, carries the one its proof hashes.
	buildBody func(byJwt string) []byte
	// A signed x402 payment for the compute credits route alone. Never logged.
	paymentSignature string
	// Reads that payment's receipt on a bounded success.
	observePayment func(receipt string)
	// Presents the jwt as a bearer.
	bearer bool
	// Presents the caller's selected bearer, such as a service token or a client token checked against a generation.
	bearerOverride string
	// Rechecks a caller's selected scope just before the transport takes the request.
	beforeSend func() error
	// Carries a DPoP proof over the jwt (§7.4).
	dpop bool
	// Reads a refusal's whole body as the route's own, when set: the error it answers stands for the refusal, and nil
	// leaves it a *SidecarApiError. It reads only fields of known shape, never the body's text.
	refusal func(status int, body []byte) error
	// Reads a successful body to EOF under the existing reply limit. For routes whose HTTP refusals
	// use the status and headers, leave their body out of the error.
	readReply func(body io.Reader, limit int64) error
	// Observes a complete, bounded refusal before its fields are normalized into a SidecarApiError.
	observeRefusal func(status int, header http.Header, body []byte)
	// Optional byte limit for a successful response. Refusals use the usual API limit.
	responseMaxByteCount int64
}

// A transport that checks the caller's scope at the HTTP handoff.
type scopedSidecarApiTransport struct {
	transport http.RoundTripper
	admit     func() error
}

// Sends the request only after admission and closes the unsent body on refusal.
func (self scopedSidecarApiTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := self.admit(); err != nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, err
	}
	return self.transport.RoundTrip(request)
}

// An operation-scoped native API admission check receives the selected bearer.
type sidecarApiBeforeSendKey struct{}

// Sends request and returns the body of its 2xx answer. A refusal is a *SidecarApiError, and a
// failure before any answer is the transport's error, named by the route and without the url.
//
// One request, except where a proof was refused for its iat (§7.4, QD-757): a request carrying a
// proof, refused as api refuses a proof, is sent once more, with a new proof, where that proof's iat
// would lie at least ApiClockRetryShift from the refused one's. Either the refusal's Date moved the
// api's clock from the reading the proof was signed by, or the proof grew old on its way, as it does in
// a laptop that slept before api had it. A refusal that leaves iat nearer was not for iat, or cannot be
// mended by signing again, and stands; so does the second request's answer, whatever it is.
func (self *SidecarApi) send(ctx context.Context, request *sidecarApiRequest) ([]byte, error) {
	signedTime := self.apiNow()
	responseBody, err := self.sendOnce(ctx, request)
	if err == nil || !request.dpop {
		return responseBody, err
	}
	var apiErr *SidecarApiError
	if !errors.As(err, &apiErr) || !isSidecarApiProofRefusal(apiErr) {
		return nil, err
	}
	// by the wall clock, which iat is signed by: the monotonic clock stands still while a device sleeps
	shift := self.apiNow().Round(0).Sub(signedTime.Round(0)).Abs()
	if shift < self.settings.ApiClockRetryShift {
		return nil, err
	}
	if self.log.V(1).Enabled() {
		self.log.Infof("[api]%s: the proof was signed %s from the api's time now, signing once more\n", request.route, shift)
	}
	testHookBarrier("api.send.iat_retry", request.operation)
	return self.sendOnce(ctx, request)
}

// A request to the api that ended before any answer began, with the text of its cause (storeDidNotAnswer).
type sidecarApiUnanswered struct {
	error
}

// See sidecarApiUnanswered.
func (self sidecarApiUnanswered) Unwrap() error {
	return self.error
}

// Sends request, once: send's one request, or its second.
func (self *SidecarApi) sendOnce(ctx context.Context, request *sidecarApiRequest) ([]byte, error) {
	var byJwt string
	var dpopSigner func(method string, url string, ath string) (string, error)
	var transport http.RoundTripper
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		byJwt = self.byJwt
		dpopSigner = self.dpopSigner
		transport = self.transport
	}()

	if (request.bearer || request.dpop) && byJwt == "" {
		return nil, fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiNoToken)
	}
	proof := ""
	if request.dpop {
		if dpopSigner == nil {
			return nil, fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiNoDpopSigner)
		}
		var err error
		proof, err = dpopSigner(request.method, request.url, dpopAth(byJwt))
		if err != nil {
			return nil, fmt.Errorf("sidecar api %s: %w", request.route, err)
		}
	}

	requestBody := request.body
	if request.buildBody != nil {
		requestBody = request.buildBody(byJwt)
	}
	var body io.Reader
	if requestBody != nil {
		body = bytes.NewReader(requestBody)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, request.method, request.url, body)
	if err != nil {
		// its text would repeat the url
		return nil, fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiArgs)
	}
	httpRequest.Header.Set("Accept", "application/json")
	if request.paymentSignature != "" {
		httpRequest.Header.Set("Payment-Signature", request.paymentSignature)
	}
	if request.contentType != "" {
		httpRequest.Header.Set("Content-Type", request.contentType)
	}
	if request.bearerOverride != "" {
		httpRequest.Header.Set("Authorization", "Bearer "+request.bearerOverride)
	} else if request.bearer {
		httpRequest.Header.Set("Authorization", "Bearer "+byJwt)
	}
	if proof != "" {
		httpRequest.Header.Set("DPoP", proof)
	}

	if request.beforeSend != nil {
		transport = scopedSidecarApiTransport{transport: transport, admit: request.beforeSend}
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(redirect *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	testHookBarrier("api.send.before", request.operation)
	sentAt := self.now()
	if beforeSend, ok := ctx.Value(sidecarApiBeforeSendKey{}).(func(string) error); ok {
		if err := beforeSend(byJwt); err != nil {
			return nil, err
		}
	}
	response, err := client.Do(httpRequest)
	receivedAt := self.now()
	testHookBarrier("api.send.after", request.operation)
	if err != nil {
		// net/http's url.Error repeats the url, which may hold an id or a query (I-13)
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("sidecar api %s: %w", request.route, sidecarApiUnanswered{error: err})
	}
	defer response.Body.Close()
	if self.isApiOrigin(request.url) {
		self.keepApiClock(response, sentAt, receivedAt)
	}

	if request.readReply != nil {
		if self.log.V(2).Enabled() {
			self.log.Infof("[api]%s %d\n", request.route, response.StatusCode)
		}
		if response.StatusCode < 200 || 300 <= response.StatusCode {
			return nil, newSidecarApiError(request.route, response, nil, self.apiNow)
		}
		if err := request.readReply(response.Body, self.settings.ApiResponseByteCount); err != nil {
			if errors.Is(err, ErrBlobTooLarge) {
				return nil, fmt.Errorf("sidecar api %s: %w: past %d bytes", request.route, ErrSidecarApiReply, self.settings.ApiResponseByteCount)
			}
			return nil, fmt.Errorf("sidecar api %s: %w", request.route, err)
		}
		return nil, nil
	}

	succeeded := 200 <= response.StatusCode && response.StatusCode < 300
	responseMaxByteCount := self.settings.ApiResponseByteCount
	if succeeded && 0 < request.responseMaxByteCount {
		responseMaxByteCount = request.responseMaxByteCount
	}
	responseBody, tooLarge, err := readSidecarApiBody(response.Body, responseMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("sidecar api %s: %w", request.route, err)
	}
	if self.log.V(2).Enabled() {
		self.log.Infof("[api]%s %d\n", request.route, response.StatusCode)
	}
	if !succeeded {
		if request.observeRefusal != nil && !tooLarge {
			request.observeRefusal(response.StatusCode, response.Header, responseBody)
		}
		if request.refusal != nil && !tooLarge {
			if refusalErr := request.refusal(response.StatusCode, responseBody); refusalErr != nil {
				return nil, refusalErr
			}
		}
		return nil, newSidecarApiError(request.route, response, responseBody, self.apiNow)
	}
	if tooLarge {
		return nil, fmt.Errorf("sidecar api %s: %w: past %d bytes", request.route, ErrSidecarApiReply, responseMaxByteCount)
	}
	if request.observePayment != nil {
		request.observePayment(response.Header.Get("Payment-Response"))
	}
	return responseBody, nil
}

// Sends request with args as its JSON body, when not nil, and decodes the 2xx answer's JSON into
// result, when not nil.
func (self *SidecarApi) sendJson(ctx context.Context, request *sidecarApiRequest, args any, result any) error {
	if args != nil {
		body, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiArgs)
		}
		request.body = body
		request.contentType = "application/json"
	}
	responseBody, err := self.send(ctx, request)
	if err != nil {
		return err
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(responseBody, result); err != nil {
		return fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiReply)
	}
	return nil
}

// Up to byteCount bytes of body, and whether there was more, which it leaves unread.
func readSidecarApiBody(body io.Reader, byteCount int64) ([]byte, bool, error) {
	limit := byteCount
	if limit < math.MaxInt64 {
		// one more, to tell a body of exactly byteCount from a longer one
		limit += 1
	}
	responseBody, err := io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return nil, false, err
	}
	if byteCount < int64(len(responseBody)) {
		return responseBody[:byteCount], true, nil
	}
	return responseBody, false, nil
}

// Whether code is a structured code and not text: a lowercase letter, then lowercase letters, digits
// and _, as every code api and RFC 6749 define is.
func isSidecarApiCode(code string) bool {
	if code == "" || sidecarApiMaxCodeByteCount < len(code) || code[0] < 'a' || 'z' < code[0] {
		return false
	}
	for i := 1; i < len(code); i += 1 {
		c := code[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// The code raw holds when it is a JSON string that isSidecarApiCode takes, else empty.
func sidecarApiCodeOf(raw json.RawMessage) string {
	var code string
	if json.Unmarshal(raw, &code) == nil && isSidecarApiCode(code) {
		return code
	}
	return ""
}

// What a refusal's body may say, in the shapes api answers with: {"error": "<text>", "code":
// "<code>"}, {"error": {"code": "<code>", ...}}, RFC 6749's {"error": "<code>"}, and a QuotaRefusal's
// retry_after_ms (§20.7). Each field is raw, so one of an unexpected type drops only itself, never
// the others beside it.
type sidecarApiErrorBody struct {
	Code         json.RawMessage `json:"code"`
	Error        json.RawMessage `json:"error"`
	RetryAfterMs json.RawMessage `json:"retry_after_ms"`
	MaxNanoUsd   json.RawMessage `json:"max_nano_usd"`
}

// The refusal a non-2xx answer carries, read from its body and headers: a code only where one is
// well formed, and never the body's text. now is the api's clock as the caller reads it, read only
// for a Retry-After given as a date.
func newSidecarApiError(route string, response *http.Response, body []byte, now func() time.Time) *SidecarApiError {
	apiErr := &SidecarApiError{
		Route:  route,
		Status: response.StatusCode,
		ToldAt: now(),
	}
	errorBody := &sidecarApiErrorBody{}
	if json.Unmarshal(body, errorBody) == nil {
		apiErr.Code = sidecarApiCodeOf(errorBody.Code)
		if apiErr.Code == "" {
			apiErr.Code = sidecarApiCodeOf(errorBody.Error)
		}
		if apiErr.Code == "" {
			nested := &sidecarApiErrorBody{}
			if json.Unmarshal(errorBody.Error, nested) == nil {
				apiErr.Code = sidecarApiCodeOf(nested.Code)
			}
		}
		var retryAfterMs float64
		if json.Unmarshal(errorBody.RetryAfterMs, &retryAfterMs) == nil {
			apiErr.RetryAfterMs = clampRetryAfterMs(retryAfterMs)
		}
		var maxNanoUsd int64
		if json.Unmarshal(errorBody.MaxNanoUsd, &maxNanoUsd) == nil {
			apiErr.MaxNanoUsd = max(maxNanoUsd, 0)
		}
		apiErr.QuotaRefusal = decodeSidecarApiQuotaRefusal(body)
	}
	if apiErr.RetryAfterMs == 0 {
		// RFC 9110 §10.2.3: delay-seconds, which is digits alone, or an HTTP-date in any of its three
		// forms; anything else is no hint
		retryAfter := response.Header.Get("Retry-After")
		if retryAfter != "" && strings.Trim(retryAfter, "0123456789") == "" {
			// digits alone, so the one error is past a uint64, which answers the largest
			seconds, _ := strconv.ParseUint(retryAfter, 10, 64)
			apiErr.RetryAfterMs = clampRetryAfterMs(float64(seconds) * 1000)
		} else if retryTime, err := http.ParseTime(retryAfter); err == nil {
			apiErr.RetryAfterMs = clampRetryAfterMs(float64(retryTime.Sub(now()).Milliseconds()))
		}
	}
	return apiErr
}

// ms as a retry hint: negative and NaN are none, and past a uint32 is its largest.
func clampRetryAfterMs(ms float64) uint32 {
	if !(0 < ms) {
		return 0
	}
	if math.MaxUint32 < ms {
		return math.MaxUint32
	}
	return uint32(ms)
}

// The error object refresh, auth-client and remove-client put in a 200 to refuse.
type sidecarApiResultError struct {
	Message string `json:"message"`
	Code    string `json:"code"`
	// auth-client's limits (connect/api/bringyour.yml's AuthNetworkClientResult)
	ClientLimitExceeded bool `json:"client_limit_exceeded"`
	UpgradeRequired     bool `json:"upgrade_required"`
	// which of them, and how much of it is used; none from an older api
	LimitKey string `json:"limit_key"`
	Limit    int64  `json:"limit"`
	Used     int64  `json:"used"`
	// remove-client's, with storage_taken
	SuccessorId *Id `json:"successor_id"`
}

// The refusal a 200's error object makes, with its code, or auth-client's limit as one.
func (self *sidecarApiResultError) apiError(route string) *SidecarApiError {
	code := ""
	switch {
	case isSidecarApiCode(self.Code):
		code = self.Code
	case self.UpgradeRequired:
		code = "upgrade_required"
	case self.ClientLimitExceeded:
		code = "client_limit_exceeded"
	}
	apiErr := &SidecarApiError{
		Route:  route,
		Status: http.StatusOK,
		Code:   code,
	}
	if self.SuccessorId != nil && *self.SuccessorId != (Id{}) {
		apiErr.SuccessorId = self.SuccessorId
	}
	if isSidecarApiCode(self.LimitKey) {
		apiErr.QuotaRefusal = &QuotaRefusal{LimitKey: self.LimitKey, Limit: self.Limit, Used: self.Used, Upgrade: self.UpgradeRequired}
	}
	return apiErr
}
