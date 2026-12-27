//go:build !ios_extension

// A sidecar's client of its network's zone (DNS-M5-21; R-DNS-2, D-DNS-2, I-8; plan-DNS-sidecar-zone-read): the dns
// block's GET /dns/zone and POST /dns/records on dns.bringyour.com, by a service token of aud dns from the caller's
// ServiceToken, on every leg but the ios_extension legs, with no connect import, over SidecarApi's transport.
//
//   - Zone answers GET /dns/zone: the label, the alias, the version and the caller's view of the RRsets, cached
//     until a DNS_ZONE_CHANGED hint above its version or ResyncInterval since the fetch (§6.8's hourly resync,
//     dns_hint.go), and fed to DNS-M2-01's NetworkLabelTable where one is given: Sidecar.NetworkLabels gives it the
//     network's own, in the network's dns/ directory (§12.5's label row, read from GET /dns/zone from M5), and the
//     dns component a host adds attaches it and the hints on each client generation (dns_component.go). TLS-M5-18
//     and TLS-M6-05 read the label and host readiness here.
//   - SetRecord and DeleteRecord write one RRset under a standing grant. SetRecordEffect and DeleteRecordEffect are
//     §16.5's dns_set and dns_delete as SidecarEffects that Sidecar.Authorize runs (plan-MCP-effect-seam): with an
//     empty effect key a standing grant's write, else the decision the use spends, from the context, with its action
//     and Idempotency-Key: <effect_key>, so a retry after a lost answer reads the stored result. Lookup re-presents
//     a stored action under its key, so a restart reconciles a reserved use with no caller alive; the sidecar
//     registers it for both kinds (RegisterDnsEffectLookups). On a network that keeps its own storage the server keeps
//     no use (owner decision 816), so there a use presented again writes nothing: it is done where the zone holds what
//     it wrote and uncertain otherwise, since the record there now may be a later one.
//   - A refusal is a *DnsApiError, a limit's QuotaRefusal kept whole. Under a decision a refusal proves no effect
//     only at a use's first presentation (§16.6), which the gate judges; the effect says only that this request
//     wrote nothing (ErrSidecarEffectNotDone).
//
// A call's service token that could not be had is read by why (sidecarServiceTokenRefusalOf), nothing having reached
// dns, so a write goes on as a read does: a refusal for good, the exchange's invalid_grant or no enrolled client say,
// ends the call at once, and one that may change, no answer from api, its 429 or 5xx, a keychain still locked or no api
// yet, is asked again within ExchangeRetryCount and its request's RequestTimeout (sidecarRetryServiceToken).
//
// dns's 401 refuses nothing by itself: the block's guard answers it at the token, one that does not authenticate there
// (past its life by dns's clock, which may run ahead of this device's, or signed under a key dns no longer holds), or
// one whose subject a rev/ object voids, before any route reads or writes (dnsservice's authenticateServiceToken).
// So the call drops the token it presented through the keeper's ForgetServiceToken and goes once more at once, a write
// with its same body and Idempotency-Key, under a token minted after the answer, as the keeper's contract has a caller
// do and evs's and gkm's clients do on their 401 (owner decision 411). A 401 to that token ends the call, a refusal
// for good, and the new token is asked as the first was, read by why it could not be had.
//
// The token goes only into the request's Authorization header, never a url, an error or a log (I-7), and an error
// names the route and never a body. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Tunables of the client.
type DnsClientSettings struct {
	// One request's deadline, the token's exchange included. A call that goes once more after dns's 401 gives that
	// request, and its new token's exchange, a deadline of its own.
	RequestTimeout time.Duration
	// The most bytes an answer may hold: a zone of every RRset §12.7's caps allow, many times over.
	ReplyMaxByteCount int64
	// How long Zone serves its cached zone with no hint above it: §6.8's hourly resync.
	ResyncInterval time.Duration
	// The least time between two refetches hints ask for, so a burst of hints costs one fetch.
	HintRefetchMinInterval time.Duration
	// How long the hint loop waits after a fetch that failed before it fetches again, twice as long after each further
	// one and never past ResyncInterval: 1 minute. Non-positive waits the whole ResyncInterval.
	FailedRefetchInterval time.Duration
	// How many times one call asks for its service token again after a failure that may change, as
	// sidecarServiceTokenRefusalOf reads §7.8's answers: no answer from api, its 429 or 5xx, a keychain still locked,
	// no api yet. 3, as gkm's client asks (GkmSettings.ExchangeRetryCount). Each waits the exchange's retry_after,
	// else ExchangeRetryWait, all inside its request's RequestTimeout. A refusal for good, as invalid_grant or no
	// enrolled client, ends the call at once. Nothing reached dns, so a write goes again as a read does. Non-positive
	// asks once.
	ExchangeRetryCount int
	// The wait before asking again when the exchange named none: 1 s.
	ExchangeRetryWait time.Duration
	// The longest retry_after a call waits out before it ends with the exchange's answer: 10 s, a third of
	// RequestTimeout, so a call that waits one out keeps the time its request needs.
	ExchangeRetryMaxWait time.Duration
}

// §6.8's hourly resync, a request's 30 s and an answer's 4 MiB, and a token asked again 3 times 1 s apart.
func DefaultDnsClientSettings() *DnsClientSettings {
	return &DnsClientSettings{
		RequestTimeout:         30 * time.Second,
		ReplyMaxByteCount:      4 * 1024 * 1024,
		ResyncInterval:         time.Hour,
		HintRefetchMinInterval: time.Second,
		FailedRefetchInterval:  time.Minute,
		ExchangeRetryCount:     3,
		ExchangeRetryWait:      time.Second,
		ExchangeRetryMaxWait:   10 * time.Second,
	}
}

// A service token for an audience url with scopes, Sidecar.ServiceToken's shape: for an in-process caller only.
type DnsServiceTokenFunction func(ctx context.Context, resource string, scopes []string) (string, error)

// Drops the token a DnsServiceTokenFunction keeps for an audience url and scopes, so its next call mints a new one:
// Sidecar.ForgetServiceToken's shape.
type DnsForgetServiceTokenFunction func(resource string, scopes []string)

// An answer that does not hold the route's form. Never read as a refusal.
var ErrDnsClientReply = errors.New("dns client: reply invalid")

// A call that ended before its request was sent, for want of a service token: its own error's text and chain.
type dnsUnsentError struct {
	err error
}

// The token error's own text.
func (self *dnsUnsentError) Error() string {
	return self.err.Error()
}

// The token error, for errors.Is and errors.As.
func (self *dnsUnsentError) Unwrap() error {
	return self.err
}

// The network's dns/ directory and its file class (§5.9's <component>/): the label table's file (Sidecar.NetworkLabels)
// and the zone watch's (DnsWatchArgs.Store) sit there, and it is the dns component's own store (dns_component.go).
const dnsDirectoryName = "dns"

// What NewDnsClient takes.
type DnsClientArgs struct {
	// SidecarSettings.DnsUrl: absolute, no trailing slash.
	DnsUrl string
	// SidecarApi's transport.
	Transport http.RoundTripper
	// Sidecar.ServiceToken.
	ServiceToken DnsServiceTokenFunction
	// Sidecar.ForgetServiceToken: drops a token dns answered 401, so the call's one retry presents a token minted after
	// the answer (the file's comment). Nil for a token function that keeps no token, as one exchanging at each call
	// does, whose retry mints a new one anyway; beside one that keeps a token, nil retries with the token refused.
	ForgetServiceToken DnsForgetServiceTokenFunction
	// The network whose zone this is.
	NetworkId Id
	// nil takes the defaults.
	Settings *DnsClientSettings
	// nil is real time.
	Clock Clock
	// Receives content-free write outcomes on legs with a support log.
	SupportLog SupportLogWriter
}

// Installed by the native leg. The page leg uses the same write path with no support-log event.
var dnsRecordWriteSupport func(log SupportLogWriter, status int, answer []byte, err error)

// The client. See the file header.
type DnsClient struct {
	baseUrl      string
	transport    http.RoundTripper
	serviceToken DnsServiceTokenFunction
	// nil for a serviceToken that keeps no token
	forgetServiceToken DnsForgetServiceTokenFunction
	networkId          Id
	settings           *DnsClientSettings
	clock              Clock
	supportLog         SupportLogWriter

	// the held zone's version, which a caller may wait on
	version *MonitorValue[uint64]

	stateLock sync.Mutex
	zone      *DnsZone
	fetchTime time.Time
	// a hint above the cached version arrived, a resync notice, or a write of this client's that may have landed: the
	// next Zone fetches
	stale bool
	// the newest version a write of this client's answered, which a zone read may not have reached yet
	writtenVersion uint64
	// The system publish stops advertising stale names immediately, even before a resync changes the version.
	mailPolicyChanged chan struct{}
	// Moves each time the zone turns stale. A response crossing a move was perhaps read before the change behind it, so
	// it leaves the zone stale, and one crossing a resync or behind a removal notice cannot reactivate a custom policy.
	mailPolicyGeneration uint64
	mailPolicyMinVersion uint64
	// the label table each fetch feeds, and its root
	labels *NetworkLabelTable
	hints  *dnsHints
}

// A client of the dns block at args.DnsUrl for args.NetworkId's zone.
func NewDnsClient(args *DnsClientArgs) (*DnsClient, error) {
	switch {
	case args == nil:
		return nil, fmt.Errorf("%w: no dns client args", errInvalidSettings)
	case args.Transport == nil || args.ServiceToken == nil || args.NetworkId == (Id{}):
		return nil, fmt.Errorf("%w: a dns client needs its transport, service token and network", errInvalidSettings)
	}
	if err := checkServiceUrl("DnsUrl", args.DnsUrl, "http", "https"); err != nil {
		return nil, err
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultDnsClientSettings()
	}
	return &DnsClient{
		baseUrl:            args.DnsUrl,
		transport:          args.Transport,
		serviceToken:       args.ServiceToken,
		forgetServiceToken: args.ForgetServiceToken,
		networkId:          args.NetworkId,
		settings:           settings,
		clock:              clockOrReal(args.Clock),
		supportLog:         args.SupportLog,
		version:            NewMonitorValue[uint64](0),
	}, nil
}

// Feeds every zone fetched from now on to labels, DNS-M2-01's table, under the zone's root.
func (self *DnsClient) FeedLabels(labels *NetworkLabelTable) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.labels = labels
}

// The table each fetch feeds, nil for none (FeedLabels).
func (self *DnsClient) Labels() *NetworkLabelTable {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.labels
}

// Calls the block with the usual token retry and returns the reply body or error.
func (self *DnsClient) do(ctx context.Context, route string, method string, path string, body []byte, header http.Header) ([]byte, error) {
	answer, _, err := self.doWithStatus(ctx, route, method, path, body, header)
	return answer, err
}

// Also returns the final HTTP status for write diagnostics. The first 401 drops the token and retries once under
// a fresh token. The retry's reply and status stand, including a second 401 (see the file header).
func (self *DnsClient) doWithStatus(ctx context.Context, route string, method string, path string, body []byte, header http.Header) ([]byte, int, error) {
	answer, status, err := self.doOnce(ctx, route, method, path, body, header)
	var apiError *DnsApiError
	if err == nil || !errors.As(err, &apiError) || apiError.Status != http.StatusUnauthorized {
		return answer, status, err
	}
	// dns's guard refused the token before any route ran, which a new token may mend
	if self.forgetServiceToken != nil {
		self.forgetServiceToken(self.baseUrl, nil)
	}
	return self.doOnce(ctx, route, method, path, body, header)
}

// One request to the block, under its own RequestTimeout. A token that could not be had is read by why, asked again
// within the settings' bound where that may change, and sends nothing (see the file header); its error wraps the token
// keeper's.
func (self *DnsClient) doOnce(ctx context.Context, route string, method string, path string, body []byte, header http.Header) ([]byte, int, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.RequestTimeout, cancel)
	defer stop()
	retry := sidecarServiceTokenRetry{
		count:   self.settings.ExchangeRetryCount,
		wait:    self.settings.ExchangeRetryWait,
		maxWait: self.settings.ExchangeRetryMaxWait,
	}
	token, err := sidecarRetryServiceToken(callCtx, self.clock, retry, func(ctx context.Context) (string, error) {
		return self.serviceToken(ctx, self.baseUrl, nil)
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, &dnsUnsentError{err: ctx.Err()}
		}
		return nil, 0, &dnsUnsentError{err: fmt.Errorf("dns %s: no service token: %w", route, err)}
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(callCtx, method, self.baseUrl+path, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("dns %s: a request that does not build", route)
	}
	for name, values := range header {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("dns %s: %w", route, err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, self.settings.ReplyMaxByteCount+1))
	if err != nil || self.settings.ReplyMaxByteCount < int64(len(answer)) {
		return nil, response.StatusCode, fmt.Errorf("%w: %s: an answer cut short or past its bound", ErrDnsClientReply, route)
	}
	if response.StatusCode/100 == 2 {
		return answer, response.StatusCode, nil
	}
	retryAfter := time.Duration(0)
	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && 0 < seconds {
		retryAfter = time.Duration(seconds) * time.Second
	}
	return nil, response.StatusCode, ParseDnsApiError(response.StatusCode, answer, retryAfter)
}

// GET /dns/zone now, kept and fed to the label table.
func (self *DnsClient) fetchZone(ctx context.Context) (*DnsZone, error) {
	generation := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mailPolicyGeneration
	}()
	answer, err := self.do(ctx, "GET "+DnsZonePath, http.MethodGet, DnsZonePath, nil, nil)
	if err != nil {
		return nil, err
	}
	zone := &DnsZone{}
	if err := json.Unmarshal(answer, zone); err != nil || zone.NetworkId != self.networkId || zone.Label == "" || zone.Root == "" {
		return nil, fmt.Errorf("%w: GET %s", ErrDnsClientReply, DnsZonePath)
	}
	var labels *NetworkLabelTable
	policy := slices.ContainsFunc(zone.CustomHosts, func(host DnsCustomHost) bool { return host.MailPolicy != nil })
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if policy && (generation != self.mailPolicyGeneration || zone.Version < self.mailPolicyMinVersion) ||
			self.stale && self.zone != nil && zone.Version < self.zone.Version {
			zone = nil
			return
		}
		if policy && self.zone != nil && zone.Version >= self.zone.Version &&
			!zone.mailPolicyFollows(self.zone, self.clock.Now()) {
			self.stale = true
			self.mailPolicyGeneration++
			self.notifyMailPolicyWithLock()
			zone = nil
			return
		}
		// a fetch that lost a race to a newer one keeps the newer
		if self.zone == nil || self.zone.Version <= zone.Version {
			self.zone = zone
			self.fetchTime = self.clock.Now()
			// a write or a notice that came while this answer was on its way may be of a change the block had not
			// read: the next Zone asks again, or a client with no hints would show the old zone until the resync
			self.stale = generation != self.mailPolicyGeneration
			self.notifyMailPolicyWithLock()
			self.version.Set(zone.Version)
		} else {
			zone = self.zone
		}
		labels = self.labels
	}()
	if zone == nil {
		return nil, fmt.Errorf("%w: stale GET %s", ErrDnsClientReply, DnsZonePath)
	}
	if labels != nil {
		if err := labels.SetZoneLabel(zone); err != nil {
			return nil, err
		}
	}
	return cloneDnsZone(zone), nil
}

// The user's RRset of owner and recordType as the zone holds it now, and the zone's version with it, past the cache and
// whatever this sidecar may see of the zone. An error from a block that tells no single RRset.
func (self *DnsClient) namedRecordSet(ctx context.Context, owner string, recordType string) (*DnsZoneNamed, uint64, error) {
	query := url.Values{DnsZoneNameQuery: {owner}, DnsZoneTypeQuery: {recordType}}
	answer, err := self.do(ctx, "GET "+DnsZonePath, http.MethodGet, DnsZonePath+"?"+query.Encode(), nil, nil)
	if err != nil {
		return nil, 0, err
	}
	zone := &DnsZone{}
	if err := json.Unmarshal(answer, zone); err != nil || zone.NetworkId != self.networkId ||
		zone.Named == nil || zone.Named.Name != owner || zone.Named.Type != recordType {
		return nil, 0, fmt.Errorf("%w: GET %s", ErrDnsClientReply, DnsZonePath)
	}
	return zone.Named, zone.Version, nil
}

// End this snapshot's use by a listening mail receiver. The next reader subscribes to the next snapshot.
func (self *DnsClient) notifyMailPolicyWithLock() {
	if self.mailPolicyChanged != nil {
		close(self.mailPolicyChanged)
		self.mailPolicyChanged = nil
	}
}

// A copy that shares nothing with zone.
func cloneDnsZone(zone *DnsZone) *DnsZone {
	copied := *zone
	copied.RetiringAliases = slices.Clone(zone.RetiringAliases)
	copied.CustomHosts = slices.Clone(zone.CustomHosts)
	for index := range copied.CustomHosts {
		copied.CustomHosts[index].PendingInterfaces = slices.Clone(copied.CustomHosts[index].PendingInterfaces)
		if policy := copied.CustomHosts[index].MailPolicy; policy != nil {
			value := *policy
			value.Mx = slices.Clone(policy.Mx)
			copied.CustomHosts[index].MailPolicy = &value
		}
	}
	copied.RecordSets = make([]DnsZoneRecordSet, 0, len(zone.RecordSets))
	for _, recordSet := range zone.RecordSets {
		recordSet.Values = append([]string{}, recordSet.Values...)
		copied.RecordSets = append(copied.RecordSets, recordSet)
	}
	return &copied
}

// The zone as GET /dns/zone answers this sidecar: the cached one while no hint above its version came and less
// than ResyncInterval has passed since it was fetched, else a fetch now.
func (self *DnsClient) Zone(ctx context.Context) (*DnsZone, error) {
	cached := func() *DnsZone {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.zone == nil || self.stale || !self.clock.Now().Before(self.fetchTime.Add(self.settings.ResyncInterval)) {
			return nil
		}
		return cloneDnsZone(self.zone)
	}()
	if cached != nil {
		return cached, nil
	}
	return self.fetchZone(ctx)
}

// The version of the zone held, zero before any fetch.
func (self *DnsClient) Version() uint64 {
	return self.version.Value()
}

// The version of the zone held and a channel that closes when it changes, so a caller waits for a hint's refetch
// with no sleep.
func (self *DnsClient) WatchVersion() (uint64, chan struct{}) {
	return self.version.Get()
}

// Whether a write that ended in err may have changed the zone all the same, or found it changed: every one but a write
// that was never sent and one the block refused. An answer that was lost or is not the route's and a 5xx may each follow
// a commit, and a version conflict says that the zone has moved on.
func dnsWriteMayHaveLanded(err error) bool {
	var unsent *dnsUnsentError
	if errors.As(err, &unsent) {
		return false
	}
	var apiError *DnsApiError
	return !errors.As(err, &apiError) || apiError.Status == http.StatusConflict || 500 <= apiError.Status
}

// Has the zone read again after a write that changed it, or may have: by the next Zone, and by the hint loop at once. A
// write that raised no version brings no hint, and until the zone is read the receiver's custom mail policies rest.
func (self *DnsClient) wrote() {
	hints := func() *dnsHints {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stale = true
		self.mailPolicyGeneration++
		self.notifyMailPolicyWithLock()
		return self.hints
	}()
	if hints == nil {
		return
	}
	select {
	case hints.wake <- struct{}{}:
	default:
	}
}

// POST /dns/records with request, under the decision of approval with effectKey when one is set. Has the zone read again
// unless the write certainly changed nothing (wrote).
func (self *DnsClient) write(ctx context.Context, request *DnsRecordsRequest, effectKey []byte) (answer []byte, err error) {
	var status int
	if dnsRecordWriteSupport != nil && self.supportLog != nil {
		defer func() {
			dnsRecordWriteSupport(self.supportLog, status, answer, err)
		}()
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("dns POST %s: a body that does not marshal", DnsRecordsPath)
	}
	header := http.Header{}
	if len(effectKey) != 0 {
		header.Set(DnsIdempotencyKeyHeader, base64.RawURLEncoding.EncodeToString(effectKey))
	}
	answer, status, err = self.doWithStatus(ctx, "POST "+DnsRecordsPath, http.MethodPost, DnsRecordsPath, body, header)
	if err != nil {
		if dnsWriteMayHaveLanded(err) {
			self.wrote()
		}
		return nil, err
	}
	self.wrote()
	parsed := &DnsRecordsAnswer{}
	if err := json.Unmarshal(answer, parsed); err != nil {
		return nil, fmt.Errorf("%w: POST %s", ErrDnsClientReply, DnsRecordsPath)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.writtenVersion = max(self.writtenVersion, parsed.Version)
	}()
	return answer, nil
}

// Replaces one RRset under a standing grant: §12.8's write of one upsert, compare-and-swapped on expectVersion when
// it is set.
func (self *DnsClient) SetRecord(ctx context.Context, upsert *DnsRecordUpsert, expectVersion *uint64) (*DnsRecordsAnswer, error) {
	answer, err := self.write(ctx, &DnsRecordsRequest{ExpectVersion: expectVersion, Upserts: []DnsRecordUpsert{*upsert}}, nil)
	if err != nil {
		return nil, err
	}
	return parseDnsRecordsAnswer(answer)
}

// Removes one RRset under a standing grant, compare-and-swapped on expectVersion when it is set.
func (self *DnsClient) DeleteRecord(ctx context.Context, recordDelete *DnsRecordDelete, expectVersion *uint64) (*DnsRecordsAnswer, error) {
	answer, err := self.write(ctx, &DnsRecordsRequest{ExpectVersion: expectVersion, Deletes: []DnsRecordDelete{*recordDelete}}, nil)
	if err != nil {
		return nil, err
	}
	return parseDnsRecordsAnswer(answer)
}

// A write's answer, or ErrDnsClientReply for one that is not the route's.
func parseDnsRecordsAnswer(answer []byte) (*DnsRecordsAnswer, error) {
	parsed := &DnsRecordsAnswer{}
	if err := json.Unmarshal(answer, parsed); err != nil {
		return nil, fmt.Errorf("%w: POST %s", ErrDnsClientReply, DnsRecordsPath)
	}
	return parsed, nil
}

// The write a stored dns_set or dns_delete action names: one RRset with its one value, or one delete, as reading 12
// binds a decision to (§12.8).
func dnsRecordsRequestOfAction(canonical []byte) (*DnsRecordsRequest, error) {
	action, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	switch SidecarActionKind(action.Action.GetKind()) {
	case SidecarActionDnsSet:
		return &DnsRecordsRequest{Upserts: []DnsRecordUpsert{{
			Name:   action.Action.GetDnsName(),
			Type:   action.Action.GetDnsType(),
			Ttl:    action.Action.GetDnsTtl(),
			Values: []string{action.Action.GetDnsValue()},
		}}}, nil
	case SidecarActionDnsDelete:
		return &DnsRecordsRequest{Deletes: []DnsRecordDelete{{
			Name: action.Action.GetDnsName(),
			Type: action.Action.GetDnsType(),
		}}}, nil
	}
	return nil, fmt.Errorf("%w: a kind that is no dns write", ErrSidecarActionInvalid)
}

// The approval a use's write carries: the decisions its spend holds, the use's own action, and the template the
// decisions hash when that is not the action. False under a standing grant.
func dnsRecordsApprovalOf(ctx context.Context, canonical []byte) (*DnsRecordsApproval, bool) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return nil, false
	}
	approval := &DnsRecordsApproval{Decisions: spend.Decisions, Action: canonical, Again: spend.Retry}
	if !bytes.Equal(spend.Action, canonical) {
		approval.Template = spend.Action
	}
	return approval, true
}

// §16.5's dns_set or dns_delete as the SidecarEffect Sidecar.Authorize runs (plan-MCP-effect-seam).
type DnsRecordEffect struct {
	client *DnsClient
	// the use's CanonicalAction as stored
	canonical     []byte
	expectVersion *uint64

	stateLock sync.Mutex
	// the newest version of the zone read at which what the action leaves did not stand, 0 for none
	endedVersion uint64
}

// The effect of a dns_set or dns_delete whose action is canonical, as stored, compare-and-swapped on expectVersion
// when it is set.
func (self *DnsClient) RecordEffect(canonical []byte, expectVersion *uint64) *DnsRecordEffect {
	return &DnsRecordEffect{client: self, canonical: append([]byte{}, canonical...), expectVersion: expectVersion}
}

var _ SidecarEndedEffect = (*DnsRecordEffect)(nil)

// Whether what a done write left stands no more: a later write of the zone removed the RRset or gave it another value,
// or set one again where this one had deleted it. The same write asked for again is then a new act, which a person
// decides again, and never the outcome of the first, which would answer written with nothing there. A zone that does not
// answer, that is older than the write or whose block tells no single RRset says nothing.
//
// The gate asks this more than once within one call, of the same use again and of the older ones. An ended write stays
// ended, so what one read of the zone showed stands for every write before that version: a read that failed after it
// would else hand out the outcome of a write known to be gone.
func (self *DnsRecordEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	written, err := parseDnsRecordsAnswer(effectRef)
	if err != nil {
		return false
	}
	known := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return written.Version < self.endedVersion
	}()
	if known {
		return true
	}
	version, stands, err := self.stands(ctx)
	if err != nil || version <= written.Version || stands {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endedVersion = max(self.endedVersion, version)
	return true
}

// Whether the zone holds now what the action leaves, a set's one value or a delete's nothing, and the zone's version.
func (self *DnsRecordEffect) stands(ctx context.Context) (uint64, bool, error) {
	request, err := dnsRecordsRequestOfAction(self.canonical)
	if err != nil {
		return 0, false, err
	}
	if len(request.Deletes) == 1 {
		named, version, err := self.client.namedRecordSet(ctx, request.Deletes[0].Name, request.Deletes[0].Type)
		if err != nil {
			return 0, false, err
		}
		return version, len(named.Values) == 0, nil
	}
	upsert := request.Upserts[0]
	named, version, err := self.client.namedRecordSet(ctx, upsert.Name, upsert.Type)
	if err != nil {
		return 0, false, err
	}
	return version, len(named.Values) == 1 && dnsRecordValuesEqual(upsert.Type, named.Values[0], upsert.Values[0]), nil
}

// The write, idempotent per effectKey through the server's use row: under a standing grant, effectKey empty, the
// write alone; under a decision, the spend's decisions with the action and Idempotency-Key. A refusal wraps
// ErrSidecarEffectNotDone, since this request wrote nothing; a transport failure or a 503 leaves the use uncertain.
func (self *DnsRecordEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	request, err := dnsRecordsRequestOfAction(self.canonical)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	request.ExpectVersion = self.expectVersion
	if len(effectKey) != 0 {
		approval, ok := dnsRecordsApprovalOf(ctx, self.canonical)
		if !ok {
			return nil, fmt.Errorf("%w: a use's key with no spend", ErrSidecarEffectNotDone)
		}
		request.Approval = approval
	}
	answer, err := self.client.write(ctx, request, effectKey)
	if dnsUseNotKept(err) {
		return self.client.readUse(ctx, request)
	}
	if err != nil {
		var apiError *DnsApiError
		if errors.As(err, &apiError) && apiError.Status/100 == 4 {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, apiError)
		}
		return nil, err
	}
	return answer, nil
}

// Whether err is the server's answer that it keeps no use of the network's and wrote nothing.
func dnsUseNotKept(err error) bool {
	var apiError *DnsApiError
	return errors.As(err, &apiError) && apiError.Code == DnsApiCodeUseNotKept
}

// The answer of a use presented again that the server keeps no row of, writing nothing: the zone read now, where it
// holds what request writes. An error otherwise, since the record may have been written and changed after.
func (self *DnsClient) readUse(ctx context.Context, request *DnsRecordsRequest) ([]byte, error) {
	zone, err := self.fetchZone(ctx)
	if err != nil {
		return nil, err
	}
	if !dnsZoneHolds(zone, request) {
		return nil, errors.New("dns: the zone doesn't hold what the use writes, and whether it did is not known")
	}
	return json.Marshal(&DnsRecordsAnswer{Version: zone.Version})
}

// The record set of name and mnemonic in zone, any type's for "", nil for none.
func dnsZoneRecordSetOf(zone *DnsZone, name string, mnemonic string) *DnsZoneRecordSet {
	for index := range zone.RecordSets {
		recordSet := &zone.RecordSets[index]
		if CanonicalDnsRecordName(recordSet.Name) == CanonicalDnsRecordName(name) && (mnemonic == "" || recordSet.Type == mnemonic) {
			return recordSet
		}
	}
	return nil
}

// Whether zone shows each record set request replaces with its one value and none that it removes, compared as the
// zone's watch compares one.
func dnsZoneHolds(zone *DnsZone, request *DnsRecordsRequest) bool {
	for _, removal := range request.Deletes {
		if dnsZoneRecordSetOf(zone, removal.Name, removal.Type) != nil {
			return false
		}
	}
	for _, upsert := range request.Upserts {
		held := dnsZoneRecordSetOf(zone, upsert.Name, upsert.Type)
		if held == nil || len(held.Values) != 1 || upsert.Ttl != 0 && held.Ttl != upsert.Ttl {
			return false
		}
		recordType := dnsWatchTypeOf(upsert.Type)
		if canonicalDnsWatchValue(recordType, held.Values[0]) != canonicalDnsWatchValue(recordType, upsert.Values[0]) {
			return false
		}
	}
	return true
}

var _ SidecarEffectStanding = (*DnsRecordEffect)(nil)

// See SidecarEffectStanding: the zone still holds what the use wrote, or holds nothing where it removed. A zone at the
// very version the use's write answered does, and so does one the server shows behind it while no later write is this
// device's own. Past that version the record set is compared as the zone's watch compares one, and a removal's owner
// must be one the zone shows this device, since a name that is hidden reads as one that is gone.
func (self *DnsRecordEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	request, err := dnsRecordsRequestOfAction(self.canonical)
	if err != nil {
		return false, err
	}
	written, err := parseDnsRecordsAnswer(effectRef)
	if err != nil {
		return false, err
	}
	zone, err := self.client.Zone(ctx)
	if err != nil {
		return false, err
	}
	newest := func() uint64 {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		return max(self.client.writtenVersion, written.Version)
	}()
	switch {
	case zone.Version == written.Version:
		return true, nil
	case zone.Version < newest:
		if written.Version == newest {
			return true, nil
		}
		return false, fmt.Errorf("%w: GET %s is behind this device's own write", ErrDnsClientReply, DnsZonePath)
	}
	if !dnsZoneHolds(zone, request) {
		return false, nil
	}
	for _, removal := range request.Deletes {
		if dnsZoneRecordSetOf(zone, removal.Name, "") == nil {
			return false, fmt.Errorf("%w: GET %s shows nothing of the name", ErrDnsClientReply, DnsZonePath)
		}
	}
	return true, nil
}

// A kind's Lookup for dns_set and dns_delete: re-presents the stored action under its effect key with the spend on
// the context, which the server answers from the use's row once it committed, or, where it keeps no uses, not at all,
// so the zone is read (readUse). done with the answer as the effect's reference; anything else leaves the use
// uncertain, since only the gate knows a first presentation.
func (self *DnsClient) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	request, err := dnsRecordsRequestOfAction(canonical)
	if err != nil {
		return nil, err
	}
	if len(effectKey) == 0 {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	approval, ok := dnsRecordsApprovalOf(ctx, canonical)
	if !ok {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	approval.Again = true
	request.Approval = approval
	answer, err := self.write(ctx, request, effectKey)
	if dnsUseNotKept(err) {
		answer, err = self.readUse(ctx, request)
	}
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: answer}, nil
}

// Registers client's Lookup for dns_set and dns_delete on sidecar's gate; the answer removes both.
func RegisterDnsEffectLookups(sidecar *Sidecar, client *DnsClient) func() {
	removeSet := sidecar.RegisterEffectLookup(SidecarActionDnsSet, client.Lookup)
	removeDelete := sidecar.RegisterEffectLookup(SidecarActionDnsDelete, client.Lookup)
	return func() {
		removeSet()
		removeDelete()
	}
}

// The network's DnsClient, built once over the sidecar's settings, transport, ServiceToken and ForgetServiceToken,
// which drops a token dns answered 401 so the call's one retry presents a new one: nil with an error before the network
// is known or with no dns url. Its label table is NetworkLabels', and the dns component a host adds at its composition,
// as ur daemon and the sdk's local Sidecar do, attaches the table and the hint subscription on each client generation
// (NewDnsComponent). Building it registers its Lookup for dns_set and dns_delete on the sidecar's gate (§16.6's gate
// row), so whoever writes through it finds the Lookup there; the dns component builds it at its first generation, before
// a host reconciles what a restart cut off.
func (self *Sidecar) Dns() (*DnsClient, error) {
	self.dns.stateLock.Lock()
	defer self.dns.stateLock.Unlock()
	if client, ok := self.dns.client.(*DnsClient); ok {
		return client, nil
	}
	networkId := self.knownNetworkId()
	if networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	if self.sidecarApi == nil {
		return nil, errors.New("dns client: no api")
	}
	client, err := NewDnsClient(&DnsClientArgs{
		DnsUrl:             self.settings.DnsUrl,
		Transport:          self.sidecarApi.Transport(),
		ServiceToken:       self.ServiceToken,
		ForgetServiceToken: self.ForgetServiceToken,
		NetworkId:          *networkId,
		Clock:              self.settings.ClockOrReal(),
		SupportLog:         self.settings.SupportLog,
	})
	if err != nil {
		return nil, err
	}
	// for the client's life, which is the Sidecar's: from here on an approved dns_set or dns_delete is spent, which the
	// gate refuses while its kind has no Lookup, and one a restart cut off is read again by its key
	RegisterDnsEffectLookups(self, client)
	self.dns.client = client
	return client, nil
}

// A DnsClient is what the Sidecar holds as its own (sidecar_types.go's sidecarDns).
func (self *DnsClient) isSidecarDnsClient() {}

// The network's label table (DNS-M2-01; §12.5's label row) in its dns/ directory, the one its DnsClient feeds: opened
// at the first call and fed to the client, so every zone fetched from then on writes this network's row, and every
// later call answers the same table, or the one a host fed the client in its place (FeedLabels). Its rows outlive a
// restart, the retiring aliases among them that a writer's network: label read takes (acl_writer_subjects.go), each
// bounded by its tombstone time on the Sidecar's clock (dns_resolve.go). ErrSidecarStoreLocked before enrollment and
// while the keychain is locked; a call that fails opens nothing, and a later one tries again.
func (self *Sidecar) NetworkLabels() (*NetworkLabelTable, error) {
	client, err := self.Dns()
	if err != nil {
		return nil, err
	}
	self.dns.labelsLock.Lock()
	defer self.dns.labelsLock.Unlock()
	if labels := client.Labels(); labels != nil {
		return labels, nil
	}
	store, err := self.LocalStore().Directory(dnsDirectoryName, dnsDirectoryName)
	if err != nil {
		return nil, err
	}
	labels, err := OpenNetworkLabelTableWithSettings(store, nil, clockOrReal(self.clock))
	if err != nil {
		return nil, err
	}
	client.FeedLabels(labels)
	return labels, nil
}

// The network's row in its label table under the Sidecar's user root, the zero row while the table holds none or does not
// open, and for no Sidecar. It carries what api's label answer or an earlier zone gave: the names, and no record of the zone.
func (self *Sidecar) networkLabelTableRow() NetworkLabelRow {
	if self == nil || self.settings == nil {
		return NetworkLabelRow{}
	}
	root := canonicalNetworkLabelRoot(self.settings.UserRoot)
	networkId := self.knownNetworkId()
	if root == "" || networkId == nil {
		return NetworkLabelRow{}
	}
	labels, err := self.NetworkLabels()
	if err != nil {
		return NetworkLabelRow{}
	}
	for _, row := range labels.Networks() {
		if row.Root == root && row.NetworkId == *networkId {
			return row
		}
	}
	return NetworkLabelRow{}
}

// Attaches watch, whose last pass SidecarStatus reports as "zone watch degraded"; nil detaches it.
func (self *Sidecar) SetDnsWatch(watch *DnsWatch) {
	self.dns.stateLock.Lock()
	defer self.dns.stateLock.Unlock()
	if watch == nil {
		self.dns.watch = nil
		return
	}
	self.dns.watch = watch
}
