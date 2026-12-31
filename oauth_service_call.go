//go:build !ios_extension && !sidecar_http

// One service_call (DESIGN-COMPUTE §25.8, §25.9, §25.10; R-CONN-5, R-CONN-7, D-CONN-5, D-CONN-6, IC-20, I-7; CONN-M13-08):
// its arguments read strictly, the call judged whole before anything leaves, and one request sent exactly as judged:
//
//	arguments  §25.9's schema and nothing else: a connection's label, one of six methods, a path of at most
//	           CallPathMaxByteCount, a query of strings the daemon encodes (at most CallQueryMaxByteCount), and a body, a
//	           JSON value the daemon serializes again, with none for GET and HEAD; a null body is none. The serialized
//	           text is what the rules' checks read, field 3 hashes, the card shows and the request carries
//	policy     the network's connect key: read, on, its generic on, the connection's service among its services (a
//	           person's own under custom); and the connection's own generic switch
//	host       the definition's default API host for a path that starts with /, or https://<host>/<path> for another of
//	           the hosts both the record and the definition as it reads now list (ServiceDefinition.Narrow); no port, no
//	           userinfo
//	path       canonical (ServiceCanonicalPath), matched and sent as that one form
//	rules      ServiceDefinition.Classify: refused; typed, for every method, use_tool naming the tools the network has on
//	           and refused where it has them all off (calendar.enabled); a batch endpoint refused whatever the rules say;
//	           a ruled call's feature refused where the network has its typed tools all off, and on for this device's
//	           platform, else feature_missing
//	request    Authorization: Bearer, User-Agent, Accept, and Content-Type: application/json with a body, set by the
//	           daemon alone, through the connection's own egress session listing the one host; no redirect followed, one
//	           request, within CallTimeout on the device's clock, the answer's body at most ResponseMaxByteCount
//	401        the token dropped and refreshed once (§25.7), and the same request sent once more, since a request a 401
//	           answers was not applied (RFC 9110 section 15.5.2); a second 401, for the token minted for this call,
//	           rejects the connection. A kind-26 effect sends nothing a second time (oauth_action.go)
//
// Safe for concurrent use: nothing here keeps state but the rates (oauth_component.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// A request's names: identifiers.
const (
	serviceCallContentType = "application/json"
	// JSON first, any text after, and whatever else an API answers last, which the result then refuses
	serviceCallAccept = "application/json, text/*;q=0.8, */*;q=0.1"
	// The scheme a path may be written with, before its host.
	serviceCallScheme = "https://"
	// OData's and Graph's batch endpoint, and Google's and others', as a path's segment.
	serviceBatchODataSegment = "$batch"
	serviceBatchSegment      = "batch"
)

// Arguments that do not hold to a tool's schema; the text names none of them.
var ErrServiceToolArgs = errors.New("service: the arguments do not hold to the tool's schema")

// service_call's arguments as the model writes them.
type serviceCallJson struct {
	Connection string             `json:"connection"`
	Method     string             `json:"method"`
	Path       string             `json:"path"`
	Query      map[string]*string `json:"query"`
	Body       json.RawMessage    `json:"body"`
}

// service_call's arguments as they read: the query encoded and the body serialized by the daemon.
type serviceCallArguments struct {
	// Only the ephemeral invocation has an input host and run.
	env   *ServiceToolEnv
	input *HumanInput
	human bool
	// the run's private values once the call was given one, by which its answer is looked at again
	given *humanValues
	// the body a private input filled before the call's approval was spent, until the request takes it
	asked *serviceAskedBody
	// what was taken for this call of the device's limits and the rates, once it was admitted
	taken      *DeviceCall
	connection string
	method     string
	path       string
	query      string
	body       string
	hasBody    bool
	// the tag of the answer that the device holds to the same read, for a git host alone (oauth_service_held.go): the host
	// then answers 304 where that one still stands. Empty for every other call.
	heldTag string
}

// What service_call takes, for a call that isn't that.
const serviceCallTakes = "service_call takes connection, method, path and, where the request has them, query and body"

// The arguments of raw, strictly: ErrServiceToolArgs for what does not hold to §25.9's schema, too_large past the
// query's or the body's bound.
func serviceCallArgumentsOf(raw []byte, settings *OauthSettings) (*serviceCallArguments, error) {
	if err := CheckHumanInput("service_call", raw); err != nil {
		return nil, refusalSaying(ErrServiceToolArgs, "a stand-in for what the person types goes in body alone, as it was given to you")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	read := &serviceCallJson{}
	if err := decoder.Decode(read); err != nil {
		return nil, refusalSaying(ErrServiceToolArgs, serviceCallTakes)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, refusalSaying(ErrServiceToolArgs, serviceCallTakes)
	}
	switch {
	case read.Connection == "":
		return nil, refusalOfMember(ErrServiceToolArgs, "connection", "a connection's label, as connections_list wrote it")
	case !slices.Contains(serviceCallMethods, read.Method):
		return nil, refusalOfMember(ErrServiceToolArgs, "method", harnessReadbackNames(serviceCallMethods))
	case read.Path == "" || settings.CallPathMaxByteCount < len(read.Path):
		return nil, refusalOfMember(ErrServiceToolArgs, "path", fmt.Sprintf("the path of a request, 1 to %d bytes", settings.CallPathMaxByteCount))
	}
	arguments := &serviceCallArguments{connection: read.Connection, method: read.Method, path: read.Path}
	query := url.Values{}
	for name, value := range read.Query {
		if value == nil {
			return nil, refusalOfMember(ErrServiceToolArgs, "query", "names with text, none of them null")
		}
		query.Set(name, *value)
	}
	arguments.query = query.Encode()
	if settings.CallQueryMaxByteCount < len(arguments.query) {
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a query past %d bytes", settings.CallQueryMaxByteCount)
	}
	if body := bytes.TrimSpace(read.Body); 0 < len(body) && !bytes.Equal(body, []byte("null")) {
		if read.Method == http.MethodGet || read.Method == http.MethodHead {
			return nil, refusalSaying(ErrServiceToolArgs, "a GET or a HEAD takes no body: give what it asks for in query")
		}
		serialized, err := serviceJsonSerialize(body)
		if err != nil {
			return nil, refusalOfMember(ErrServiceToolArgs, "body", "one JSON value, no name in an object twice")
		}
		if settings.RequestBodyMaxByteCount < len(serialized) {
			return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a request body past %d bytes", settings.RequestBodyMaxByteCount)
		}
		arguments.body, arguments.hasBody = serialized, true
		arguments.human = strings.ContainsAny(serialized, humanOpen+humanClose)
	}
	return arguments, nil
}

// raw's JSON value as the daemon sends it: compact, each object's members in name order and each once, numbers as
// written, and no escape a string does not need, so what a check, a card and a hash read is what the API reads.
func serviceJsonSerialize(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", err
	}
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buffer.String(), "\n"), nil
}

// One service_call as the daemon judged it: exactly what the rules matched, the card shows, field 3 hashes and the
// request carries. Comparable, so a call judged again is the call judged before or it is another.
type ServiceCall struct {
	// The connection: its repo, label, service and account.
	RepoId  Id
	Label   string
	Service string
	Account string
	Method  string
	// The API host, lowercase DNS labels, as a definition lists it (punycode for an internationalized one).
	Host string
	// The canonical path.
	Path string
	// The query as encoded, empty for none.
	Query string
	// The body as serialized.
	Body    string
	HasBody bool
	// read, write or send.
	Class ServiceRuleClass
	// The feature a ruled call needs; empty for a call no rule classes.
	Feature string
	// Whether a rule named the call: false where §25.4's defaults classed it.
	Ruled bool
	// A person's own definition's.
	OwnDefinition bool
}

// The URL the request names: its escaped path is Path byte for byte.
func (self *ServiceCall) Url() (*url.URL, error) {
	target, err := ServiceRequestUrl(self.Host, self.Path, nil)
	if err != nil {
		return nil, err
	}
	target.RawQuery = self.Query
	return target, nil
}

// What the call would send, as text a check reads: the method and host, the path and the query as sent and decoded,
// each query member on its own line, and the body.
func (self *ServiceCall) leaving() string {
	var text strings.Builder
	text.WriteString(self.Method + " " + self.Host + "\n" + self.Path + "\n" + self.Query + "\n")
	if decoded, err := url.PathUnescape(self.Path); err == nil && decoded != self.Path {
		text.WriteString(decoded + "\n")
	}
	if query, err := url.ParseQuery(self.Query); err == nil {
		names := []string{}
		for name := range query {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			for _, value := range query[name] {
				text.WriteString(name + "=" + value + "\n")
			}
		}
	}
	text.WriteString(self.Body)
	return text.String()
}

// The host and canonical path a call's path names within narrowed's reach: a path from / on the default API host, or
// https://<host>/<path> on one of the API hosts; host_refused, or invalid_path.
func serviceCallTarget(path string, narrowed *ServiceNarrowed) (string, string, error) {
	host := narrowed.DefaultApiHost
	if rest, found := strings.CutPrefix(path, serviceCallScheme); found {
		named, remainder, hasPath := strings.Cut(rest, "/")
		if !hasPath {
			return "", "", serviceRefusal(ServiceCodeInvalidPath, nil, "a host with no path")
		}
		host, path = strings.ToLower(named), "/"+remainder
	}
	if host == "" || !slices.Contains(narrowed.ApiHosts, host) {
		return "", "", serviceRefusal(ServiceCodeHostRefused, nil, "the connection and its service do not both list it")
	}
	canonical, err := ServiceCanonicalPath(path)
	if err != nil {
		return "", "", err
	}
	return host, canonical, nil
}

// Whether a canonical path is a batch endpoint's, whatever a definition's rules say (§25.9): a $batch segment anywhere,
// or batch as its first segment or its last, in any case.
func serviceBatchPath(canonicalPath string) bool {
	segments := strings.Split(strings.ToLower(canonicalPath[1:]), "/")
	return slices.Contains(segments, serviceBatchODataSegment) || segments[0] == serviceBatchSegment ||
		segments[len(segments)-1] == serviceBatchSegment
}

// The typed tools of tools the network has on: the calendar's under calendar.enabled (§16.4), any other name as it is.
func serviceTypedToolsOn(view *ComputePolicyView, tools []string) []string {
	on := []string{}
	for _, tool := range tools {
		switch tool {
		case CalendarToolList, CalendarToolAdd, CalendarToolUpdate, CalendarToolDelete:
			if !view.Calendar().Enabled {
				continue
			}
		}
		on = append(on, tool)
	}
	return on
}

// Whether a device of platform may tell a feature of connection on or off now: it holds a token of its platform's, or
// is an Android phone under a per-platform definition, which keeps none. Any other device's connect_on_device is the
// answer, before its features are asked.
func serviceFeaturesRead(connection *Connection, definition *ServiceDefinition, platform DeviceSealPlatform) bool {
	return connection.TokenFor(platform) != nil ||
		(platform == DeviceSealPlatformAndroid && definition.Binding == ServiceBindingPerPlatform)
}

// The features definition names that are off for a device of platform: what would grant a scope the connection lacks.
func serviceFeaturesOff(connection *Connection, definition *ServiceDefinition, platform DeviceSealPlatform) []string {
	off := []string{}
	for _, feature := range definition.Features {
		if !connection.FeatureOnFor(definition, feature.Name, platform) {
			off = append(off, feature.Name)
		}
	}
	return off
}

// A call judged: the connection and definition it reaches as they read, and the call.
type serviceJudgment struct {
	store      *ConnectionStore
	entry      *ConnectionEntry
	definition *ServiceDefinition
	platform   DeviceSealPlatform
	view       *ComputePolicyView
	call       *ServiceCall
}

// The network's policy as the newest head has it. Every statement moves the head a moment before its policy is installed
// here, another program's new repo among them, and that moment is no answer about a call: this waits it out, within
// ConnectionReadMovedTimeout. A device that has no policy, or no head, is refused at once.
func (self *ServiceComponent) settledPolicy(ctx context.Context) (*ComputePolicyView, error) {
	end := self.clock.Now().Add(self.settings.ConnectionReadMovedTimeout)
	for settled := self.policyInstalling == nil; ; {
		view, err := self.policy()
		if !errors.Is(err, ErrComputePolicyUnread) || settled || !self.clock.Now().Before(end) {
			return view, err
		}
		if !self.policyInstalling() {
			// installed since the read, or refused for another reason: one more read tells
			settled = true
			continue
		}
		select {
		case <-self.clock.After(self.settings.ConnectionReadMovedInterval):
		case <-ctx.Done():
			return view, err
		}
	}
}

// The network's policy for service_call, refused while it is unread, off, or its generic is.
func (self *ServiceComponent) connectPolicy(ctx context.Context, generic bool) (*ComputePolicyView, *ComputeConnectPolicy, error) {
	view, err := self.settledPolicy(ctx)
	if err != nil || view == nil {
		return nil, nil, serviceRefusal(ServiceCodeRefused, err, "the network's compute policy is not read on this device yet")
	}
	connect := view.Connect()
	if !connect.Enabled {
		return nil, nil, serviceRefusal(ServiceCodeRefused, nil, "the network's policy turns connected services off")
	}
	if generic && !connect.Generic {
		return nil, nil, serviceRefusal(ServiceCodeRefused, nil, "the network's policy turns service_call off")
	}
	return view, connect, nil
}

// The connection of entries labeled label, the newest connected where two share it, none removed; nil for none.
func serviceConnectionByLabel(entries []*ConnectionEntry, label string) *ConnectionEntry {
	for _, entry := range entries {
		if entry.Connection.Label == label && entry.Connection.State != ConnectionStateRemoved {
			return entry
		}
	}
	return nil
}

// The call arguments make, judged by everything that is read now (see the file header), sending and marking nothing.
func (self *ServiceComponent) judge(ctx context.Context, arguments *serviceCallArguments) (*serviceJudgment, error) {
	view, connect, err := self.connectPolicy(ctx, true)
	if err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	me, _, err := store.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	entry := serviceConnectionByLabel(entries, arguments.connection)
	if entry == nil {
		return nil, serviceRefusal(ServiceCodeNoConnection, nil, "no connection has that label")
	}
	judgment := &serviceJudgment{store: store, entry: entry, platform: me.Platform, view: view}
	if err := connectionUsable(entry.Connection); err != nil {
		// one given up over this device's own refresh, which spent nothing, is the call's token to put back
		client, clientErr := self.client()
		if clientErr != nil || client.unspentAttempt(store, entry, me) == nil {
			return judgment, err
		}
	}
	judgment.definition, err = store.Definition(entry.Connection)
	if err != nil {
		return judgment, err
	}
	judgment.call, err = serviceJudge(view, connect, entry, judgment.definition, me.Platform, arguments)
	return judgment, err
}

// Whether raw asks for a read, sending and marking nothing. A call that cannot be judged now reads only by its method,
// and Execute refuses it.
func (self *ServiceComponent) reads(ctx context.Context, raw []byte) bool {
	arguments, err := serviceCallArgumentsOf(raw, self.settings)
	if err != nil {
		return true
	}
	judgment, err := self.judge(ctx, arguments)
	if err != nil {
		return arguments.method == http.MethodGet || arguments.method == http.MethodHead
	}
	return judgment.call.Class == ServiceRuleRead
}

// The call arguments make of entry's connection under definition as a device of platform reads them, judged by the
// policy, the connection's switch, the hosts, the path and the rules.
func serviceJudge(view *ComputePolicyView, connect *ComputeConnectPolicy, entry *ConnectionEntry, definition *ServiceDefinition, platform DeviceSealPlatform, arguments *serviceCallArguments) (*ServiceCall, error) {
	connection := entry.Connection
	if definition.Own() {
		if !connect.Custom {
			return nil, serviceRefusal(ServiceCodeRefused, nil, "the network does not let its members use their own services")
		}
	} else if !view.AllowsService(definition.Id) {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the network's policy does not allow this service")
	}
	if !connection.Generic {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the person keeps service_call off this connection")
	}
	host, path, err := serviceCallTarget(arguments.path, definition.Narrow(connection.ApiHosts, connection.FeatureNames()))
	if err != nil {
		return nil, err
	}
	classification, err := definition.Classify(arguments.method, path)
	if err != nil {
		return nil, err
	}
	switch {
	case classification.Class == ServiceRuleRefused:
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the service's rules refuse this path")
	case serviceBatchPath(path):
		return nil, serviceRefusal(ServiceCodeRefused, nil, "a batch endpoint, which carries calls no rule could judge")
	case classification.Class == ServiceRuleTyped:
		tools := serviceTypedToolsOn(view, classification.Tools)
		if len(tools) == 0 {
			return nil, serviceRefusal(ServiceCodeRefused, nil, "the network has turned off the typed tools that own this path")
		}
		return nil, &ServiceError{Code: ServiceCodeUseTool, Message: "a typed tool owns this path", Tools: tools}
	}
	if feature := definition.Feature(classification.Feature); feature != nil && 0 < len(feature.Tools) && len(serviceTypedToolsOn(view, feature.Tools)) == 0 {
		// a feature whose typed tools the network has off takes its paths with it (§25.9's Policy row)
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the network has turned off the typed tools of the feature that owns this path")
	}
	if classification.Feature != "" && serviceFeaturesRead(connection, definition, platform) &&
		!connection.FeatureOnFor(definition, classification.Feature, platform) {
		return nil, &ServiceToolError{Code: ServiceCodeFeatureMissing, Features: []string{classification.Feature}, Label: connection.Label,
			cause: serviceRefusal(ServiceCodeFeatureMissing, nil, "a feature that is off")}
	}
	call := &ServiceCall{
		RepoId:        entry.RepoId,
		Label:         connection.Label,
		Service:       definition.Id,
		Method:        arguments.method,
		Host:          host,
		Path:          path,
		Query:         arguments.query,
		Body:          arguments.body,
		HasBody:       arguments.hasBody,
		Class:         classification.Class,
		Feature:       classification.Feature,
		Ruled:         classification.Ruled,
		OwnDefinition: definition.Own(),
	}
	if connection.Account != nil {
		call.Account = connection.Account.Name
	}
	return call, nil
}

// A token for the judged call, and the call judged again by the connection and definition it was minted under, which
// must be the same call; the caller clears the access.
func (self *ServiceComponent) token(ctx context.Context, judgment *serviceJudgment, arguments *serviceCallArguments, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) (*ConnectionAccess, error) {
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	access, err := client.Token(ctx, &ConnectionTokenArgs{RepoId: judgment.entry.RepoId, Ask: ask})
	if err != nil {
		return nil, err
	}
	if err := self.sameCall(ctx, judgment, access, arguments); err != nil {
		access.Clear()
		return nil, err
	}
	return access, nil
}

// Holds the call judged before to the connection and definition of access, judged again: the same call, under the same
// model rule, disclosure and mask, so what the run was marked for and the answer is masked by are what the call reads.
func (self *ServiceComponent) sameCall(ctx context.Context, judgment *serviceJudgment, access *ConnectionAccess, arguments *serviceCallArguments) error {
	view, connect, err := self.connectPolicy(ctx, true)
	if err != nil {
		return err
	}
	entry := &ConnectionEntry{RepoId: access.RepoId, Connection: access.Connection}
	call, err := serviceJudge(view, connect, entry, access.Definition, judgment.platform, arguments)
	if err != nil {
		return err
	}
	if *call != *judgment.call || access.Definition.ModelRule != judgment.definition.ModelRule ||
		access.Definition.Disclosure != judgment.definition.Disclosure || !slices.Equal(access.Definition.Mask, judgment.definition.Mask) {
		return serviceRefusal(ServiceCodeRefused, nil, "the connection or its service changed while the call was prepared: call again")
	}
	return nil
}

// Admits a call about to be sent: it waits its turn on this device, and is then held to the caps and rates by the run
// as it reads after the wait, counting in each. The answer carries the turn and the counts through the call, whose
// end gives them back where a limit of the device's refused it.
func (self *ServiceComponent) admit(ctx context.Context, env *ServiceToolEnv, call *ServiceCall) (*DeviceCall, error) {
	device := newDeviceCall(&DeviceCallArgs{AgentId: env.AgentId, RunId: env.RunId, Timeout: self.settings.CallTimeout,
		Settings: self.settings.DeviceLimit, Clock: self.clock})
	place, err := self.rates.device.Take(ctx, device)
	if err != nil {
		return nil, err
	}
	device.took(place.GiveBack)
	uncount, err := self.hold(env, call, true)
	if err != nil {
		device.giveBack()
		return nil, err
	}
	device.took(uncount)
	return device, nil
}

// Admits the call arguments make, which is about to be sent, and notes on them what was taken for it: a call that waits
// for the person's private input gives it back, and counts once, when it is made again with their answer (§25.8, §37.15).
func (self *ServiceComponent) admitSend(ctx context.Context, env *ServiceToolEnv, call *ServiceCall, arguments *serviceCallArguments) (*DeviceCall, error) {
	device, err := self.admit(ctx, env, call)
	arguments.taken = device
	return device, err
}

// Holds a call to §25.8's caps and rates, and a tainted run's read to §25.10's check of what it would send, by the run
// as it reads now, counting it in each rate where count is set; the answer takes the count back.
func (self *ServiceComponent) hold(env *ServiceToolEnv, call *ServiceCall, count bool) (func(), error) {
	tainted := env.Tainted()
	reads := call.Class == ServiceRuleRead
	if (tainted || (env.CountsTainted && !reads)) && self.settings.TaintedRequestBodyMaxByteCount < len(call.Body) {
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a request body past %d bytes in a run that has read untrusted content",
			self.settings.TaintedRequestBodyMaxByteCount)
	}
	if tainted && reads {
		// with no matcher the credentials cannot be checked, which holds the rule
		var matcher SafetySecretMatcher
		if secrets, err := self.secrets(); err == nil && secrets != nil {
			matcher = secrets
		}
		if SafetySecretHolds(call.leaving(), matcher) {
			return nil, serviceRefusal(ServiceCodeSecretInRequest, nil, "a tainted run's read that holds what looks like a secret")
		}
	}
	return self.rates.take(env.AgentId, env.Allowance.of(env.RunId), tainted && reads, count)
}

// A context bounded by the device clock, whether the deadline has arrived,
// and the end that releases its timer.
func serviceCallContext(ctx context.Context, timeout time.Duration, clock Clock) (context.Context, func() bool, func()) {
	callCtx, cancel := context.WithCancel(ctx)
	deadline := clock.Now().Add(timeout)
	fired := make(chan struct{})
	stop := ClockAfterFuncAt(clock, deadline, func() {
		close(fired)
		cancel()
	})
	timedOut := func() bool {
		select {
		case <-fired:
			return true
		default:
			// The transport may return before the timer's callback runs.
			return !clock.Now().Before(deadline)
		}
	}
	return callCtx, timedOut, func() {
		stop()
		cancel()
	}
}

// What a call was answered, as read within its bounds.
type serviceAnswer struct {
	status int
	header http.Header
	body   []byte
	// The body ran past ResponseMaxByteCount, its rest unread.
	tooLarge bool
	// The body did not arrive whole; nil where it did.
	bodyErr error
	// A 3xx's target, its host alone; empty for none that reads.
	redirectHost string
}

// Whether the answer is a redirect, which no call follows.
func (self *serviceAnswer) redirected() bool {
	return http.StatusMultipleChoices <= self.status && self.status < http.StatusBadRequest && self.status != http.StatusNotModified
}

// Sends call once with access's token through a session of the connection's egress, which lists the call's host alone,
// and reads its answer; whether any byte of the request may have left, whatever the error.
func (self *ServiceComponent) send(ctx context.Context, judgment *serviceJudgment, access *ConnectionAccess, arguments *serviceCallArguments) (*serviceAnswer, bool, error) {
	call := judgment.call
	client, err := self.client()
	if err != nil {
		return nil, false, err
	}
	entry := &ConnectionEntry{RepoId: access.RepoId, Connection: access.Connection}
	session, err := client.Session(judgment.store, entry, access.Definition, []string{call.Host})
	if err != nil {
		return nil, false, err
	}
	defer session.Close()
	target, err := call.Url()
	if err != nil {
		return nil, false, err
	}
	filled, values, err := self.humanBody(ctx, call, target, arguments)
	if err != nil {
		return nil, false, serviceHumanRefusal(err)
	}
	defer clear(filled)
	wait := &HarnessWait{Row: "K-78", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
		On: "the answer of " + call.Host, Deadline: self.clock.Now().Add(self.settings.CallTimeout)}
	left := false
	answer, err := waitForWork(ctx, self.clock, wait, func(callCtx context.Context) (*serviceAnswer, error) {
		answer, sent, err := self.sendWithin(callCtx, ctx, wait.Deadline, session, call, target, access, filled, values, arguments.heldTag)
		left = sent
		return answer, err
	})
	return answer, left, err
}

// The request and its answer within callCtx, which ends at deadline or with ctx, the caller's. An answer at the deadline
// is late, whether or not callCtx has ended yet.
func (self *ServiceComponent) sendWithin(callCtx context.Context, ctx context.Context, deadline time.Time, session *ServiceEgressSession, call *ServiceCall,
	target *url.URL, access *ConnectionAccess, filled []byte, values *humanValues, heldTag string) (*serviceAnswer, bool, error) {
	var sent atomic.Bool
	callCtx = httptrace.WithClientTrace(callCtx, &httptrace.ClientTrace{
		// from here a byte of the request may be on the wire
		GotConn: func(info httptrace.GotConnInfo) { sent.Store(true) },
	})
	var body io.Reader
	if filled != nil {
		body = bytes.NewReader(filled)
	} else if call.HasBody {
		body = strings.NewReader(call.Body)
	}
	request, err := http.NewRequestWithContext(callCtx, call.Method, target.String(), body)
	if err != nil {
		return nil, false, serviceRefusal(ServiceCodeInvalidPath, nil, "a path no request line carries")
	}
	// the URL as judged, its escaped path the canonical path byte for byte
	request.URL = target
	request.Header.Set("Authorization", connectBearerPrefix+string(access.AccessToken()))
	request.Header.Set("User-Agent", connectUserAgent())
	request.Header.Set("Accept", serviceCallAccept)
	if call.HasBody {
		request.Header.Set("Content-Type", serviceCallContentType)
	}
	if heldTag != "" {
		request.Header.Set("If-None-Match", heldTag)
	}
	failed := func(err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case callCtx.Err() != nil || !self.clock.Now().Before(deadline):
			return serviceRefusal(ServiceCodeTimeout, err, "no answer within %s", self.settings.CallTimeout)
		}
		return err
	}
	response, err := session.Do(request)
	if err != nil {
		if filled != nil {
			// Drop private transport details before classifying the deadline.
			err = serviceRefusal(ServiceCodeUnreachable, nil, "the human-only request did not complete")
		}
		return nil, sent.Load(), failed(err)
	}
	defer response.Body.Close()
	// A transport may deliver headers while the clock cancels the request.
	// A late status cannot settle a write, authorize a retry or release a body.
	if err := failed(nil); err != nil {
		return nil, true, err
	}
	answer := &serviceAnswer{status: response.StatusCode, header: response.Header}
	defer answer.maskHuman(values)
	if answer.redirected() {
		if host := ServiceRedirectHost(response); serviceHostName(host, self.settings) {
			answer.redirectHost = host
		}
		return answer, true, nil
	}
	answer.body, err = io.ReadAll(io.LimitReader(response.Body, int64(self.settings.ResponseMaxByteCount)+1))
	// A timely status does not release a late body or authorize a retry.
	// Cancellation also takes precedence over an incomplete response.
	if bound := failed(nil); bound != nil {
		clear(answer.body)
		answer.body = nil
		return nil, true, bound
	}
	if err != nil {
		if values != nil {
			clear(answer.body)
			answer.body = nil
			err = nil
		}
		answer.bodyErr = serviceRefusal(ServiceCodeUnreachable, err, "the answer did not arrive whole")
	}
	if self.settings.ResponseMaxByteCount < len(answer.body) {
		answer.body, answer.tooLarge = nil, true
	}
	return answer, true, nil
}

// Sends the judged call, its token refreshed and the request sent once more where it answers 401 (see the file header);
// the answer, the mask its result passes through, and whether a request that may have applied may have left.
func (self *ServiceComponent) exchange(ctx context.Context, judgment *serviceJudgment, access *ConnectionAccess, arguments *serviceCallArguments) (*serviceAnswer, *serviceMask, bool, error) {
	mask, err := self.mask(access)
	if err != nil {
		return nil, nil, false, err
	}
	answer, sent, err := self.send(ctx, judgment, access, arguments)
	if err != nil || answer.status != http.StatusUnauthorized {
		return answer, mask, sent, err
	}
	if arguments.human {
		return nil, nil, false, self.unauthorized(ctx, access)
	}
	client, err := self.client()
	if err != nil {
		return nil, nil, false, err
	}
	// a 401 applied nothing (RFC 9110 section 15.5.2)
	again, err := client.Unauthorized(ctx, access)
	if err != nil {
		return nil, nil, false, err
	}
	defer again.Clear()
	if err := self.sameCall(ctx, judgment, again, arguments); err != nil {
		return nil, nil, false, err
	}
	mask, err = self.mask(access, again)
	if err != nil {
		return nil, nil, false, err
	}
	answer, sent, err = self.send(ctx, judgment, again, arguments)
	if err == nil && answer.status == http.StatusUnauthorized {
		third, err := client.Unauthorized(ctx, again)
		if err == nil {
			third.Clear()
			err = serviceRefusal(ServiceCodeUnreachable, nil, "the service refused every token")
		}
		return nil, nil, false, err
	}
	return answer, mask, sent, err
}

// The mask a call's answer passes through: the definition's masked members and every credential the daemon holds now,
// the call's own tokens among them. Refused where the credentials cannot be read, before anything is sent.
func (self *ServiceComponent) mask(accesses ...*ConnectionAccess) (*serviceMask, error) {
	matcher, err := self.secrets()
	if err != nil || matcher == nil {
		return nil, serviceRefusal(ServiceCodeRefused, err, "this device cannot read its credentials to check an answer against, so nothing was sent")
	}
	tokens := [][]byte{}
	members := []string{}
	for _, access := range accesses {
		tokens = append(tokens, access.AccessToken())
		members = access.Definition.Mask
	}
	return newServiceMask(members, matcher, NewSecretMatcher(tokens, self.secretMatch), self.settings), nil
}

// One service_call (see the file header and oauth_component.go's).
func (self *ServiceComponent) Call(ctx context.Context, env *ServiceToolEnv, raw []byte) (*HarnessToolResult, error) {
	if err := env.check(); err != nil {
		return nil, err
	}
	arguments, err := serviceCallArgumentsOf(raw, self.settings)
	if errors.Is(err, ErrServiceToolArgs) {
		return nil, err
	}
	if err != nil {
		return nil, serviceToolErrorOf(err, "")
	}
	arguments.env = env
	arguments.input = self.humanBroker()
	if arguments.input != nil && env.bindHumanInput != nil {
		env.bindHumanInput(arguments.input)
	}
	if arguments.human && !arguments.input.ready() {
		// the call is well formed: this device can't ask the person, and the agent is told what can (§37.15), before
		// anyone is asked to approve a call that could not be filled
		instead := ErrHumanInputNotHere
		if self.humanRefusal != nil {
			instead = self.humanRefusal(ctx)
		}
		return nil, &ServiceToolError{Code: ServiceCodeRefused, Reason: instead.Error(), cause: ErrHumanInputNotHere}
	}
	result, label, err := self.call(ctx, env, arguments)
	if _, native := HarnessCallFromContext(ctx); !native {
		// the Harness looks at its own calls (§37.22)
		answered := []*HarnessToolResult{}
		if result != nil {
			answered = append(answered, result)
		}
		err = arguments.input.withoutPrivate(ctx, &HumanInputRequest{RunId: env.RunId}, arguments.given, err, answered...)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		self.showEnded(ctx, env, label, err)
		return nil, serviceToolErrorOf(err, label)
	}
	return result, nil
}

// Shows env's run the card of the connection labeled label where err refuses the call because the connection is rejected
// or suspended (§25.11's Events): the person who watches learns that they must connect again, and why, from the daemon, not
// from the model's words. A card that can't be read or shown leaves the refusal as it is.
func (self *ServiceComponent) showEnded(ctx context.Context, env *ServiceToolEnv, label string, err error) {
	ended := map[ServiceErrorCode]struct {
		kind  ConnectionEventKind
		state ConnectionState
	}{
		ServiceCodeConnectionRejected: {kind: ConnectionEventRejected, state: ConnectionStateRejected},
		ServiceCodeServiceSuspended:   {kind: ConnectionEventSuspended, state: ConnectionStateSuspended},
	}
	how, ok := ended[ServiceErrorCodeOf(err)]
	if !ok || env.Emit == nil || label == "" {
		return
	}
	store, err := self.store()
	if err != nil {
		return
	}
	entries, err := store.List(ctx)
	if err != nil {
		return
	}
	entry := serviceConnectionByLabel(entries, label)
	if entry == nil || entry.Connection.State != how.state {
		// connected again meanwhile
		return
	}
	card, err := NewConnectionEvent(how.kind, entry.Connection).HarnessEvent()
	if err == nil {
		err = env.Emit(card)
	}
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[connections]a run shows no card of an ended connection: %s", err)
	}
}

// Call's body: the result, or the refusal and the connection's label where the call reached one.
func (self *ServiceComponent) call(ctx context.Context, env *ServiceToolEnv, arguments *serviceCallArguments) (*HarnessToolResult, string, error) {
	judgment, err := self.judge(ctx, arguments)
	if err != nil {
		label := ""
		if judgment != nil {
			label = judgment.entry.Connection.Label
		}
		return nil, label, err
	}
	label := judgment.call.Label
	if env.verifyOnly != nil && !harnessSameResource(env.verifyOnly, judgment.call) {
		return nil, label, serviceRefusal(ServiceCodeRefused, nil, "no matching read for this change")
	}
	if _, err := self.hold(env, judgment.call, false); err != nil {
		return nil, label, err
	}
	if err := self.disclosed(ctx, judgment.definition, env.Ask); err != nil {
		return nil, label, err
	}
	// every use gives the run the private mark, before anything of the person's reaches it (§7.8)
	if err := env.MarkPrivate(ctx); err != nil {
		return nil, label, serviceMarkRefusal(err)
	}
	access, err := self.token(ctx, judgment, arguments, env.Ask)
	if err != nil {
		return nil, label, err
	}
	defer access.Clear()
	if judgment.call.Class == ServiceRuleRead {
		result, err := self.read(ctx, env, judgment, access, arguments)
		return result, label, serviceUnavailableError(err, label, judgment.definition.Name)
	}
	// as the run reads now: one that took taint while the token was fetched, or while its rates were taken, asks for
	// approval
	readerTarget := func() bool { return env.readerTarget != nil && env.readerTarget(judgment.call) }
	outward := env.writeNeedsReview(ctx, judgment.call) || readerTarget()
	if !outward {
		device, err := self.admitSend(ctx, env, judgment.call, arguments)
		if err != nil {
			return nil, label, err
		}
		defer device.end()
		testHookBarrier("oauth_service_call.send.before", judgment.call.RepoId.String())
		outward = env.writeNeedsReview(ctx, judgment.call) || readerTarget()
		if outward {
			// it goes only once approved, admitted again then
			device.giveBack()
		} else {
			ctx = device.context(ctx)
		}
	}
	if outward {
		access.Clear()
		result, err := self.writeOutward(ctx, env, judgment, arguments)
		if err == nil {
			self.verifyMutation(ctx, env, judgment.call, arguments, result)
		}
		return result, label, serviceUnavailableError(err, label, judgment.definition.Name)
	}
	result, err := self.writeNow(ctx, judgment, access, arguments)
	if err == nil {
		self.verifyMutation(ctx, env, judgment.call, arguments, result)
	}
	return result, label, serviceUnavailableError(err, label, judgment.definition.Name)
}

// A mark that could not be written, as a refusal: a *ServiceError or *ServiceToolError as it is (service_model), and
// anything else refused, since nothing is read in a run whose file may not say so.
func serviceMarkRefusal(err error) error {
	var service *ServiceError
	var told *ServiceToolError
	if errors.As(err, &service) || errors.As(err, &told) {
		return err
	}
	return serviceRefusal(ServiceCodeRefused, err, "the run's marks or taint could not be written, so nothing was sent")
}

// A read (§25.10's first row): the definition's mark and the taint in the run's file before the request leaves, its
// result untrusted.
func (self *ServiceComponent) read(ctx context.Context, env *ServiceToolEnv, judgment *serviceJudgment, access *ConnectionAccess, arguments *serviceCallArguments) (*HarnessToolResult, error) {
	// by the run as it was before this read taints it
	device, err := self.admitSend(ctx, env, judgment.call, arguments)
	if err != nil {
		return nil, err
	}
	defer device.end()
	ctx = device.context(ctx)
	if err := env.MarkRead(ctx, access.Definition); err != nil {
		return nil, serviceMarkRefusal(err)
	}
	testHookBarrier("oauth_service_call.taint.before", judgment.call.RepoId.String())
	if err := env.Taint(ctx); err != nil {
		return nil, serviceMarkRefusal(err)
	}
	testHookBarrier("oauth_service_call.send.before", judgment.call.RepoId.String())
	answer, mask, _, err := self.exchange(ctx, judgment, access, arguments)
	if err != nil {
		return nil, err
	}
	switch {
	case answer.redirected():
		return nil, serviceRedirected(answer.redirectHost)
	case serviceScopeRefused(answer):
		return nil, serviceScopeRefusal(judgment, access)
	case answer.tooLarge:
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a response past %d bytes", self.settings.ResponseMaxByteCount)
	case answer.bodyErr != nil:
		return nil, answer.bodyErr
	}
	return serviceReadResult(judgment.call, answer, mask, harnessRunOf(ctx).checkedText, self.settings)
}

// A write or send of an untainted Harness run (CO-40): sent at once, its result its status, ETag and the body's
// top-level id and etag alone, so it does not taint.
func (self *ServiceComponent) writeNow(ctx context.Context, judgment *serviceJudgment, access *ConnectionAccess, arguments *serviceCallArguments) (*HarnessToolResult, error) {
	answer, mask, sent, err := self.exchange(ctx, judgment, access, arguments)
	if err != nil {
		return nil, serviceSentRefusal(ctx, err, judgment.call.Label, sent)
	}
	return self.writeResult(judgment, newServiceWriteResult(answer, mask, self.settings))
}

// err for a write whose request may have left: the same, saying so, where sent and no answer came; as it is once ctx
// ended, when no one reads it.
func serviceSentRefusal(ctx context.Context, err error, label string, sent bool) error {
	if !sent || ctx.Err() != nil {
		return err
	}
	told := *serviceToolErrorOf(err, label)
	told.Sent = true
	return &told
}

// The refusal a redirect answers: its target's host alone.
func serviceRedirected(host string) error {
	return &ServiceToolError{Code: ServiceCodeRedirected, Host: host, cause: serviceRefusal(ServiceCodeRedirected, nil, "the API answered a redirect")}
}

// The refusal a 403 for a scope the connection lacks answers: the features that are off, one of which would grant it.
func serviceScopeRefusal(judgment *serviceJudgment, access *ConnectionAccess) error {
	return &ServiceToolError{
		Code:     ServiceCodeScopeRefused,
		Features: serviceFeaturesOff(access.Connection, access.Definition, judgment.platform),
		Label:    judgment.call.Label,
		cause:    serviceRefusal(ServiceCodeScopeRefused, nil, "the service refused the call for a scope"),
	}
}

// Kind 26 (§25.10): the action built by the daemon and filed through the run's gate, the request its effect
// (oauth_action.go), sent once a decision is spent on it.
func (self *ServiceComponent) writeOutward(ctx context.Context, env *ServiceToolEnv, judgment *serviceJudgment, arguments *serviceCallArguments) (*HarnessToolResult, error) {
	call := judgment.call
	if env.Authorize == nil {
		return nil, serviceRefusal(ServiceCodeRefused, errServiceToolNoGate, "there is no approval to wait on here")
	}
	// the caps as an outward call's, whatever the run read as before
	if self.settings.TaintedRequestBodyMaxByteCount < len(call.Body) {
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a request body past %d bytes in a call that waits for approval",
			self.settings.TaintedRequestBodyMaxByteCount)
	}
	var secrets SafetySecretMatcher
	if matcher, err := self.secrets(); err == nil && matcher != nil {
		secrets = matcher
	}
	reasons := env.requestReasons(ctx)
	if len(reasons) == 0 && env.readerTarget != nil && env.readerTarget(call) {
		reasons = []RunTaintReason{RunTaintUntrustedData}
	}
	stored, err := ServiceWriteAction(&ServiceWriteActionArgs{
		Call:         call,
		TaintReasons: reasons,
		Secrets:      secrets,
		Safety:       self.safety,
	})
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, err, "no approval can show this call")
	}
	risk := SidecarRiskNormal
	if call.Class == ServiceRuleSend {
		risk = SidecarRiskHigh
	}
	effect := &serviceWriteEffect{component: self, env: env, judgment: judgment, arguments: arguments}
	defer arguments.forgetAsked()
	outcome, err := env.Authorize(ctx, &HarnessAuthorizeRequest{
		Kind:           SidecarActionServiceWrite,
		Action:         stored,
		PolicyRisk:     risk,
		AgentAskedRisk: risk,
		Effect:         effect,
	})
	if err != nil {
		if unanswered := effect.unanswered(); unanswered != nil {
			// the person's private input is what the call waits for or was refused, not its approval
			return nil, unanswered
		}
		return nil, serviceAuthorizeRefusal(err, call.Label)
	}
	result, effectErr := effect.outcome()
	state := ApprovalOutcomeUncertain
	if outcome != nil {
		state = outcome.State
	}
	switch state {
	case ApprovalOutcomeDone:
		if result == nil {
			// the gate's retry path: this call is one this run already had approved and sent, and what this device kept of
			// its answer is this one's (AU4)
			result = self.keptResult(outcome)
		}
		return self.writeResult(judgment, result)
	case ApprovalOutcomeNotDone:
		if effectErr == nil {
			effectErr = serviceRefusal(ServiceCodeRefused, nil, "the approved call was not sent")
		}
		return nil, effectErr
	}
	if effectErr == nil {
		effectErr = serviceRefusal(ServiceCodeUnreachable, nil, "the approved call's outcome is unknown")
	}
	return nil, serviceSentRefusal(ctx, effectErr, call.Label, true)
}

// What the gate answered in place of an outcome, as a model reads it: a request that waits approval_pending with its
// id, a refusal or a denial declined, and anything else refused.
func serviceAuthorizeRefusal(err error, label string) error {
	pending := &ApprovalPendingError{}
	switch {
	case errors.As(err, &pending):
		approvalId := pending.ApprovalId
		return &ServiceToolError{Code: ServiceCodeApprovalPending, ApprovalId: &approvalId, Label: label, cause: err}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrHarnessApprovalRefused), errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalCancelled),
		errors.Is(err, ErrApprovalExpired):
		return &ServiceToolError{Code: ServiceCodeDeclined, Label: label, cause: err}
	}
	return serviceRefusal(ServiceCodeRefused, err, "the approval gate refused the call")
}

// A write's result as the model and the UI read it: trusted, since it holds no text the service gave beyond short
// tokens; the refusal a redirect or a scope's 403 answers.
func (self *ServiceComponent) writeResult(judgment *serviceJudgment, result *ServiceWriteResult) (*HarnessToolResult, error) {
	switch {
	case result == nil:
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "the call's answer is no longer held")
	case result.Redirected:
		return nil, serviceRedirected(result.RedirectHost)
	case result.ScopeRefused:
		return nil, &ServiceToolError{
			Code:     ServiceCodeScopeRefused,
			Features: serviceFeaturesOff(judgment.entry.Connection, judgment.definition, judgment.platform),
			Label:    judgment.call.Label,
			cause:    serviceRefusal(ServiceCodeScopeRefused, nil, "the service refused the call for a scope"),
		}
	}
	text, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	details, err := json.Marshal(&ServiceCallDetails{
		Kind:       ServiceToolCall,
		Connection: judgment.call.Label,
		RepoId:     judgment.call.RepoId,
		Service:    judgment.call.Service,
		Class:      judgment.call.Class,
		Method:     judgment.call.Method,
		Host:       judgment.call.Host,
		Path:       judgment.call.Path,
		Query:      judgment.call.Query,
		Request:    judgment.call.requestJson(),
		Status:     result.Status,
		Etag:       result.Etag,
		Id:         result.Id,
		BodyEtag:   result.BodyEtag,
	})
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: string(text), Details: details, Trust: HarnessToolTrusted}, nil
}

// The body as the record keeps it: the JSON sent, nil for none.
func (self *ServiceCall) requestJson() json.RawMessage {
	if !self.HasBody {
		return nil
	}
	return json.RawMessage(self.Body)
}

// The disclosure a call's service waits on (§25.12, §2.8): acknowledged at its current version, the call goes on; else a
// person attached to the run is asked, through ask, and their acknowledgment must have landed, "Not now" failing this
// call; any other caller goes on under the previous version's grace, and past it, or with none, gets
// disclosure_required with nothing sent.
func (self *ServiceComponent) disclosed(ctx context.Context, definition *ServiceDefinition, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) error {
	source, err := self.disclosures.check(definition.Disclosure)
	if err != nil {
		return err
	}
	verdict, err := source.Check(ctx, definition.Disclosure)
	if err != nil {
		return serviceRefusal(ServiceCodeDisclosureRequired, err, "the acknowledgment could not be read")
	}
	if !verdict.Asks || verdict.Version <= verdict.Acknowledged {
		return nil
	}
	if ask != nil && verdict.Scope == ComputeDisclosureScopePerson {
		_, askErr := ask(ctx, &HarnessUiRequest{
			Method:            HarnessUiDisclosure,
			DisclosureId:      verdict.Id,
			DisclosureVersion: verdict.Version,
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		declined := &InferError{}
		switch {
		case askErr == nil:
			// the answer's word is not taken: the acknowledgment must have landed
			verdict, err = source.Check(ctx, definition.Disclosure)
			if err != nil {
				return serviceRefusal(ServiceCodeDisclosureRequired, err, "the acknowledgment could not be read")
			}
			if verdict.Version <= verdict.Acknowledged {
				return nil
			}
			return verdict.Required("")
		case errors.As(askErr, &declined) && declined.Reason == InferDisclosureReasonDeclined:
			return fmt.Errorf("%w: %w", verdict.Required(""), askErr)
		}
		// no one could be asked after all: as for any other caller
	}
	if verdict.Covered {
		return nil
	}
	return verdict.Required("")
}
