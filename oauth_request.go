//go:build !ios_extension && !sidecar_http

// connection_request (DESIGN-COMPUTE §25.9, §25.5's An agent's request row, §7.6; Q-CONN-12; CONN-M13-10): an agent asks
// the person to connect a service, or to add features to one of their connections, when its task needs one. The
// person decides on this device, and the agent learns only connected with the label, declined, disclosure_required or
// pending.
//
//	where     the local profile alone, in the daemon and the apps (§7.5): the enclave profile has none
//	          (TestEnclaveHasNoConnectionRequest) and MCP registers none (Q-CONN-12), since only a person in the apps or at
//	          the terminal can answer one
//	the card  a ui_request of kind connect on the run, its connect member a ConnectionRequestCard: the service and its
//	          name, each feature with its words and the scopes it asks, the connection the features join, the agent's
//	          reason as its claim in its own words, and whether the run has read untrusted content. The tool emits the card
//	          itself rather than through the ui broker, so the broker holds no dialog by its id: a run's ui_response, or one
//	          over an attach link, finds none and is refused (HarnessUiBroker.Respond), and no other connect request
//	          reaches this file
//	answered  only by the person's own input on this device, as their confirmed act (AnswerConnectionRequest): the app's
//	          Connections().Answer from the card's buttons. A connected answer must name the member's connection of the
//	          card's service holding every feature it asked, else it is refused and the card still waits. Their sign-in on
//	          this device that gives all of that is such an answer (oauth_request_signed_in.go), from the app and ur connect
//	          alike
//	waiting   while a person is attached the call waits up to RequestWait for the answer; with none attached, or once the
//	          wait passes, the tool answers pending and the card stays, answerable until RunRequestDayWindow passes. An
//	          answer emits the ui_response that closes the card in every view, whenever it comes
//	limits    RunRequestPendingMaxCount cards waiting a run and RunRequestDayMaxCount asked a run within
//	          RunRequestDayWindow, counted in this process as service_call's rates are: past either, rate_limited and no
//	          card
//
// The arguments are §25.9's schema, read strictly: the service one the network's policy lets its members connect
// (§16.4), each feature one of its definition's, named once, a connection named the member's of that service, and the
// reason one line of at most RequestReasonMaxCharacterCount characters; else no card is shown. The answer is the
// daemon's own words and the person's label, so it taints nothing. Safe for concurrent use: stateLock guards the cards
// and the counts, never across I/O.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// The tool's name (§25.9): an identifier.
const ServiceToolConnectionRequest = "connection_request"

// connection_request's description, §25.9's text.
const connectionRequestDescription = "Ask the person to connect a service, or to add a feature to a connection, when a task needs it. The person decides on their own device; you learn only whether it was connected and its label. Never ask the person for a password, code or token."

// What a ConnectionRequestCard's kind names, beside Use on this device's (connectionUseHereRequestKind): an identifier.
const connectionRequestCardKind = "request"

// How a request ended (§25.9): identifiers.
type ConnectionRequestStatus string

const (
	ConnectionRequestConnected          ConnectionRequestStatus = "connected"
	ConnectionRequestDeclined           ConnectionRequestStatus = "declined"
	ConnectionRequestDisclosureRequired ConnectionRequestStatus = "disclosure_required"
	ConnectionRequestPending            ConnectionRequestStatus = "pending"
)

var (
	// No card waits under the id: answered already, past its window, or never this device's.
	ErrConnectionRequestNotFound = errors.New("connection_request: no such request waits")
	// An answer that is not the person's confirmed act, or that does not fit its card.
	ErrConnectionRequestAnswer = errors.New("connection_request: the answer is refused")
)

// One property of connection_request's schema.
type connectionRequestSchemaProperty struct {
	Type        string                           `json:"type"`
	MinItems    int                              `json:"minItems,omitempty"`
	Items       *connectionRequestSchemaProperty `json:"items,omitempty"`
	MaxLength   int                              `json:"maxLength,omitempty"`
	Description string                           `json:"description,omitempty"`
}

// connection_request's parameters, in §25.9's order.
type connectionRequestSchemaProperties struct {
	Service    *connectionRequestSchemaProperty `json:"service"`
	Features   *connectionRequestSchemaProperty `json:"features"`
	Connection *connectionRequestSchemaProperty `json:"connection"`
	Reason     *connectionRequestSchemaProperty `json:"reason"`
}

// connection_request's schema, §25.9's, the reason's bound from settings.
func connectionRequestSchema(settings *OauthSettings) ([]byte, error) {
	return harnessPiMarshal(&struct {
		Type       string                             `json:"type"`
		Required   []string                           `json:"required"`
		Properties *connectionRequestSchemaProperties `json:"properties"`
	}{
		Type:     "object",
		Required: []string{"service", "features", "reason"},
		Properties: &connectionRequestSchemaProperties{
			Service: &connectionRequestSchemaProperty{Type: "string", Description: "a service id, as connections_list names it"},
			Features: &connectionRequestSchemaProperty{Type: "array", MinItems: 1, Items: &connectionRequestSchemaProperty{Type: "string"},
				Description: "features of that service, as connections_list names them"},
			Connection: &connectionRequestSchemaProperty{Type: "string", Description: "a connection's label, to add the features to it"},
			Reason: &connectionRequestSchemaProperty{Type: "string", MaxLength: settings.RequestReasonMaxCharacterCount,
				Description: "one sentence on why, shown to the person as your words"},
		},
	})
}

// connection_request's arguments as the model writes them.
type connectionRequestArgs struct {
	Service    string   `json:"service"`
	Features   []string `json:"features"`
	Connection string   `json:"connection"`
	Reason     string   `json:"reason"`
}

// One feature as the card shows it: its name, its words and the scopes it asks.
type ConnectionRequestFeature struct {
	Name   string   `json:"name"`
	Words  string   `json:"words"`
	Scopes []string `json:"scopes"`
}

// The card a request shows the person (§25.5's An agent's request): a ui_request's connect member.
type ConnectionRequestCard struct {
	Kind      string `json:"kind"`
	RequestId string `json:"request_id"`
	// The service's id and its name.
	Service  string                      `json:"service"`
	Name     string                      `json:"name"`
	Features []*ConnectionRequestFeature `json:"features"`
	// The connection the features join; empty for a new connection.
	Connection string `json:"connection,omitempty"`
	// The agent's reason, its claim in its own words, which the card shows as the agent's.
	Reason string `json:"reason"`
	// The run has read untrusted content, so the reason may be what that content told it.
	Tainted bool `json:"tainted"`
}

// The person's answer to a card (the apps' Connections().Answer JSON): connected, naming the connection that holds the
// features, declined, or disclosure_required where the person did not acknowledge connect:<service>.
type ConnectionRequestAnswer struct {
	Answer ConnectionRequestStatus `json:"answer"`
	Label  string                  `json:"label,omitempty"`
}

// What the tool answers the model.
type ConnectionRequestResult struct {
	Kind   string                  `json:"kind"`
	Status ConnectionRequestStatus `json:"status"`
	// connected's label.
	Connection string `json:"connection,omitempty"`
}

// What a request is asked in: the run, whether a person watches it, and how its card reaches the person's views.
type ConnectionRequestEnv struct {
	AgentId Id
	RunId   Id
	// Whether the run reads tainted now. Required.
	Tainted func() bool
	// Whether a person's view watches the run. Required.
	Attached func() bool
	// Emits a card, or its close, as the run's agent's. Required.
	Emit func(event *HarnessEvent) error
}

// One card waiting for the person's answer.
type connectionRequestPending struct {
	card    *ConnectionRequestCard
	runId   Id
	askedAt time.Time
	// closes the card in every view, as the run's agent's
	emit func(event *HarnessEvent) error
	// takes the one answer; buffered, so the answerer never waits
	answer chan *ConnectionRequestAnswer
}

// The cards waiting on this device and each run's requests (see the file header). Safe for concurrent use.
type connectionRequests struct {
	settings *OauthSettings
	clock    Clock

	stateLock  sync.Mutex
	idPendings map[string]*connectionRequestPending
	// each run's requests within RunRequestDayWindow, oldest first
	runIdAskedTimes map[Id][]time.Time
}

// No card and nothing counted.
func newConnectionRequests(settings *OauthSettings, clock Clock) *connectionRequests {
	return &connectionRequests{settings: settings, clock: clock, idPendings: map[string]*connectionRequestPending{},
		runIdAskedTimes: map[Id][]time.Time{}}
}

// Drops what RunRequestDayWindow has passed: each run's older requests and the cards that waited that long, which are
// answered.
func (self *connectionRequests) pruneWithLock(now time.Time) []*connectionRequestPending {
	window := self.settings.RunRequestDayWindow
	for runId, times := range self.runIdAskedTimes {
		kept := serviceTimesWithin(times, window, now)
		if len(kept) == 0 {
			delete(self.runIdAskedTimes, runId)
		} else {
			self.runIdAskedTimes[runId] = kept
		}
	}
	lapsed := []*connectionRequestPending{}
	for id, pending := range self.idPendings {
		if !now.Before(pending.askedAt.Add(window)) {
			delete(self.idPendings, id)
			lapsed = append(lapsed, pending)
		}
	}
	return lapsed
}

// Closes each lapsed card in every view, outside the lock.
func connectionRequestsLapse(lapsed []*connectionRequestPending) {
	for _, pending := range lapsed {
		pending.emit(NewHarnessUiResponseEvent(&HarnessUiResponse{Id: pending.card.RequestId, Cancelled: true}))
	}
}

// rate_limited for reason, to retry after retry.
func connectionRequestLimited(reason string, retry time.Duration) error {
	return &ServiceToolError{Code: ServiceCodeRateLimited, Reason: reason, RetryAfter: retry,
		cause: serviceRefusal(ServiceCodeRateLimited, nil, "%s", reason)}
}

// Takes card as runId's request where the run's limits allow one more (see the file header), counting it.
func (self *connectionRequests) open(runId Id, card *ConnectionRequestCard, emit func(event *HarnessEvent) error) (*connectionRequestPending, error) {
	now := self.clock.Now()
	pending, lapsed, err := func() (*connectionRequestPending, []*connectionRequestPending, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lapsed := self.pruneWithLock(now)
		waiting := 0
		for _, pending := range self.idPendings {
			if pending.runId == runId {
				waiting += 1
			}
		}
		asked := self.runIdAskedTimes[runId]
		switch {
		case self.settings.RunRequestPendingMaxCount <= waiting:
			return nil, lapsed, connectionRequestLimited("past the connection requests a run may have waiting", 0)
		case self.settings.RunRequestDayMaxCount <= len(asked):
			return nil, lapsed, connectionRequestLimited("past the connection requests a run may make a day",
				asked[0].Add(self.settings.RunRequestDayWindow).Sub(now))
		}
		pending := &connectionRequestPending{card: card, runId: runId, askedAt: now, emit: emit, answer: make(chan *ConnectionRequestAnswer, 1)}
		self.idPendings[card.RequestId] = pending
		self.runIdAskedTimes[runId] = append(asked, now)
		return pending, lapsed, nil
	}()
	connectionRequestsLapse(lapsed)
	return pending, err
}

// The card waiting under id; nil for none.
func (self *connectionRequests) waiting(id string) *connectionRequestPending {
	now := self.clock.Now()
	pending, lapsed := func() (*connectionRequestPending, []*connectionRequestPending) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lapsed := self.pruneWithLock(now)
		return self.idPendings[id], lapsed
	}()
	connectionRequestsLapse(lapsed)
	return pending
}

// Takes pending's card out of the waiting, once: false where another answer took it first.
func (self *connectionRequests) take(pending *connectionRequestPending) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.idPendings[pending.card.RequestId] != pending {
		return false
	}
	delete(self.idPendings, pending.card.RequestId)
	return true
}

// What connection_request takes, for a call that isn't that.
const connectionRequestTakes = "connection_request takes service, features, reason and, for one the person has, connection"

// Reads raw strictly: §25.9's members alone, each of its kind.
func connectionRequestArgsOf(raw []byte, settings *OauthSettings) (*connectionRequestArgs, error) {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	args := &connectionRequestArgs{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(args); err != nil || decoder.More() {
		return nil, refusalSaying(ErrServiceToolArgs, connectionRequestTakes)
	}
	if args.Service == "" || len(args.Features) == 0 {
		return nil, refusalSaying(ErrServiceToolArgs, connectionRequestTakes)
	}
	for index, feature := range args.Features {
		if feature == "" || slices.Contains(args.Features[:index], feature) {
			return nil, refusalOfMember(ErrServiceToolArgs, "features", "the service's features by name, each once")
		}
	}
	reason := strings.TrimSpace(args.Reason)
	if reason == "" || settings.RequestReasonMaxCharacterCount < utf8.RuneCountInString(reason) ||
		strings.ContainsFunc(reason, unicode.IsControl) {
		return nil, refusalOfMember(ErrServiceToolArgs, "reason", fmt.Sprintf("why you need it, on one line of at most %d characters", settings.RequestReasonMaxCharacterCount))
	}
	args.Reason = reason
	return args, nil
}

// The card args ask for, read against the policy, the definitions and the member's connections now, showing nothing.
func (self *ServiceComponent) requestCard(ctx context.Context, args *connectionRequestArgs, platform DeviceSealPlatform, tainted bool) (*ConnectionRequestCard, error) {
	view, _, err := self.connectPolicy(ctx, false)
	if err != nil {
		return nil, err
	}
	source, err := self.definitions()
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, err, "the services a connection may be made to are not read on this device yet")
	}
	var definition *ServiceDefinition
	if source != nil {
		definitions, err := source.ServiceDefinitions()
		if err != nil {
			return nil, serviceRefusal(ServiceCodeRefused, err, "the services a connection may be made to are not read on this device yet")
		}
		definition = definitions.Get(args.Service)
	}
	if definition == nil || !view.AllowsService(definition.Id) {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the network's policy lets its members connect no such service")
	}
	if platform == DeviceSealPlatformPage && !connectionStartsOn(definition, platform) {
		return nil, &ServiceToolError{
			Code:   ServiceCodeConnectOnDevice,
			Reason: "Connect this service in the app or with ur connect on your own device. It can't be signed in to on ur.io.",
		}
	}
	card := &ConnectionRequestCard{Kind: connectionRequestCardKind, RequestId: NewId().String(), Service: definition.Id, Name: definition.Name,
		Features: []*ConnectionRequestFeature{}, Connection: args.Connection, Reason: args.Reason, Tainted: tainted}
	for _, name := range args.Features {
		index := slices.IndexFunc(definition.Features, func(feature *ServiceFeature) bool { return feature.Name == name })
		if index < 0 {
			features := []string{}
			for _, feature := range definition.Features {
				features = append(features, feature.Name)
			}
			return nil, refusalOfMember(ErrServiceToolArgs, "features", "what this service has: "+harnessPlainNames(features))
		}
		feature := definition.Features[index]
		card.Features = append(card.Features, &ConnectionRequestFeature{Name: feature.Name, Words: serviceFeatureWords(feature),
			Scopes: slices.Clone(feature.Scopes)})
	}
	if args.Connection != "" {
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		entries, err := store.List(ctx)
		if err != nil {
			return nil, err
		}
		entry := serviceConnectionByLabel(entries, args.Connection)
		if entry == nil || entry.Connection.Service == nil || entry.Connection.Service.Id != definition.Id {
			return nil, &ServiceToolError{Code: ServiceCodeNoConnection, Label: args.Connection, cause: ErrConnectionNotFound}
		}
	}
	return card, nil
}

// connection_request (see the file header): the card shown and, while a person is attached, its answer awaited.
func (self *ServiceComponent) Request(ctx context.Context, env *ConnectionRequestEnv, raw []byte) (*HarnessToolResult, error) {
	if env == nil || env.Tainted == nil || env.Attached == nil || env.Emit == nil {
		return nil, errServiceToolNoRun
	}
	args, err := connectionRequestArgsOf(raw, self.settings)
	if err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	platform, err := store.sealer.Platform()
	if err != nil {
		return nil, err
	}
	card, err := self.requestCard(ctx, args, platform, env.Tainted())
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrServiceToolArgs) {
			return nil, err
		}
		return nil, serviceToolErrorOf(err, args.Connection)
	}
	body, err := json.Marshal(card)
	if err != nil {
		return nil, err
	}
	pending, err := self.requests.open(env.RunId, card, env.Emit)
	if err != nil {
		return nil, err
	}
	// the wait starts before the card is shown, so an answer or the clock that follows it is never missed
	expired := make(chan struct{})
	stop := func() bool { return false }
	attached := env.Attached()
	if attached {
		stop = self.clock.AfterFunc(self.settings.RequestWait, func() { close(expired) })
	}
	defer stop()
	request := &HarnessUiRequest{Id: card.RequestId, Method: HarnessUiConnect, Title: "Connect " + card.Name, Connect: body}
	if err := env.Emit(NewHarnessUiRequestEvent(request)); err != nil {
		// a card no view was shown is no request the person could answer
		self.requests.take(pending)
		return nil, err
	}
	resumeWork := func() {}
	if attached {
		resumeWork = harnessObserveWorkWait(ctx, env.RunId, env.AgentId, "waiting for the person to connect "+card.Name,
			AgentWorkAttentionQuestion, card.RequestId)
	}
	defer resumeWork()
	result := &ConnectionRequestResult{Kind: ServiceToolConnectionRequest, Status: ConnectionRequestPending}
	if attached {
		select {
		case answer := <-pending.answer:
			result.Status = answer.Answer
			if answer.Answer == ConnectionRequestConnected {
				result.Connection = answer.Label
			}
		case <-expired:
		case <-ctx.Done():
			// the card stays, answerable in the bot tab
			return nil, ctx.Err()
		}
	}
	data, err := harnessPiMarshal(result)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: string(data), Details: data, Trust: HarnessToolTrusted}, nil
}

// The person's answer to the card requestId, their act on this device (see the file header): origin must be their
// confirmed act, and a connected answer must name the member's connection of the card's service holding every feature
// the card asked. The card closes in every view, and a call still waiting on it answers.
func (self *ServiceComponent) AnswerConnectionRequest(ctx context.Context, origin SidecarActOrigin, requestId string, answer *ConnectionRequestAnswer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if origin != SidecarActConfirmed {
		return fmt.Errorf("%w: only the person's own act answers a request", ErrConnectionRequestAnswer)
	}
	if answer == nil {
		return fmt.Errorf("%w: no answer", ErrConnectionRequestAnswer)
	}
	pending := self.requests.waiting(requestId)
	if pending == nil {
		return ErrConnectionRequestNotFound
	}
	given := &ConnectionRequestAnswer{Answer: answer.Answer}
	switch answer.Answer {
	case ConnectionRequestDeclined, ConnectionRequestDisclosureRequired:
	case ConnectionRequestConnected:
		if err := self.requestConnected(ctx, pending.card, answer.Label); err != nil {
			return err
		}
		given.Label = answer.Label
	default:
		return fmt.Errorf("%w: an answer other than connected, declined or disclosure_required", ErrConnectionRequestAnswer)
	}
	if !self.requests.take(pending) {
		return ErrConnectionRequestNotFound
	}
	pending.answer <- given
	value := string(given.Answer)
	if err := pending.emit(NewHarnessUiResponseEvent(&HarnessUiResponse{Id: requestId, Value: &value})); err != nil {
		self.log.Errorf("[connections]a request's card was answered and not closed: %v", err)
	}
	return nil
}

// Refuses label unless it names the member's connection of card's service, not removed, holding every feature card
// asked.
func (self *ServiceComponent) requestConnected(ctx context.Context, card *ConnectionRequestCard, label string) error {
	if label == "" {
		return fmt.Errorf("%w: connected names no connection", ErrConnectionRequestAnswer)
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return err
	}
	entry := serviceConnectionByLabel(entries, label)
	if entry == nil || entry.Connection.Service == nil || entry.Connection.Service.Id != card.Service {
		return fmt.Errorf("%w: the member holds no connection of the service by that label", ErrConnectionRequestAnswer)
	}
	for _, feature := range card.Features {
		if entry.Connection.Feature(feature.Name) == nil {
			return fmt.Errorf("%w: the connection does not hold a feature the request asked", ErrConnectionRequestAnswer)
		}
	}
	return nil
}

// Registers the tool for the local profile alone (see the file header).
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: ServiceToolConnectionRequest, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true,
		New: newConnectionRequestHarnessTool})
}

// connection_request as the Harness runs it, over its Sidecar's component.
type connectionRequestHarnessTool struct {
	schema    []byte
	component func() (*ServiceComponent, error)
}

// connection_request for harness; off on a Harness no Sidecar hosts.
func newConnectionRequestHarnessTool(harness *Harness) (HarnessTool, error) {
	sidecar, err := serviceHarnessSidecar(harness)
	if err != nil {
		return nil, err
	}
	settings := sidecar.settings.Oauth
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	schema, err := connectionRequestSchema(settings)
	if err != nil {
		return nil, err
	}
	return &connectionRequestHarnessTool{schema: schema, component: sidecar.ServiceComponent}, nil
}

// See HarnessTool.
func (self *connectionRequestHarnessTool) Name() string {
	return ServiceToolConnectionRequest
}

// See HarnessTool.
func (self *connectionRequestHarnessTool) Description() string {
	return connectionRequestDescription
}

// See HarnessTool.
func (self *connectionRequestHarnessTool) Schema() []byte {
	return self.schema
}

// See HarnessTool.
func (self *connectionRequestHarnessTool) Mode() string {
	return HarnessToolParallel
}

// See HarnessTool: R, since it changes nothing and only the person's answer connects anything.
func (self *connectionRequestHarnessTool) Tier() string {
	return HarnessToolTierRead
}

// See HarnessTool.
func (self *connectionRequestHarnessTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errServiceToolNoRun
	}
	if call.Profile() != HarnessProfileLocal {
		return nil, ErrHarnessToolOff
	}
	component, err := self.component()
	if err != nil {
		return nil, err
	}
	run := call.Run()
	return component.Request(ctx, &ConnectionRequestEnv{AgentId: call.AgentId(), RunId: run.Id(), Tainted: run.Tainted, Attached: call.Attached,
		Emit: call.Emit}, args)
}
