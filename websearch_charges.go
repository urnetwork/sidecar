//go:build !ios_extension && !sidecar_http && !js

// The device's check of kind-6 charges (DESIGN-COMPUTE §21.8's Check row, R-SRCH-2, IC-6; SRCH-M13-12): each of the
// member's devices reconciles their agents' web search charges with the searches the member's records hold, per agent
// and per authorization minute, within the 72 hours a search's per-request rows live, and disputes a surplus, a charge
// with no search behind it.
//
//	charges   GET api/compute/charges through the device's compute client, page by page up to
//	          ChargeCheckChargePageMaxCount: the kind-6 charges, refunds aside, counted to this device's member (a
//	          tagged sidecar's or an enclave's sponsor), naming an agent, whose minute, their start_time, the
//	          authorization's minute (§9.7), is within ChargeCheckReach; a terminal search naming no agent is outside the
//	          check, which §21.8 gives to "their agents'" charges
//	records   the searches the member's records hold over the same span (WebSearchChargeRecords): each search's stub
//	          names its payments, each with its request id, attempt, minute and agent (websearch_render.go), MCP's
//	          tool_call entries in their output, the Harness's in their run's session, and a harness shell's `ur
//	          web-search` in the stub text the ingest left in its tool's output, enclave runs' among them, since their
//	          records are the sponsor's; a payment held twice counts once; a search the record shows whose payments it
//	          does not (a Harness call that failed after paying, whose payment notes HARN does not journal yet, or a
//	          run whose session this device does not hold) leaves its span unread for its agent
//	surplus   per agent and minute, the charges past the record's authorizations, those whose request id no recorded
//	          payment names first, then by charge id; a minute the record could not be read for is left undisputed and
//	          counted. Never compared by settlement time
//	dispute   each surplus raised as charge_mismatch through INFER's charge watch (§6.7), which shows it in ur status
//	          and the apps and files it on the broker's dispute route, once per charge: a charge raised is remembered
//	          for the reach, and the broker keeps one dispute per request id, so two devices raising it make one
//	          dispute; the dispute holds the charge, refunded at URnetwork's cost if the record bears it out (BAL's). One
//	          the broker did not take, past the network's day of disputes among them, is counted as failed and filed
//	          again at the next check
//	too soon  a surplus is left for a later check, counted as unverified, until the record holds something the device
//	          the charge names wrote ChargeCheckRecordWait after it, since that device may have searched and gone
//	          offline before its record left; a device silent for ChargeCheckSilentWait is judged without. On a Sidecar
//	          no minute is judged while the record was not read to every device's end
//
// The check reads ids, minutes and counts, never a query or a result. On a Sidecar it runs every ChargeCheckInterval
// while the newest verified policy offers search (G-SRCH-brave, G-SRCH-parallel), on a member's own device (an untagged one, or an
// enclave for its sponsor). Safe for concurrent use: the charges raised sit under stateLock.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// The record's names for web search's tool entries: the MCP tool's, as the ingest counts it on ur's server, and the
// Harness's own; identifiers.
const (
	webSearchRecordMcpToolName     = "ur/" + WebSearchToolName
	webSearchRecordHarnessToolName = WebSearchToolName
	webSearchRecordStubMember      = "stub"
	webSearchRecordStubTool        = "tool"
	webSearchRecordStubCallId      = "toolCallId"
	webSearchRecordStubSearch      = "search"
)

var (
	// The device holds no member's records to check: a tagged sidecar other than an enclave, or one whose admission does
	// not read yet.
	ErrWebSearchChargeCheckNoMember = errors.New("web search: this device checks no member's charges")
)

// The charges the device may see, a page at a time: GET api/compute/charges. Safe for concurrent use.
type WebSearchChargeSource interface {
	Charges(ctx context.Context, cursor string) (*ComputeCharges, error)
}

// One authorization a record holds: the agent charged, the authorization's minute, its request id and attempt.
type WebSearchRecordedAuthorization struct {
	AgentId Id
	// The authorization's minute, Unix seconds.
	MinuteS int64
	// 32 lowercase hex, empty where the record does not name it.
	RequestId string
	Attempt   uint32
}

// A span the record shows a search in whose payments it does not: from its start to its end, Unix seconds.
type WebSearchUnreadSpan struct {
	// Nil for every agent, a search whose agent the record does not name.
	AgentId *Id
	FromS   int64
	ToS     int64
}

// What the member's records hold of searches over a span.
type WebSearchRecordedSearches struct {
	Authorizations []*WebSearchRecordedAuthorization
	Unread         []*WebSearchUnreadSpan
	// The time of the newest entry each device has in the records, by its sidecar id: what it wrote before is there.
	Written map[Id]time.Time
}

// The searches the member's records hold whose entries fall from since to until (see the file header's records row).
// Safe for concurrent use.
type WebSearchChargeRecords interface {
	Searches(ctx context.Context, since time.Time, until time.Time) (*WebSearchRecordedSearches, error)
}

// One surplus as INFER's dispute route takes it: the charge, its request id its subject; the authorizations the
// record holds for its agent in its minute, and the charges booked there.
type WebSearchChargeDispute struct {
	Charge   *ComputeChargeRow
	Recorded int
	Charged  int
}

// INFER's charge_mismatch route (§6.7) for a kind-6 charge. Safe for concurrent use.
type WebSearchChargeDisputes interface {
	Dispute(ctx context.Context, dispute *WebSearchChargeDispute) error
}

// What NewWebSearchChargeCheck builds on.
type WebSearchChargeCheckArgs struct {
	// Nil takes DefaultWebSearchSettings.
	Settings *WebSearchSettings
	// Required: the member whose agents' charges this device checks, an error where it checks none; the charges; the
	// records; and the dispute route.
	MemberId func() (Id, error)
	Charges  WebSearchChargeSource
	Records  WebSearchChargeRecords
	Disputes WebSearchChargeDisputes
	// Whether a check runs now, nil for always: on a Sidecar, while the policy offers search.
	Enabled func() bool
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// What one check found.
type WebSearchChargeCheckResult struct {
	// The kind-6 charges in reach the check counted.
	ChargesRead int
	// The surplus charges raised this check.
	Disputed []*ComputeChargeRow
	// Surplus charges in minutes the record could not be read for, or whose device it may not hold whole yet, left
	// undisputed.
	Unverified int
	// Surplus charges whose dispute was not raised, asked again next check.
	Failed int
	// A page bound was reached, so charges past it went unread.
	Truncated bool
}

// See the file header.
type WebSearchChargeCheck struct {
	settings *WebSearchSettings
	memberId func() (Id, error)
	charges  WebSearchChargeSource
	records  WebSearchChargeRecords
	disputes WebSearchChargeDisputes
	enabled  func() bool
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	// each charge raised, when
	disputedChargeIds map[Id]time.Time
}

// The check over args.
func NewWebSearchChargeCheck(args *WebSearchChargeCheckArgs) (*WebSearchChargeCheck, error) {
	if args == nil || args.MemberId == nil || args.Charges == nil || args.Records == nil || args.Disputes == nil {
		return nil, errors.New("web search charge check: a member, the charges, the records and the dispute route")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &WebSearchChargeCheck{
		settings:          settings,
		memberId:          args.MemberId,
		charges:           args.Charges,
		records:           args.Records,
		disputes:          args.Disputes,
		enabled:           args.Enabled,
		clock:             clock,
		log:               log,
		disputedChargeIds: map[Id]time.Time{},
	}, nil
}

// One agent's minute.
type webSearchChargeKey struct {
	agentId Id
	minuteS int64
}

// The minute's start of t, Unix seconds.
func (self *WebSearchChargeCheck) minuteOf(t time.Time) int64 {
	return t.UTC().Truncate(self.settings.AuthorizationGrain).Unix()
}

// Whether a charge was raised within the reach, forgetting those raised before it.
func (self *WebSearchChargeCheck) raised(chargeId Id, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, at := range self.disputedChargeIds {
		if self.settings.ChargeCheckReach <= now.Sub(at) {
			delete(self.disputedChargeIds, id)
		}
	}
	_, ok := self.disputedChargeIds[chargeId]
	return ok
}

// Notes a charge raised now.
func (self *WebSearchChargeCheck) noteRaised(chargeId Id, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.disputedChargeIds[chargeId] = now
}

// The kind-6 charges in reach counted to memberId and naming an agent, by agent and minute.
func (self *WebSearchChargeCheck) readCharges(ctx context.Context, memberId Id, since time.Time, now time.Time, result *WebSearchChargeCheckResult) (map[webSearchChargeKey][]*ComputeChargeRow, error) {
	keyCharges := map[webSearchChargeKey][]*ComputeChargeRow{}
	cursor := ""
	for page := 0; ; page += 1 {
		if self.settings.ChargeCheckChargePageMaxCount <= page {
			result.Truncated = true
			break
		}
		charges, err := self.charges.Charges(ctx, cursor)
		if err != nil {
			return nil, err
		}
		for _, charge := range charges.Charges {
			if charge == nil || charge.Kind != ComputeChargeKindWebSearch || charge.AmountNanoUsd < 0 || charge.AgentId == nil ||
				charge.MemberId == nil || *charge.MemberId != memberId {
				continue
			}
			// by the authorization's minute, never the settlement's time
			if charge.StartTime.Before(since) || now.Before(charge.StartTime) {
				continue
			}
			key := webSearchChargeKey{agentId: *charge.AgentId, minuteS: self.minuteOf(charge.StartTime)}
			keyCharges[key] = append(keyCharges[key], charge)
			result.ChargesRead += 1
		}
		if charges.NextCursor == "" {
			break
		}
		cursor = charges.NextCursor
	}
	return keyCharges, nil
}

// Whether the record could not be read for key's minute: an unread span of its agent, or of every agent, holds it.
func (self *WebSearchChargeCheck) unread(searches *WebSearchRecordedSearches, key webSearchChargeKey) bool {
	for _, span := range searches.Unread {
		if span.AgentId != nil && *span.AgentId != key.agentId {
			continue
		}
		if self.minuteOf(time.Unix(span.FromS, 0)) <= key.minuteS && key.minuteS <= span.ToS {
			return true
		}
	}
	return false
}

// Whether the records may still lack the search behind charge: the device it names has written nothing to them since the
// search would have ended, and has not been silent for so long that the charge is judged without.
func (self *WebSearchChargeCheck) awaitsDevice(searches *WebSearchRecordedSearches, charge *ComputeChargeRow, now time.Time) bool {
	return searches.Written[charge.SidecarId].Before(charge.StartTime.Add(self.settings.ChargeCheckRecordWait)) &&
		now.Before(charge.StartTime.Add(self.settings.ChargeCheckSilentWait))
}

// One check now (see the file header).
func (self *WebSearchChargeCheck) Check(ctx context.Context) (*WebSearchChargeCheckResult, error) {
	memberId, err := self.memberId()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	since := now.Add(-self.settings.ChargeCheckReach)
	result := &WebSearchChargeCheckResult{Disputed: []*ComputeChargeRow{}}
	keyCharges, err := self.readCharges(ctx, memberId, since, now, result)
	if err != nil {
		return nil, err
	}
	if len(keyCharges) == 0 {
		return result, nil
	}
	searches, err := self.records.Searches(ctx, since, now)
	if err != nil {
		return nil, err
	}
	keyRecorded := map[webSearchChargeKey][]*WebSearchRecordedAuthorization{}
	// one payment the record holds twice, an MCP search's call entry and its harness's hook copy, counts once
	seenPayments := map[string]bool{}
	for _, authorization := range searches.Authorizations {
		if authorization.RequestId != "" {
			payment := fmt.Sprintf("%s/%d", authorization.RequestId, authorization.Attempt)
			if seenPayments[payment] {
				continue
			}
			seenPayments[payment] = true
		}
		key := webSearchChargeKey{agentId: authorization.AgentId, minuteS: self.minuteOf(time.Unix(authorization.MinuteS, 0))}
		keyRecorded[key] = append(keyRecorded[key], authorization)
	}
	keys := []webSearchChargeKey{}
	for key := range keyCharges {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a webSearchChargeKey, b webSearchChargeKey) int {
		if a.agentId != b.agentId {
			return strings.Compare(a.agentId.String(), b.agentId.String())
		}
		return int(a.minuteS - b.minuteS)
	})
	for _, key := range keys {
		charges, recorded := keyCharges[key], keyRecorded[key]
		surplus := len(charges) - len(recorded)
		if surplus <= 0 {
			continue
		}
		if self.unread(searches, key) {
			result.Unverified += surplus
			continue
		}
		requestIds := map[string]bool{}
		for _, authorization := range recorded {
			requestIds[authorization.RequestId] = true
		}
		// the charges no recorded payment names first, then by charge id
		ordered := slices.Clone(charges)
		slices.SortFunc(ordered, func(a *ComputeChargeRow, b *ComputeChargeRow) int {
			aNamed, bNamed := requestIds[hex.EncodeToString(a.SubjectRef[:])], requestIds[hex.EncodeToString(b.SubjectRef[:])]
			if aNamed != bNamed {
				if aNamed {
					return 1
				}
				return -1
			}
			return strings.Compare(a.ChargeId.String(), b.ChargeId.String())
		})
		for _, charge := range ordered[:surplus] {
			if self.raised(charge.ChargeId, now) {
				continue
			}
			if self.awaitsDevice(searches, charge, now) {
				result.Unverified += 1
				continue
			}
			err := self.disputes.Dispute(ctx, &WebSearchChargeDispute{Charge: charge, Recorded: len(recorded), Charged: len(charges)})
			if err != nil {
				result.Failed += 1
				continue
			}
			self.noteRaised(charge.ChargeId, now)
			result.Disputed = append(result.Disputed, charge)
		}
	}
	return result, nil
}

// Checks every ChargeCheckInterval while enabled, until ctx ends. A check that fails is logged by its error alone.
func (self *WebSearchChargeCheck) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.settings.ChargeCheckInterval):
		}
		if self.enabled != nil && !self.enabled() {
			continue
		}
		result, err := self.Check(ctx)
		switch {
		case errors.Is(err, ErrWebSearchChargeCheckNoMember):
		case err != nil:
			self.log.Warningf("[websearch]the charge check did not run: %v", err)
		case 0 < len(result.Disputed) || 0 < result.Failed || 0 < result.Unverified:
			self.log.Warningf("[websearch]the charge check found %d surplus charges: %d disputed, %d not raised, %d unverified",
				len(result.Disputed)+result.Failed+result.Unverified, len(result.Disputed), result.Failed, result.Unverified)
		}
	}
}

// One web_search entry of the Harness's: its run, its call's id, its agent and its span.
type webSearchHarnessCall struct {
	runId   Id
	callId  string
	agentId *Id
	fromS   int64
	toS     int64
}

// A stub's payments as authorizations, those naming no agent left out (a terminal search's, outside the check).
func webSearchStubAuthorizations(stub *WebSearchStub) []*WebSearchRecordedAuthorization {
	authorizations := []*WebSearchRecordedAuthorization{}
	for _, payment := range stub.Payments {
		if payment == nil || payment.AgentId == nil {
			continue
		}
		authorizations = append(authorizations, &WebSearchRecordedAuthorization{AgentId: *payment.AgentId, MinuteS: payment.MinuteS,
			RequestId: payment.RequestId, Attempt: payment.Attempt})
	}
	return authorizations
}

// A row's span, Unix seconds, from its call's start and end where it names them, else the entry's time.
func webSearchRowSpan(row *RecordQueryRow) (int64, int64) {
	startedMillis, _ := row.Fields["started_millis"].(int64)
	endedMillis, _ := row.Fields["ended_millis"].(int64)
	if startedMillis <= 0 {
		startedMillis = row.TimeMillis
	}
	if endedMillis < startedMillis {
		endedMillis = max(row.TimeMillis, startedMillis)
	}
	return startedMillis / 1000, endedMillis / 1000
}

// The stubs a tool's body holds where the ingest left a search result's copy in it (session_stub.go's
// SessionSearchStubText: "[web_search result not kept: <stub>]"), a harness's shell running `ur web-search` and its
// own hook's copy of an MCP search among them: each in any string of the body as JSON, else in the body as text. The
// second answer is whether a copy names no stub, or one that does not read, so its payments are unknown.
func webSearchStubsInBody(body []byte) ([]*WebSearchStub, bool) {
	stubs := []*WebSearchStub{}
	unknown := false
	scan := func(text string) {
		for {
			at := strings.Index(text, sessionStubTextLead)
			if at < 0 {
				return
			}
			text = text[at+len(sessionStubTextLead):]
			rest, named := strings.CutPrefix(text, ": ")
			if !named {
				unknown = true
				continue
			}
			stub := &WebSearchStub{}
			if err := json.NewDecoder(strings.NewReader(rest)).Decode(stub); err != nil {
				unknown = true
				continue
			}
			stubs = append(stubs, stub)
		}
	}
	value, err := sessionDecodeJson(body)
	if err != nil {
		scan(string(body))
		return stubs, unknown
	}
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case string:
			scan(typed)
		case map[string]any:
			for _, member := range typed {
				walk(member)
			}
		case []any:
			for _, element := range typed {
				walk(element)
			}
		}
	}
	walk(value)
	return stubs, unknown
}

// What the record's tool_call rows hold of searches: the MCP tool's stubs, read from their output, and the stubs the
// ingest left in any other tool's output (webSearchStubsInBody), each payment an authorization; the Harness's calls,
// whose stubs are in their run's session; and an unread span for a stub that does not read, a copy naming none, or a
// row whose body this device does not hold.
func webSearchRecordedFromRows(rows []*RecordQueryRow) (*WebSearchRecordedSearches, []*webSearchHarnessCall) {
	searches := &WebSearchRecordedSearches{}
	harnessCalls := []*webSearchHarnessCall{}
	for _, row := range rows {
		if row == nil || row.Kind != RecordKindToolCall {
			continue
		}
		if row.Fields == nil {
			// a body not held: whatever it was, its span is unread
			from, to := webSearchRowSpan(row)
			searches.Unread = append(searches.Unread, &WebSearchUnreadSpan{AgentId: row.AgentId, FromS: from, ToS: to})
			continue
		}
		name, _ := row.Fields["tool_name"].(string)
		switch name {
		case webSearchRecordMcpToolName:
			output, _ := row.Fields["output"].(string)
			stub := &WebSearchStub{}
			decoded, err := hex.DecodeString(output)
			if err == nil {
				err = json.Unmarshal(decoded, stub)
			}
			if err != nil {
				from, to := webSearchRowSpan(row)
				searches.Unread = append(searches.Unread, &WebSearchUnreadSpan{AgentId: row.AgentId, FromS: from, ToS: to})
				continue
			}
			searches.Authorizations = append(searches.Authorizations, webSearchStubAuthorizations(stub)...)
		case webSearchRecordHarnessToolName:
			if row.RunId == nil {
				continue
			}
			from, to := webSearchRowSpan(row)
			callId, _ := row.Fields["tool_use_id"].(string)
			harnessCalls = append(harnessCalls, &webSearchHarnessCall{runId: *row.RunId, callId: callId, agentId: row.AgentId, fromS: from, toS: to})
		default:
			output, _ := row.Fields["output"].(string)
			decoded, err := hex.DecodeString(output)
			if err != nil || len(decoded) == 0 {
				continue
			}
			stubs, unknown := webSearchStubsInBody(decoded)
			for _, stub := range stubs {
				searches.Authorizations = append(searches.Authorizations, webSearchStubAuthorizations(stub)...)
			}
			if unknown {
				from, to := webSearchRowSpan(row)
				searches.Unread = append(searches.Unread, &WebSearchUnreadSpan{AgentId: row.AgentId, FromS: from, ToS: to})
			}
		}
	}
	return searches, harnessCalls
}

// The search stubs a session item holds, by their call's id: every object of the item's whose stub names web_search
// (session_exceptions.go's keep: false form, {"stub": {"tool", "toolCallId", "search"}}).
func webSearchStubsOfItem(item []byte) map[string]*WebSearchStub {
	callIdStubs := map[string]*WebSearchStub{}
	value, err := sessionDecodeJson(item)
	if err != nil {
		return callIdStubs
	}
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			if stub, ok := typed[webSearchRecordStubMember].(map[string]any); ok {
				if tool, _ := stub[webSearchRecordStubTool].(string); tool == WebSearchToolName {
					callId, _ := stub[webSearchRecordStubCallId].(string)
					if search, ok := stub[webSearchRecordStubSearch]; ok {
						encoded, err := json.Marshal(search)
						parsed := &WebSearchStub{}
						if err == nil && json.Unmarshal(encoded, parsed) == nil {
							callIdStubs[callId] = parsed
						}
					}
				}
			}
			for _, member := range typed {
				walk(member)
			}
		case []any:
			for _, element := range typed {
				walk(element)
			}
		}
	}
	walk(value)
	return callIdStubs
}

// The Harness calls' authorizations from the stubs their runs' sessions hold, by run: a call whose stub names no
// payment, or whose run's session cannot be read, leaves its span unread for its agent. stubsOf reads a run's stubs.
func webSearchHarnessAuthorizations(searches *WebSearchRecordedSearches, calls []*webSearchHarnessCall, runMaxCount int, stubsOf func(runId Id) (map[string]*WebSearchStub, error)) {
	runCalls := map[Id][]*webSearchHarnessCall{}
	runIds := []Id{}
	for _, call := range calls {
		if _, ok := runCalls[call.runId]; !ok {
			runIds = append(runIds, call.runId)
		}
		runCalls[call.runId] = append(runCalls[call.runId], call)
	}
	for index, runId := range runIds {
		stubs := map[string]*WebSearchStub{}
		if index < runMaxCount {
			if read, err := stubsOf(runId); err == nil {
				stubs = read
			}
		}
		for _, call := range runCalls[runId] {
			stub, ok := stubs[call.callId]
			authorizations := []*WebSearchRecordedAuthorization{}
			if ok {
				authorizations = webSearchStubAuthorizations(stub)
			}
			if len(authorizations) == 0 {
				searches.Unread = append(searches.Unread, &WebSearchUnreadSpan{AgentId: call.agentId, FromS: call.fromS, ToS: call.toS})
				continue
			}
			searches.Authorizations = append(searches.Authorizations, authorizations...)
		}
	}
}

// A Sidecar's records: its record projection's vault and its session reader, read at use.
type webSearchSidecarChargeRecords struct {
	sidecar  *Sidecar
	settings *WebSearchSettings
}

// See WebSearchChargeRecords.
func (self *webSearchSidecarChargeRecords) Searches(ctx context.Context, since time.Time, until time.Time) (*WebSearchRecordedSearches, error) {
	projection, err := self.sidecar.RecordProjection()
	if err != nil {
		return nil, err
	}
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, err
	}
	return webSearchChargeRecordsOf(ctx, projection, record, self.settings, since, until)
}

// The searches the vault projection reads of record holds between since and until: its tool_call rows, and the sessions of the
// Harness's calls among them.
func webSearchChargeRecordsOf(ctx context.Context, projection *RecordProjection, record *SidecarRecord, settings *WebSearchSettings, since time.Time, until time.Time) (*WebSearchRecordedSearches, error) {
	reader := record.SessionReader()
	logId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	rows := []*RecordQueryRow{}
	truncated := false
	readLogId := logId
	cursor := ""
	for page := 0; ; page += 1 {
		if settings.ChargeCheckRecordPageMaxCount <= page {
			truncated = true
			break
		}
		read, err := projection.Query(ctx, &RecordQueryArgs{
			Kinds:  []RecordKind{RecordKindToolCall},
			Since:  since,
			Until:  until,
			Cursor: cursor,
			// a tool_call is a raw kind, a stub with no fields in a page of rows unless asked for whole; a tainted run's
			// entries are flagged, so read whole too: only ids, minutes and counts are taken from them, and no model
			// reads them, so no run is tainted
			rawBodies: true,
			Untrusted: true,
			Taint:     func() error { return nil },
		})
		if err != nil {
			return nil, err
		}
		rows = append(rows, read.Rows...)
		if read.Log != nil {
			readLogId = read.Log.LogId
		}
		// a sync that failed leaves out what another device wrote since
		truncated = truncated || read.Stale
		if read.NextCursor == "" {
			break
		}
		cursor = read.NextCursor
	}
	if _, whole := record.Reader().Streams(readLogId); !whole {
		truncated = true
	}
	searches, harnessCalls := webSearchRecordedFromRows(rows)
	if truncated {
		// the record not read to its end: no minute of the span can be told
		searches.Unread = append(searches.Unread, &WebSearchUnreadSpan{FromS: since.Unix(), ToS: until.Unix()})
	}
	searches.Written = record.Reader().NewestEntryTimes(readLogId)
	webSearchHarnessAuthorizations(searches, harnessCalls, settings.ChargeCheckRunMaxCount, func(runId Id) (map[string]*WebSearchStub, error) {
		view, err := reader.Open(ctx, logId, runId)
		if err != nil {
			return nil, err
		}
		stubs := map[string]*WebSearchStub{}
		for _, node := range view.Nodes {
			if node.Body == nil || node.Invalid != nil {
				continue
			}
			for callId, stub := range webSearchStubsOfItem(node.Body.GetItem()) {
				stubs[callId] = stub
			}
		}
		return stubs, nil
	})
	return searches, nil
}

// A Sidecar's charges: its compute client's pages.
type webSearchSidecarCharges struct {
	sidecar *Sidecar
}

// See WebSearchChargeSource.
func (self *webSearchSidecarCharges) Charges(ctx context.Context, cursor string) (*ComputeCharges, error) {
	client, err := self.sidecar.ComputeClient()
	if err != nil {
		return nil, err
	}
	view, err := client.Charges(ctx, cursor)
	if err != nil {
		return nil, err
	}
	charges := &ComputeCharges{Charges: []*ComputeChargeRow{}, NextCursor: view.NextCursor}
	for _, row := range view.Charges {
		if row != nil && row.Charge != nil {
			charges.Charges = append(charges.Charges, row.Charge)
		}
	}
	return charges, nil
}

// A Sidecar's dispute route: INFER's charge watch (INFER-M12-06), looked up at use.
type webSearchSidecarDisputes struct {
	chargeWatch func() (*InferChargeWatch, error)
}

// See WebSearchChargeDisputes. It names ids and counts alone: the searches charged, and none on this device's side, since
// no recorded search is left for the charge.
func (self *webSearchSidecarDisputes) Dispute(ctx context.Context, dispute *WebSearchChargeDispute) error {
	charge := dispute.Charge
	provider, known := computeProviderSlugs[charge.Provider]
	if !known {
		// one that names no provider this build knows: the engine of its catalog endpoint, else it is not filed
		id, err := InferParseSearchId(charge.CatalogId, DefaultInferSettings())
		if err != nil {
			return fmt.Errorf("web search: a charge names provider code %d, which this release does not know", charge.Provider)
		}
		provider = id.Engine
	}
	watch, err := self.chargeWatch()
	if err != nil {
		return err
	}
	// one payment is one search, whatever its units say
	return watch.DisputeSearch(ctx, charge.SubjectRef, charge.ChargeId, provider, uint64(max(charge.Units.Searches, 1)))
}

// The member whose agents' charges sidecar checks, by its own row in the verified config: an untagged device's member,
// an enclave's sponsor; ErrWebSearchChargeCheckNoMember for a tagged sidecar, and while its row does not read.
func webSearchSidecarChargeMember(sidecar *Sidecar) (Id, error) {
	identity := sidecar.currentIdentity()
	follower := sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return Id{}, ErrWebSearchChargeCheckNoMember
	}
	state := follower.VerifiedState()
	if state == nil {
		return Id{}, ErrWebSearchChargeCheckNoMember
	}
	row := state.SidecarRow(identity.SidecarId)
	if row == nil {
		return Id{}, ErrWebSearchChargeCheckNoMember
	}
	member := row.GetMemberId()
	switch {
	case configRowEnclave(row):
		member = row.GetSponsor()
	case 0 < len(row.GetTagIds()):
		return Id{}, ErrWebSearchChargeCheckNoMember
	}
	memberId, err := IdFromBytes(member)
	if err != nil || memberId == (Id{}) {
		return Id{}, fmt.Errorf("%w: its row names no member", ErrWebSearchChargeCheckNoMember)
	}
	return memberId, nil
}

// The name the charge check registers its component under.
const webSearchChargesComponentName = "websearch_charges"

// Registers the charge check, which every Sidecar on a compute leg then constructs and runs.
func init() {
	registerComputeComponent(webSearchChargesComponentName, newWebSearchChargesComponent, nil)
}

// The charge check on one Sidecar.
type webSearchChargesComponent struct {
	check *WebSearchChargeCheck
}

// The check over sidecar's seams, each read at use, running on the Sidecar's lifetime.
func newWebSearchChargesComponent(sidecar *Sidecar) (*webSearchChargesComponent, error) {
	settings := sidecar.settings.WebSearch
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	policy := &webSearchSidecarPolicy{sidecar: sidecar, settings: settings}
	check, err := NewWebSearchChargeCheck(&WebSearchChargeCheckArgs{
		Settings: settings,
		MemberId: func() (Id, error) { return webSearchSidecarChargeMember(sidecar) },
		Charges:  &webSearchSidecarCharges{sidecar: sidecar},
		Records:  &webSearchSidecarChargeRecords{sidecar: sidecar, settings: settings},
		Disputes: &webSearchSidecarDisputes{chargeWatch: sidecar.InferChargeWatch},
		Enabled:  policy.Offered,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	if sidecar.ctx != nil {
		go check.run(sidecar.ctx)
	}
	return &webSearchChargesComponent{check: check}, nil
}

// This Sidecar's charge check, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) WebSearchChargeCheck() (*WebSearchChargeCheck, error) {
	component, err := sidecarComputeComponent[webSearchChargesComponent](self, webSearchChargesComponentName)
	if err != nil {
		return nil, err
	}
	return component.check, nil
}
