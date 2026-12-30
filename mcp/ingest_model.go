//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.18's model calls (MCP-M6-03; R-MCP-4, D-MCP-5; RECORD.md section 12's call row and section 13's sources row): a
// model_call entry, source hook, in the author's vault, per call a harness reports, each harness's calls from one place
// alone, so no call counts twice in RECORD.md 13.1's sums:
//
//   - Codex's PostModelRequest hook, its one source (QD-835): ur install hooks it (harness_install_codex.go),
//     the hook path reads it as any event (HookEventModelCall), and Ingest captures one entry per call beside it, with
//     its request id, tokens and duration, the Coverage naming hooks. The payload's fields are the plan's names and
//     those of Codex 0.172.0 (hook_codex.go);
//   - harness OpenTelemetry, Claude Code's one source (QD-822): OTLP/HTTP JSON log records POSTed to IngestTelemetry's
//     handler, which the daemon serves on a loopback listener (ingest_telemetry.go). The handler authenticates its
//     caller (I-17) by the bearer token the exporter's settings carry (harness_telemetry.go), compared in constant
//     time, and refuses any other caller 401, recording nothing. A record maps to the live run of its harness (the
//     resource's service.name) and session (session.id, else gen_ai.conversation.id); the Coverage names telemetry.
//
// The token's scope (QD-822): a POST of model calls to OTLP's logs path, for model_call entries alone, labeled source
// hook as RECORD.md has them. A request with the token for anything else is refused 401 with nothing recorded: another
// path or method, any request while capture is off, and an export that holds no model call. An export holding model
// calls and other records takes the calls and passes the others over, so the token adds model_call entries and
// nothing else, which any same-uid process can already add through ur hook (owner decisions 47, 75). Exports past
// Ingest.TelemetryRequestRate are answered 429 and record nothing, so the exporter sends them again.
//
// A record is a model call when it names an API request (event.name api_request, any harness's prefix) or carries
// gen_ai.usage tokens: model, provider, request id, tokens, the harness's own cost and the duration, under the
// harness's names and the GenAI semantic conventions' (RECORD.md's otel row). Every string passes the redactor and is
// cut to Ingest.ModelCallFieldByteCount, RECORD.md's 128 B. An export that cannot be read whole, past
// Ingest.TelemetryByteCount or not OTLP JSON, and a call that names no live run, are dropped exports: a missed_event
// gap on the runs of its harness, or on every live run when the harness is unknown, since a lost call may hide cost.
// A Codex record is no call here: Codex's calls come from its PostModelRequest hook alone (QD-835), which reports
// each with its request id and tokens, while its api_request record carries no tokens and counts retries. ur
// install writes Codex no exporter settings and removes those an earlier install wrote, so a Codex record that
// reaches the receiver anyway, from an exporter a person set up by hand or an earlier install's table not yet
// removed, is passed over, and an export holding nothing else is refused 401 as one holding no model call.
// On by default; off, Ingest.ModelCalls records none.
//
// The gateway's calls (DESIGN-COMPUTE §8.9, §24.8; GW-M12-06): where a harness is set to the local gateway, the gateway
// writes each call's model_call itself, with the provider's counts and the charge. Before a hook's or telemetry's call
// is written, the network's gateway is asked whether it answered the call's request id
// (Sidecar.SessionGatewayHookModelCall): where it did, the hook's call merges with the gateway's, keeping the gateway's
// counts, so no second entry is written and the call counts once in RECORD.md 13.1's sums; the report still names its
// source in the run's coverage. The merge is by request id alone, never by time. Where the gateway did not answer it,
// the call is written as before, and the gateway's recorder counts the run's context_partial gap, that call's context
// being only what the transcript shows (CTXH's). A network whose gateway recorder does not build recorded no gateway
// call, so its hooks' calls stand as they are.

package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// OTLP/HTTP's path for logs, a format value.
const ingestTelemetryLogsPath = "/v1/logs"

// One call as a harness reports it.
type ingestModelCall struct {
	model           string
	provider        string
	requestId       string
	inputTokens     uint64
	outputTokens    uint64
	cacheReadTokens uint64
	cacheWrite      uint64
	microUsd        uint64
	startedMillis   int64
	durationMillis  uint32
}

// A Codex PostModelRequest's fields this version reads (§16.18), its usage under OpenAI's names: the plan's names
// (MCP-M6-03), which MCP-M3-28's recorded session carries, and those of Codex 0.172.0, whose request_id names a
// generation over its retries, and whose response_id is the provider's own, which the gateway knows the call by.
type codexModelRequestPayload struct {
	Model      string `json:"model"`
	Provider   string `json:"provider"`
	RequestId  string `json:"request_id"`
	DurationMs uint64 `json:"duration_ms"`
	Usage      struct {
		InputTokens       uint64 `json:"input_tokens"`
		OutputTokens      uint64 `json:"output_tokens"`
		CachedInputTokens uint64 `json:"cached_input_tokens"`
	} `json:"usage"`
	ResponseId string `json:"response_id"`
	TokenUsage *struct {
		InputTokens           uint64 `json:"input_tokens"`
		OutputTokens          uint64 `json:"output_tokens"`
		CachedInputTokens     uint64 `json:"cached_input_tokens"`
		CacheWriteInputTokens uint64 `json:"cache_write_input_tokens"`
	} `json:"token_usage"`
}

// The model call a Codex PostModelRequest reports, false for a payload that names no model.
func codexModelCall(payload []byte) (*ingestModelCall, bool) {
	read := &codexModelRequestPayload{}
	if json.Unmarshal(payload, read) != nil || read.Model == "" {
		return nil, false
	}
	call := &ingestModelCall{
		model:           read.Model,
		provider:        read.Provider,
		requestId:       read.RequestId,
		inputTokens:     read.Usage.InputTokens,
		outputTokens:    read.Usage.OutputTokens,
		cacheReadTokens: read.Usage.CachedInputTokens,
		durationMillis:  uint32(min(read.DurationMs, math.MaxUint32)),
	}
	if read.ResponseId != "" {
		call.requestId = read.ResponseId
	}
	if usage := read.TokenUsage; usage != nil {
		call.inputTokens, call.outputTokens = usage.InputTokens, usage.OutputTokens
		call.cacheReadTokens, call.cacheWrite = usage.CachedInputTokens, usage.CacheWriteInputTokens
	}
	return call, true
}

// A network whose gateway records model calls (*sidecar.Sidecar; DESIGN-COMPUTE §8.9, §24.8): whether its gateway
// answered a hook's or telemetry's request id, counting the run's context_partial gap where it did not.
type ingestGatewayModelCallNetwork interface {
	SessionGatewayHookModelCall(ctx context.Context, harness string, runId sidecar.Id, requestId string) (bool, error)
}

// Whether the network's gateway wrote call's model_call (see the file header): true where its call answered call's
// request id; false where none did, and where the network records no gateway call here. The run's lock is held.
func (self *Ingest) gatewayRecordedWithLock(ctx context.Context, run *ingestRun, call *ingestModelCall) bool {
	gateway, ok := run.network.(ingestGatewayModelCallNetwork)
	if !ok {
		return false
	}
	seen, err := gateway.SessionGatewayHookModelCall(ctx, run.state.Harness, run.runId, call.requestId)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[ingest]the gateway's calls do not read, so a hook's call stands as reported: %s", err)
		}
		return false
	}
	return seen
}

// A model call as a model_call entry of run's, source hook, each string redacted and cut, unless the gateway wrote the
// call's model_call already, with which it merges (see the file header). The run's lock is held.
func (self *Ingest) captureModelCallWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, call *ingestModelCall, coverageSource string) {
	if self.gatewayRecordedWithLock(ctx, run, call) {
		// the gateway's model_call is the call's, its counts kept: the report adds only its source to the coverage
		if coverageSource != "" && !slices.Contains(run.state.Sources, coverageSource) {
			run.state.Sources = append(run.state.Sources, coverageSource)
			run.dirty = true
		}
		return
	}
	text := func(value string) string {
		redacted := self.redact(ctx, run, redactor, []byte(value))
		cut, truncated := ingestCutRedacted(redactor, redacted, self.settings.ModelCallFieldByteCount)
		if truncated {
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
		}
		return string(cut)
	}
	started := call.startedMillis
	if started == 0 {
		started = self.clock.Now().UnixMilli()
	}
	self.appendWithLock(ctx, run, &ingestEntry{
		kind:   sidecar.RecordKindModelCall,
		source: sidecar.RecordSourceHook,
		body: &protocol.ModelCallBody{
			Model:            text(call.model),
			Provider:         text(call.provider),
			RequestId:        text(call.requestId),
			InputTokens:      call.inputTokens,
			OutputTokens:     call.outputTokens,
			CacheReadTokens:  call.cacheReadTokens,
			CacheWriteTokens: call.cacheWrite,
			ReportedMicroUsd: call.microUsd,
			StartedMillis:    started,
			DurationMillis:   call.durationMillis,
		},
		coverageSource: coverageSource,
	})
}

// A Codex PostModelRequest, captured: nothing for another event, or while model calls are off.
func (self *Ingest) captureHookModelCallWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	if event.Kind != HookEventModelCall || !self.settings.ModelCalls {
		return
	}
	call, ok := codexModelCall(payload)
	if !ok {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return
	}
	self.captureModelCallWithLock(ctx, run, redactor, call, sidecar.RecordCoverageSourceHooks)
}

// The telemetry receiver: its handler, the token its callers hold, and what it refused. Safe for concurrent use.
type IngestTelemetry struct {
	ingest *Ingest
	token  []byte

	stateLock    sync.Mutex
	refusedCount int
	droppedCount int
	limitedCount int
	// exports left, refilled at Ingest.TelemetryRequestRate up to its burst
	requestTokens float64
	// when requestTokens was last refilled
	requestRefillTime time.Time
}

// A receiver over ingest whose callers must hold token, the exporter settings' bearer value (§16.18; I-17), its
// request bucket full.
func NewIngestTelemetry(ingest *Ingest, token []byte) *IngestTelemetry {
	return &IngestTelemetry{
		ingest:            ingest,
		token:             append([]byte(nil), token...),
		requestTokens:     float64(ingest.settings.TelemetryRequestRate.Burst),
		requestRefillTime: ingest.clock.Now(),
	}
}

// What a receiver refused, dropped and held back.
type IngestTelemetryCounts struct {
	// Requests refused 401: no token or another, or the token for anything but model calls.
	Refused int `json:"refused,omitempty"`
	// Exports that could not be read whole, and calls naming no live run, each a gap.
	Dropped int `json:"dropped,omitempty"`
	// Exports answered 429, past Ingest.TelemetryRequestRate.
	Limited int `json:"limited,omitempty"`
}

// The receiver's counts so far.
func (self *IngestTelemetry) Counts() IngestTelemetryCounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return IngestTelemetryCounts{Refused: self.refusedCount, Dropped: self.droppedCount, Limited: self.limitedCount}
}

// OTLP/HTTP JSON's logs export, the fields this receiver reads.
type otlpLogsExport struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []*otlpAttribute `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				TimeUnixNano string           `json:"timeUnixNano"`
				Body         *otlpValue       `json:"body"`
				Attributes   []*otlpAttribute `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type otlpAttribute struct {
	Key   string     `json:"key"`
	Value *otlpValue `json:"value"`
}

// An OTLP AnyValue: int64 and uint64 travel as strings in OTLP JSON.
type otlpValue struct {
	StringValue *string          `json:"stringValue"`
	IntValue    *json.RawMessage `json:"intValue"`
	DoubleValue *float64         `json:"doubleValue"`
	// Keep the other arms for type attribution without interpreting their contents.
	BoolValue          *json.RawMessage `json:"boolValue"`
	BytesValue         *json.RawMessage `json:"bytesValue"`
	ArrayValue         *json.RawMessage `json:"arrayValue"`
	KvlistValue        *json.RawMessage `json:"kvlistValue"`
	ProfileStringIndex *json.RawMessage `json:"stringValueStrindex"`
}

func (self *otlpValue) text() string {
	switch {
	case self == nil:
		return ""
	case self.StringValue != nil:
		return *self.StringValue
	case self.IntValue != nil:
		return strings.Trim(string(*self.IntValue), `"`)
	case self.DoubleValue != nil:
		return strconv.FormatFloat(*self.DoubleValue, 'f', -1, 64)
	}
	return ""
}

func (self *otlpValue) number() float64 {
	value, err := strconv.ParseFloat(self.text(), 64)
	if err != nil || value < 0 || math.IsInf(value, 0) || math.IsNaN(value) {
		return 0
	}
	return value
}

// The attributes by key, the first of a key standing.
func otlpAttributes(attributes []*otlpAttribute) map[string]*otlpValue {
	values := map[string]*otlpValue{}
	for _, attribute := range attributes {
		if attribute == nil || attribute.Value == nil {
			continue
		}
		if _, ok := values[attribute.Key]; !ok {
			values[attribute.Key] = attribute.Value
		}
	}
	return values
}

// The first of keys a record names.
func otlpFirst(values map[string]*otlpValue, keys ...string) *otlpValue {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			return value
		}
	}
	return nil
}

// The harness named by a resource's service.name when its only populated AnyValue arm is a string.
func otlpHarness(resource map[string]*otlpValue) string {
	service := resource["service.name"]
	if service == nil || service.StringValue == nil || service.IntValue != nil || service.DoubleValue != nil ||
		service.BoolValue != nil || service.BytesValue != nil || service.ArrayValue != nil || service.KvlistValue != nil ||
		service.ProfileStringIndex != nil {
		return ""
	}
	return harnessOfOtlpName(*service.StringValue)
}

// One record's call and session, false for a record that is no model call.
func otlpModelCall(record map[string]*otlpValue, body *otlpValue, timeUnixNano string) (*ingestModelCall, string, bool) {
	event := otlpFirst(record, "event.name").text()
	if event == "" {
		event = body.text()
	}
	usage := otlpFirst(record, "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens") != nil
	if !usage && event != "api_request" && !strings.HasSuffix(event, ".api_request") {
		return nil, "", false
	}
	call := &ingestModelCall{
		model:           otlpFirst(record, "gen_ai.request.model", "model").text(),
		provider:        otlpFirst(record, "gen_ai.provider.name", "gen_ai.system").text(),
		requestId:       otlpFirst(record, "gen_ai.response.id", "request_id").text(),
		inputTokens:     uint64(otlpFirst(record, "gen_ai.usage.input_tokens", "input_tokens").number()),
		outputTokens:    uint64(otlpFirst(record, "gen_ai.usage.output_tokens", "output_tokens").number()),
		cacheReadTokens: uint64(otlpFirst(record, "cache_read_tokens").number()),
		cacheWrite:      uint64(otlpFirst(record, "cache_creation_tokens").number()),
		microUsd:        uint64(math.Round(otlpFirst(record, "cost_usd").number() * 1_000_000)),
		durationMillis:  uint32(min(otlpFirst(record, "duration_ms").number(), math.MaxUint32)),
	}
	if nanos, err := strconv.ParseInt(timeUnixNano, 10, 64); err == nil && 0 < nanos {
		call.startedMillis = nanos / 1_000_000
	}
	session := otlpFirst(record, "session.id", "gen_ai.conversation.id").text()
	return call, session, true
}

// One model call an export holds, with the harness and session it names.
type otlpExportCall struct {
	harness string
	session string
	call    *ingestModelCall
}

// The model calls an export holds, in order: every other record, and every Codex record (see the file header), passed
// over.
func otlpExportCalls(export *otlpLogsExport) []*otlpExportCall {
	calls := []*otlpExportCall{}
	for _, resourceLogs := range export.ResourceLogs {
		harness := otlpHarness(otlpAttributes(resourceLogs.Resource.Attributes))
		if mcpHarnesses[harness].otlpPassedOver {
			// its calls come from its own hook alone, such as Codex's PostModelRequest (QD-835)
			continue
		}
		for _, scopeLogs := range resourceLogs.ScopeLogs {
			for _, record := range scopeLogs.LogRecords {
				call, session, ok := otlpModelCall(otlpAttributes(record.Attributes), record.Body, record.TimeUnixNano)
				if ok {
					calls = append(calls, &otlpExportCall{harness: harness, session: session, call: call})
				}
			}
		}
	}
	return calls
}

// The OTLP/HTTP JSON logs handler: the caller authenticated, the request held to the token's scope and rate, the
// export read whole, each model call captured on its run, every other record passed over. See the file header.
func (self *IngestTelemetry) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// the token first, so a caller without it learns nothing of what the listener takes
		if !self.authenticated(request) {
			self.refuse(writer)
			return
		}
		ingest := self.ingest
		if request.URL.Path != ingestTelemetryLogsPath || request.Method != http.MethodPost || !ingest.settings.ModelCalls {
			self.refuse(writer)
			return
		}
		if !self.admit() {
			self.count(&self.limitedCount)
			writer.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ctx := request.Context()
		limit := ingest.settings.TelemetryByteCount
		body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
		export := &otlpLogsExport{}
		if err == nil && limit < int64(len(body)) {
			err = errors.New("past the cap")
		}
		if err == nil {
			err = json.Unmarshal(body, export)
		}
		if err != nil {
			self.dropped(ctx, "")
			// answered as taken, so the exporter does not send the same bytes again
			writer.WriteHeader(http.StatusOK)
			writer.Write([]byte("{}"))
			return
		}
		calls := otlpExportCalls(export)
		if len(calls) == 0 {
			// the token adds model calls alone
			self.refuse(writer)
			return
		}
		for _, call := range calls {
			if !self.capture(ctx, call.harness, call.session, call.call) {
				self.dropped(ctx, call.harness)
			}
		}
		writer.WriteHeader(http.StatusOK)
		writer.Write([]byte("{}"))
	})
}

// A request refused 401, nothing recorded.
func (self *IngestTelemetry) refuse(writer http.ResponseWriter) {
	self.count(&self.refusedCount)
	writer.WriteHeader(http.StatusUnauthorized)
}

// Takes one export from the request bucket, false past the rate: Ingest.TelemetryRequestRate.Burst, refilled at Count
// an Interval on the ingest's clock.
func (self *IngestTelemetry) admit() bool {
	rate := self.ingest.settings.TelemetryRequestRate
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.ingest.clock.Now()
	if elapsed := now.Sub(self.requestRefillTime); 0 < elapsed && 0 < rate.Interval {
		self.requestTokens += float64(rate.Count) * float64(elapsed) / float64(rate.Interval)
		if float64(rate.Burst) < self.requestTokens {
			self.requestTokens = float64(rate.Burst)
		}
		self.requestRefillTime = now
	}
	if self.requestTokens < 1 {
		return false
	}
	self.requestTokens -= 1
	return true
}

// Whether the request carries the token: `Authorization: Bearer <token>`, compared in constant time.
func (self *IngestTelemetry) authenticated(request *http.Request) bool {
	presented, ok := strings.CutPrefix(request.Header.Get("Authorization"), harnessTelemetryBearerScheme)
	if !ok || len(self.token) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), self.token) == 1
}

func (self *IngestTelemetry) count(counter *int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	*counter += 1
}

// A model call on the live run of harness and session: false when none is live.
func (self *IngestTelemetry) capture(ctx context.Context, harness string, session string, call *ingestModelCall) bool {
	if harness == "" || session == "" {
		return false
	}
	ingest := self.ingest
	var run *ingestRun
	for _, candidate := range ingest.liveRuns() {
		candidate.runLock.Lock()
		if candidate.state.Harness == harness && candidate.state.SessionId == session && candidate.state.EndedMillis == 0 {
			// held for the capture below
			run = candidate
			break
		}
		candidate.runLock.Unlock()
	}
	if run == nil {
		return false
	}
	defer run.runLock.Unlock()
	defer ingest.saveRunWithLock(run)
	redactor, err := ingest.redactor(run.network)
	if err != nil {
		ingest.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return true
	}
	ingest.captureModelCallWithLock(ctx, run, redactor, call, sidecar.RecordCoverageSourceTelemetry)
	return true
}

// A dropped export: a missed_event gap on the live runs of harness, or on every live run where harness is unknown.
func (self *IngestTelemetry) dropped(ctx context.Context, harness string) {
	self.count(&self.droppedCount)
	ingest := self.ingest
	for _, run := range ingest.liveRuns() {
		matches := func() bool {
			run.runLock.Lock()
			defer run.runLock.Unlock()
			return run.state.EndedMillis == 0 && (harness == "" || run.state.Harness == harness)
		}()
		if matches {
			ingest.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		}
	}
}

// The runs this process holds, each read under its own lock by the caller.
func (self *Ingest) liveRuns() []*ingestRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runs := []*ingestRun{}
	for _, run := range self.runs {
		runs = append(runs, run)
	}
	return runs
}
