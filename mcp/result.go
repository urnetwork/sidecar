//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What every tool result carries (D-MCP-13, §16.6's prompt injection, I-9): its data inside one envelope whose
// fields tag it,
//
//	{"trust": "own" | "member" | "untrusted", "source": "...", "metered_bytes": n, "marker_broken": true?,
//	 "done_before": "<RFC 3339>"?, "offline": {"holder": "...", "holder_id": "...", "since_millis": n}?, "data": {...}}
//
// in structuredContent, and, with Content left empty, one TextContent of the same JSON, the typed handler's form
// (go-sdk mcp/server.go:398-442), so a client of any version reads the same tagged data. trust is the lowest the
// handler reports: its own sidecar's data, a member's, or untrusted; source names where it came from, ids only
// (I-13). Untrusted strings sit between the fixed markers, inside the strings:
//
//	BEGIN UNTRUSTED DATA
//	...
//	END UNTRUSTED DATA
//
// A literal marker inside the data would close the fence early, so Fence breaks every run of either marker's words,
// in any case, by joining them with underscores, and the result says marker_broken (MCP.md's reading 7).
//
// Taint comes before data (D-MCP-16): Untrusted taints the call's run, write-ahead and fsynced, before it lowers the
// result's trust, and fails when the taint fails; the framework refuses a result holding fenced text whose trust is
// not untrusted, or whose run does not read tainted.
//
// The installed catalog reports metered_bytes through McpMeter. A compatible Community file read instead reports
// its verified relay octets, or null for incomplete evidence. Neither result changes the debit (§20).
//
// On Community a result read from this device's cache while the store's holder is away carries offline {holder,
// holder_id, since_millis} (§16.5's offline row, D-MCP-36): SetOffline, which the evs tools call from the read's own
// EvsFileInfo.Offline, so the agent reads that the data is the cache's as of its fetch, and its holder's to refresh.
//
// call_read says what of the call was read another way than it was written (sidecar.ToolReading), in the schema's names
// and fixed words, so that the agent knows what was done.
//
// done_before says that an approved action of the call was done at that time, before the call, and not done again
// (McpCall.noteUse): the data is then its answer from the approval's record. A handler that passes the gate notes its
// outcome, so no agent reads "written" or "sent" as done now, and every tool that can act declares the field. Not
// socket_listen, which registers its listen in every call, under the grant that stands.
//
// A result past SidecarMcpSettings.ResultByteCount keeps its tags and drops its data for the ur:// resource that holds
// it: a resource_link from 2025-06-18 on, else a text naming the resource, by the session's negotiated version, since
// go-sdk rewrites nothing for an older session (D-MCP-13). The declared outputSchema allows both forms.
//
// A result whose data the record must not keep, a web search's (DESIGN-COMPUTE §24.9), carries its stub
// (RecordStub), which the call sink records in place of the result (C-31).
//
// Data carrying DESIGN-COMPUTE §25.10's limited_use mark, a limited_use service's result or a version a marked run
// wrote, leaves only for a session whose harness process holds a run handle at the gateway (§25.10's Over MCP, §8.9),
// so the router checks each of its model calls against the mark: MarkLimitedUse asks the network
// (McpGatewayHandleNetwork), then marks the call's run and every run its taint reaches, write-ahead and fsynced, as
// Untrusted taints them, before the handler reads such data into the result; any other session gets service_model, and
// the framework refuses a result marked so whose run does not read marked.
//
// What an untrusted result puts in front of the model is the run's input for the safety classifier (DESIGN-COMPUTE
// §27.6; SAFE-M13-04), on a network whose sidecar keeps them (McpSafetyNetwork, *sidecar.Sidecar's SafetyInputs):
// Untrusted covers its read as soon as its taint stands, and the envelope registers each string of the data that holds
// a fence, whole, markers and all, as the model reads it, at its RFC 6901 pointer into the data, or the whole data
// where an untrusted result fences none. Each is held by hash and size, a web search's stub as a stub, since what the
// call sink records of a result is its own business. On a network that keeps none, the read goes uncovered, and each
// later taint-driven approval of the run asks, inputs_unknown.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
)

// How far a result's data is trusted, lowest first.
type McpTrust string

const (
	// This sidecar's own data.
	McpTrustOwn McpTrust = "own"
	// What a member wrote.
	McpTrustMember McpTrust = "member"
	// Outside mail, outside files, a tainted run's writes, flagged entries, untrusted hits, directory prose (§16.6).
	McpTrustUntrusted McpTrust = "untrusted"
)

// The fixed markers around untrusted text (§16.6).
const (
	McpUntrustedBegin = "BEGIN UNTRUSTED DATA"
	McpUntrustedEnd   = "END UNTRUSTED DATA"
)

// The first protocol version with resource_link content (D-MCP-13). Versions are dates, so they order as strings.
const mcpResourceLinkVersion = "2025-06-18"

// A marker's words with any whitespace between them, in any case, which Fence breaks inside data, and the whitespace
// it replaces.
var (
	mcpMarkerPattern      = regexp.MustCompile(`(?i)(BEGIN|END)\s+UNTRUSTED\s+DATA`)
	mcpMarkerSpacePattern = regexp.MustCompile(`\s+`)
)

// One call's result: what the handler reports of its data. Safe for concurrent use, since a handler may fill parts
// of a result on goroutines of its own.
type McpResult struct {
	call *McpCall

	stateLock    sync.Mutex
	trust        McpTrust
	source       string
	resource     string
	fenced       bool
	markerBroken bool
	tainted      bool
	// MarkLimitedUse marked the call's run (DESIGN-COMPUTE §25.10)
	limitedUse bool
	// what the record keeps in place of the result, set by RecordStub
	recordStub []byte
	stubbed    bool
	// SetOffline's holder, nil for data the store served
	offline *McpHolderOffline
	// A compatible Community read supplies its own measurement, even when incomplete.
	evsRead *mcpEvsReadReport
	// UnderReadFloor's: what held as the tool began, nil for a tool that reads nothing of the network's, and what a
	// tool that has acted answers where it holds no longer
	readFloor    *mcpReadBinding
	readFloorRan *McpError
	// the bytes behind each value the data holds encoded (Encoded)
	encoded [][]byte
	// what of the call was read another way than it was written
	callRead string
}

// The store's holder a Community result or refusal names while it is away (§16.5's offline row, D-MCP-36): its config
// device name, "" where this device has not read it, its sidecar_id, and since when it is away, "" where unknown.
// The holder is the person's own device, which the agent may name to them as "on <holder>, offline".
type McpHolderOffline struct {
	Holder   string `json:"holder"`
	HolderId string `json:"holder_id"`
	Since    string `json:"since,omitempty"`
	// Since, which McpError.zoned writes in a call's zone.
	since time.Time
}

// The holder offline names: an *EvsOfflineRead's or an *EvsHolderOfflineError's, its id "" where none was heard.
func mcpHolderOffline(holderId sidecar.Id, holder string, since time.Time, zone *sidecar.TimeZone) *McpHolderOffline {
	offline := &McpHolderOffline{Holder: holder, Since: zone.TimeText(since), since: since}
	if holderId != (sidecar.Id{}) {
		offline.HolderId = holderId.String()
	}
	return offline
}

// A fresh result of call, its trust own.
func newMcpResult(call *McpCall) *McpResult {
	return &McpResult{call: call, trust: McpTrustOwn}
}

// Notes how the call was read, for the envelope.
func (self *McpResult) setCallRead(note string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callRead = note
}

// Names where the data came from, ids only (I-13).
func (self *McpResult) SetSource(source string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.source = source
}

// Sets what the record keeps of the call in place of its result (DESIGN-COMPUTE §24.9, CONTRACTS C-31): a web search's
// stub, §21.6's, which the call sink records instead of the result, so the result's text is nowhere in the record. A
// call whose result sets one is recorded whatever its tier.
func (self *McpResult) RecordStub(stub []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.recordStub = append([]byte{}, stub...)
	self.stubbed = true
}

// The stub RecordStub set, and whether one was.
func (self *McpResult) recordStubBytes() ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.recordStub, self.stubbed
}

// Names the ur:// resource that holds the whole result, which an over-limit result links to instead.
func (self *McpResult) SetResource(uri string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.resource = uri
}

// Notes that the data came from this device's cache while the store's holder was away (EvsFileInfo.Offline): the
// envelope carries offline naming the holder. Nil notes nothing.
func (self *McpResult) SetOffline(read *sidecar.EvsOfflineRead) {
	if read == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offline = mcpHolderOffline(read.HolderId, read.Holder, read.Since, self.call.timeZone())
}

// Lowers the trust to member, for data another member wrote.
func (self *McpResult) Member() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.trust == McpTrustOwn {
		self.trust = McpTrustMember
	}
}

// Taints the call's run, write-ahead (D-MCP-16), then lowers the trust to untrusted. A handler calls it before it
// reads any untrusted data into the result, and fails when it fails: nothing untrusted returns from an untainted run.
func (self *McpResult) Untrusted(ctx context.Context) error {
	if self.call == nil {
		return errMcpNoCall
	}
	// the read the taint stands for, covered before the taint counts it, so an action decided meanwhile, which no text of
	// this read can have shaped, does not find the run a read short: the envelope registers what it put in front of the
	// model, and a call that fails from here put nothing there
	inputs := self.safetyInputs()
	if inputs != nil {
		inputs.Cover(self.call.RunId, 1)
	}
	if err := self.call.Taint(ctx, sidecar.RunTaintUntrustedData); err != nil {
		if inputs != nil {
			inputs.MarkUnknown(self.call.RunId, "the taint of an untrusted read did not persist")
		}
		return errMcpTaintFailed
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.trust = McpTrustUntrusted
	self.tainted = true
	return nil
}

// A network that can say whether a harness process holds a run handle at its gateway (DESIGN-COMPUTE §8.9, §25.10):
// *sidecar.Sidecar is one, on the legs that run the gateway. A network that is none serves no result carrying the
// limited_use mark.
type McpGatewayHandleNetwork interface {
	GatewayRunHandleHeld(process sidecar.ProcessIdentity) (bool, error)
}

// What MarkLimitedUse answers: service_model to a session whose model calls do not reach the gateway, and a failure
// where the mark could not be written; and the framework's refusal of a result marked so whose run reads unmarked.
var (
	errMcpServiceModel = NewMcpError(McpCodeRefused, "service_model: this result carries a connected service's limited_use "+
		"mark, which reaches only a harness whose model calls pass the ur gateway, where each is checked against it: run ur "+
		"status in your own terminal for the command that sets this harness to the gateway", false)
	errMcpMarkFailed         = NewMcpError(McpCodeFailed, "the run's mark could not be written, so nothing that carries it is returned", true)
	errMcpUnmarkedLimitedUse = NewMcpError(McpCodeFailed, "the tool returned data carrying the limited_use mark without "+
		"marking its run", false)
)

// Marks the call's run, and every run of a harness above its session, with DESIGN-COMPUTE §25.10's limited_use mark
// for good, write-ahead (D-MCP-16), then notes the result as carrying it. A handler calls it before it reads a
// limited_use service's result, or anything carrying the mark, into the result, and fails when it fails:
// service_model unless the session's harness process holds a run handle at the gateway and the call acts in one of
// that process's runs, so the router checks each of its model calls against the mark (§25.10's Over MCP); a session no
// hook has bound is refused so, its placeholder being no run the gateway's union reads; a failure where any run's mark
// could not be written. Nothing carrying the mark returns otherwise.
func (self *McpResult) MarkLimitedUse(ctx context.Context) error {
	if self.call == nil {
		return errMcpNoCall
	}
	if !self.call.gatewayHandleHeld() || !self.call.inHarnessRun(ctx) {
		return errMcpServiceModel
	}
	if err := self.call.Mark(ctx, sidecar.RunMarkLimitedUse); err != nil {
		return errMcpMarkFailed
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.limitedUse = true
	return nil
}

// Whether the session's harness process holds a run handle at the call's network's gateway: false for a network that
// cannot say, a session whose harness process is not known, and grants that do not read.
func (self *McpCall) gatewayHandleHeld() bool {
	network, ok := self.Network.(McpGatewayHandleNetwork)
	if !ok || self.Session == nil || !self.Session.caller.harness.Known() {
		return false
	}
	held, err := network.GatewayRunHandleHeld(self.Session.caller.harness)
	return err == nil && held
}

// Whether the call acts in a run of its session's harness process, the runs the gateway's union over that process's
// handle reads (§8.9): a session no hook has bound acts in a placeholder, which a coverage lapse's taint may give a file
// but no union reads, so a mark there would never reach the router.
func (self *McpCall) inHarnessRun(ctx context.Context) bool {
	if self.Session == nil || !self.Session.caller.harness.Known() {
		return false
	}
	runs, err := self.Network.Runs()
	if err != nil {
		return false
	}
	binder := self.Session.server.binder
	index, err := binder.indexFor(ctx, runs)
	if err != nil {
		return false
	}
	return slices.Contains(binder.processRuns(index, self.Session.caller.harness), self.RunId)
}

// Marks the call's run, and every run of a harness above its session, in whichever hosted network, with mark, each
// fsynced: the runs one taint reaches (McpCall.Taint), so a harness process's runs share the mark as they share taint (DESIGN-COMPUTE §8.9,
// §25.10). Every member is tried; the answer joins their failures, and fails for a run no file holds.
func (self *McpCall) Mark(ctx context.Context, mark string) error {
	runs, err := self.Network.Runs()
	if err != nil {
		return err
	}
	members := self.members
	if len(members) == 0 {
		members = []sidecar.Id{self.RunId}
	}
	errs := []error{}
	for _, member := range members {
		errs = append(errs, runs.Mark(ctx, member, mark))
	}
	if self.Session != nil {
		errs = append(errs, markBeside(ctx, self.Network, self.Session.caller, mark))
	}
	return errors.Join(errs...)
}

// Whether the call's run carries DESIGN-COMPUTE §25.10's limited_use mark, failing closed (sidecar.RunMarksLimitedUse):
// true where its store cannot answer and where its marks do not read, an unbound session's placeholder among them.
// What the call's writes seal as their push's bit.
func (self *McpCall) LimitedUse() bool {
	runs, err := self.Network.Runs()
	if err != nil {
		return true
	}
	if sidecar.RunMarksLimitedUse(runs.Marks(self.RunId)) {
		return true
	}
	if self.Session == nil {
		return false
	}
	// the same session's run in another network, which a mark reached before this one opened
	beside, err := runsBeside(context.Background(), self.Network, self.Session.caller)
	return err != nil || slices.ContainsFunc(beside, func(run *sidecar.CallerRun) bool { return sidecar.RunMarksLimitedUse(run.Runs.Marks(run.RunId)) })
}

// A network whose sidecar keeps its runs' untrusted inputs for the safety classifier (DESIGN-COMPUTE §27.6):
// *sidecar.Sidecar is one. A network that is none registers nothing, so its runs' taint-driven approvals go to a
// person, inputs_unknown.
type McpSafetyNetwork interface {
	SafetyInputs() (*sidecar.SafetyInputs, error)
}

// The call's network's safety inputs, nil where it keeps none.
func (self *McpResult) safetyInputs() *sidecar.SafetyInputs {
	if self.call == nil {
		return nil
	}
	network, ok := self.call.Network.(McpSafetyNetwork)
	if !ok {
		return nil
	}
	inputs, err := network.SafetyInputs()
	if err != nil {
		return nil
	}
	return inputs
}

// Registers what an untrusted result's data puts in front of the model as the call's run's inputs (see the file
// comment).
func (self *McpResult) registerSafetyInputs(data json.RawMessage, stubbed bool) {
	inputs := self.safetyInputs()
	if inputs == nil {
		return
	}
	held := sidecar.SafetyInputHeldHash
	if stubbed {
		held = sidecar.SafetyInputHeldStub
	}
	inputs.Register(self.call.RunId, mcpUntrustedItems(data, held)...)
}

// The untrusted items of a result's data: each string holding a fence's begin marker, whole, at its RFC 6901 pointer,
// in the order a walk of the data with its keys sorted meets them; or the whole data, at the empty pointer, where none
// does.
func mcpUntrustedItems(data json.RawMessage, held sidecar.SafetyInputHeld) []*sidecar.SafetyInputItem {
	items := []*sidecar.SafetyInputItem{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err == nil {
		var walk func(pointer string, value any)
		walk = func(pointer string, value any) {
			switch typed := value.(type) {
			case string:
				if strings.Contains(typed, McpUntrustedBegin) {
					items = append(items, &sidecar.SafetyInputItem{Pointer: pointer, Text: typed, Held: held})
				}
			case []any:
				for i, element := range typed {
					walk(pointer+"/"+strconv.Itoa(i), element)
				}
			case map[string]any:
				keys := make([]string, 0, len(typed))
				for key := range typed {
					keys = append(keys, key)
				}
				slices.Sort(keys)
				for _, key := range keys {
					walk(pointer+"/"+mcpPointerToken(key), typed[key])
				}
			}
		}
		walk("", value)
	}
	if len(items) == 0 {
		items = append(items, &sidecar.SafetyInputItem{Text: string(data), Held: held})
	}
	return items
}

// key as an RFC 6901 reference token: "~" as "~0", "/" as "~1".
func mcpPointerToken(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// text between the fixed markers, each run of a marker's words inside it broken, for an untrusted string field.
func (self *McpResult) Fence(text string) string {
	broken := mcpMarkerPattern.ReplaceAllStringFunc(text, func(run string) string {
		return mcpMarkerSpacePattern.ReplaceAllString(run, "_")
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fenced = true
	if broken != text {
		self.markerBroken = true
	}
	return McpUntrustedBegin + "\n" + broken + "\n" + McpUntrustedEnd
}

// Keep the integer form for legacy readers and size checks. The wire form always writes the key, including
// when a compatible read lacks complete evidence. Both forms have the same tags and field order.
type mcpResultEnvelope = mcpEnvelope[int64]
type mcpWireEnvelope = mcpEnvelope[*int64]

type mcpEnvelope[Count int64 | *int64] struct {
	Trust        McpTrust `json:"trust"`
	Source       string   `json:"source"`
	MeteredBytes Count    `json:"metered_bytes"`
	MarkerBroken bool     `json:"marker_broken,omitempty"`
	// When an approved action of the call was done, where that was before the call, RFC 3339 (McpCall.noteUse)
	DoneBefore string `json:"done_before,omitempty"`
	// What of the call was read another way than it was written
	CallRead string `json:"call_read,omitempty"`
	// Community data read from the cache while the store's holder is away (SetOffline)
	Offline *McpHolderOffline `json:"offline,omitempty"`
	Data    json.RawMessage   `json:"data,omitempty"`
	// An over-limit result's: no data, and the resource that holds it.
	Truncated bool   `json:"truncated,omitempty"`
	Resource  string `json:"resource,omitempty"`
}

// The envelope of data under the result's tags, refusing fenced text that is not untrusted from a tainted run. An
// untrusted result's data is registered as its run's inputs before the envelope goes out.
func (self *McpResult) envelope(data json.RawMessage, meteredBytes int64) (*mcpWireEnvelope, error) {
	envelope, untrusted, stubbed, err := func() (*mcpWireEnvelope, bool, bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.fenced && (self.trust != McpTrustUntrusted || !self.tainted) {
			return nil, false, false, errMcpUntaintedUntrust
		}
		if self.trust == McpTrustUntrusted && (self.call == nil || !self.call.Tainted()) {
			return nil, false, false, errMcpUntaintedUntrust
		}
		if self.limitedUse && (self.call == nil || !self.call.LimitedUse()) {
			return nil, false, false, errMcpUnmarkedLimitedUse
		}
		count := &meteredBytes
		if self.evsRead != nil {
			count = self.evsRead.relayBytes()
		}
		return &mcpWireEnvelope{
			Trust:        self.trust,
			Source:       self.source,
			MeteredBytes: count,
			MarkerBroken: self.markerBroken,
			DoneBefore:   self.call.doneBefore(),
			CallRead:     self.callRead,
			Offline:      self.offline,
			Data:         data,
		}, self.trust == McpTrustUntrusted, self.stubbed, nil
	}()
	if err != nil {
		return nil, err
	}
	if untrusted {
		self.registerSafetyInputs(data, stubbed)
	}
	return envelope, nil
}

// Gives the framework's credential check the bytes behind a value the result's data holds in an encoding, as a file
// answered in base64: a credential or a token among them shows in no form a rule reads (I-7).
func (self *McpResult) Encoded(raw []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.encoded = append(self.encoded, raw)
}

// What Encoded was given.
func (self *McpResult) encodedBytes() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.encoded)
}

// The resource an over-limit result names.
func (self *McpResult) resourceUri() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.resource
}

// A call's metered-bytes counter, which its context carries.
type mcpMeter struct {
	byteCount atomic.Int64
}

// The context key of a call's meter.
type mcpMeterContextKey struct{}

// Adds byteCount to the bytes the call in ctx reports as metered_bytes: what an evs or mail call debited (§20), which
// it reports here once its own debit is done. Nothing outside a tool call.
func McpMeter(ctx context.Context, byteCount int64) {
	if meter, ok := ctx.Value(mcpMeterContextKey{}).(*mcpMeter); ok && 0 < byteCount {
		meter.byteCount.Add(byteCount)
	}
}

// A context whose calls to McpMeter count into meter.
func withMcpMeter(ctx context.Context, meter *mcpMeter) context.Context {
	return context.WithValue(ctx, mcpMeterContextKey{}, meter)
}

// The protocol version a request's session negotiated: the request's _meta at 2026-07-28, which has no initialize,
// else the session's initialize. Empty when neither says, which shapes as the oldest version.
func mcpProtocolVersion(request *gomcp.CallToolRequest) string {
	if request == nil {
		return ""
	}
	if request.Params != nil {
		if version, ok := request.Params.GetMeta()[gomcp.MetaKeyProtocolVersion].(string); ok && version != "" {
			return version
		}
	}
	if request.Session != nil {
		if params := request.Session.InitializeParams(); params != nil {
			return params.ProtocolVersion
		}
	}
	return ""
}

// The CallToolResult for an envelope: its JSON as structuredContent and as the one TextContent, or past byteLimit the
// tags alone with a link to resource, as the version takes it. errMcpTooLarge for an over-limit result with no
// resource.
func mcpShapeResult(envelope *mcpWireEnvelope, version string, byteLimit int, resource string) (*gomcp.CallToolResult, []byte, error) {
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return nil, nil, errMcpAnswerFailed
	}
	if byteLimit < len(encoded) && envelope.CallRead != "" {
		// a page that was cut to just fit keeps its data, and the note goes
		unnoted := *envelope
		unnoted.CallRead = ""
		envelope = &unnoted
		if encoded, err = json.Marshal(envelope); err != nil {
			return nil, nil, errMcpFailed
		}
	}
	if len(encoded) <= byteLimit {
		return &gomcp.CallToolResult{
			StructuredContent: json.RawMessage(encoded),
			Content:           []gomcp.Content{&gomcp.TextContent{Text: string(encoded)}},
		}, encoded, nil
	}
	if resource == "" {
		return nil, nil, errMcpTooLarge
	}
	truncated := *envelope
	truncated.Data = nil
	truncated.Truncated = true
	truncated.Resource = resource
	truncatedEncoded, err := json.Marshal(&truncated)
	if err != nil {
		return nil, nil, errMcpAnswerFailed
	}
	result := &gomcp.CallToolResult{StructuredContent: json.RawMessage(truncatedEncoded)}
	if mcpResourceLinkVersion <= version {
		result.Content = []gomcp.Content{&gomcp.ResourceLink{
			URI:         resource,
			Name:        "result",
			Description: "the whole result, too large to return in the call",
			MIMEType:    "application/json",
		}}
	} else {
		result.Content = []gomcp.Content{&gomcp.TextContent{
			Text: "the result is too large to return in the call; read the resource " + resource + ": " + string(truncatedEncoded),
		}}
	}
	return result, truncatedEncoded, nil
}
