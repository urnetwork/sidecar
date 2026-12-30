//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The gateway's recorder (DESIGN-COMPUTE §8.9, §24.8, §6.8, IC-19; R-GW-6, D-GW-2; Q-CTXH-6; GW-M12-06):
// GatewayCallRecorder, the GatewayRecorder the fronts call at IC-19's two points (gateway_record_seam.go), over each
// call's network's session recorder (CTXH's SessionGatewayRecorder, session_gateway.go) and INFER's model_call builder
// (InferModelCall, infer_record.go):
//
//	begin     the call's model resolved in the network router's catalog by its name and the request's effort, as the
//	          router resolved it, and the request's new items journaled into the run its binding names, under the
//	          union the router checked (SessionGatewayRecorder.Begin), deduplicated against what the run holds by
//	          CTXH's chain matching, so a long session adds only each call's new items; a call whose model does not
//	          resolve, whose network gives no record writer, or whose items do not journal is refused, so it never
//	          goes upstream unrecorded (IC-19, R-GW-6)
//	items     each response item journaled before the front sends the event that completes it, answering its node
//	end       the session call ended, its CallContext the model_call's; then the model_call entry itself, source
//	          observed, in the binding's run and agent: the canonical name the call ran under, the provider, the call's
//	          request id, its usage and, for a remote call, the broker's charge as reported_micro_usd, its route, and
//	          for a TEE call the attestation the device verified with its attested platform (§6.8). A failed call that
//	          never reached a model (no usage, no attestation, no item: refused at the router's dispatch, or a TEE
//	          that did not verify) writes none, its request's items journaled as what was asked; a model_call the
//	          record cannot hold is the run's missed_event gap. A context the record's rule does not hold (no input
//	          node, a renderer this build does not hold) leaves the model_call without one, read like a call before
//	          CO-25's history
//	request   a call's request id is the response id the front gave it (resp_…, chatcmpl-…): the one id its harness
//	          knows it by, the gateway being its provider, so the id its hooks and telemetry report; CTXH's index keeps
//	          it, and a hook's model_call for it merges with the gateway's, keeping the gateway's counts
//	          (Sidecar.SessionGatewayHookModelCall, which mcp's ingest asks before it writes one, mcp/ingest_model.go)
//	cut       after a crash, a call the kept file names cut (gateway_kept.go): its model_call, by the model as
//	          resolved now, with no usage and no attestation, since the kept file holds neither, and no context, since
//	          it names no input node; the run's downtime gap for the rest of its output. Its retry is a new call
//	taint     a bound call's entries carry its run's taint, the union the router checked, which the session recorder
//	          takes write-ahead; an unbound call's run is tainted from its start and every entry of it read untrusted
//	          to continue, fork and record_query (D-CTXH-9, QD-1445)
//
// Nothing recorded is read back to answer a call (D-GW-2), and the recorder sees no token. Hooks, telemetry and
// transcripts stay as DESIGN §16.7 has them beside the gateway's entries (Q-CTXH-6).
//
// Safe for concurrent use: a call's steps come from one goroutine, the session recorder orders a run's calls, and the
// record's writer is safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A call the recorder refuses to begin: it cannot be recorded as R-GW-6 asks, so it is not sent.
var ErrGatewayRecordUnavailable = errors.New("gateway call not recordable")

// What the recorder reads of a call's network beside what the fronts read: its session recorder, its record's writer,
// its router's catalog and its run files. *Sidecar is one.
type GatewayRecordNetwork interface {
	SessionGatewayRecorder() (*SessionGatewayRecorder, error)
	GatewayRecordWriter() (RecordWriter, error)
	InferRouter() (InferRouter, error)
	Runs() (*RunStore, error)
}

// The network's record writer, which the gateway's model_call entries go through: the one its session entries go
// through too, so each call's model_call carries its riding entries' push (§24.5).
func (self *Sidecar) GatewayRecordWriter() (RecordWriter, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return record.Writer(), nil
}

// Whether the network's gateway answered requestId within its index's window, for a hook's or telemetry's model_call
// of harness in runId (§8.9's merge, §24.8's coverage row): true merges the hook's entry with the gateway's, which then
// stands alone with its counts; false counts the run's context_partial gap and names harness for ur status
// (SessionGatewayRecorder.HookModelCall). An error where the network's gateway recorder does not build, so no gateway
// call of it was recorded here: the hook's entry stands as DESIGN §16.7 has it.
func (self *Sidecar) SessionGatewayHookModelCall(ctx context.Context, harness string, runId Id, requestId string) (bool, error) {
	recorder, err := self.SessionGatewayRecorder()
	if err != nil {
		return false, err
	}
	return recorder.HookModelCall(ctx, harness, runId, requestId)
}

// What a GatewayCallRecorder runs on.
type GatewayCallRecorderArgs struct {
	// The networks a Cut names by id: the daemon's hosted Sidecars (GatewayDaemonHosts). Nil refuses every Cut, which
	// the fronts try again at the next start.
	Hosts GatewayHosts
	// The model calls' times: the real clock when nil.
	Clock Clock
	Log   Logger
}

// The gateway's recorder: see the file header.
type GatewayCallRecorder struct {
	hosts GatewayHosts
	clock Clock
	log   Logger
}

var _ GatewayRecorder = (*GatewayCallRecorder)(nil)

// A recorder over args.
func NewGatewayCallRecorder(args *GatewayCallRecorderArgs) *GatewayCallRecorder {
	if args == nil {
		args = &GatewayCallRecorderArgs{}
	}
	return &GatewayCallRecorder{
		hosts: args.Hosts,
		clock: clockOrReal(args.Clock),
		log:   loggerOrDefault(args.Log),
	}
}

// The call model names at effort, as the network router's catalog resolves it: the canonical name it runs under and
// its entry.
func gatewayRecordResolve(ctx context.Context, network GatewayRecordNetwork, model string, effort string) (*InferCall, error) {
	router, err := network.InferRouter()
	if err != nil {
		return nil, err
	}
	catalog, err := inferCatalogForModel(ctx, router, model)
	if err != nil {
		return nil, err
	}
	resolution, err := catalog.Resolve(model, effort)
	if err != nil {
		return nil, err
	}
	return &InferCall{Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name}, nil
}

// The binding as the session recorder takes it: its marks by HarnessMark's bits, an unknown mark read as every one.
func gatewaySessionBinding(binding *GatewayBinding) *SessionGatewayBinding {
	session := &SessionGatewayBinding{
		RunId:   binding.RunId,
		GrantId: binding.GrantId,
		Handle:  binding.Handle,
		Tainted: binding.Tainted,
		Marks:   uint32(HarnessMarkOf(binding.Marks)),
	}
	if binding.AgentId != (Id{}) {
		agentId := binding.AgentId
		session.AgentId = &agentId
	}
	return session
}

// Counts a gap against runId on network's run files, logging a gap that could not be counted.
func (self *GatewayCallRecorder) gap(ctx context.Context, network GatewayRecordNetwork, runId Id, code string) {
	runs, err := network.Runs()
	if err == nil {
		err = runs.AddGap(ctx, runId, code)
	}
	if err != nil {
		self.log.Warningf("[gateway]a %s gap was not counted: %s", code, err)
	}
}

// Writes a model_call entry of binding's run and agent.
func gatewayAppendModelCall(writer RecordWriter, binding *GatewayBinding, body *protocol.ModelCallBody) error {
	runId := binding.RunId
	draft := &RecordDraft{Kind: RecordKindModelCall, Source: RecordSourceObserved, RunId: &runId, Body: body}
	if binding.AgentId != (Id{}) {
		agentId := binding.AgentId
		draft.AgentId = &agentId
	}
	_, err := writer.Append(draft)
	return err
}

// See GatewayRecorder: the call's model resolved, its writer taken, then its request's new items journaled.
func (self *GatewayCallRecorder) Begin(ctx context.Context, begin *GatewayRecordBegin) (GatewayRecordCall, error) {
	if begin == nil || begin.Binding == nil {
		return nil, fmt.Errorf("%w: a call with no binding", ErrGatewayRecordUnavailable)
	}
	network, ok := begin.Network.(GatewayRecordNetwork)
	if !ok {
		return nil, fmt.Errorf("%w: the network records no gateway call", ErrGatewayRecordUnavailable)
	}
	call, err := gatewayRecordResolve(ctx, network, begin.Model, begin.Reasoning)
	if err != nil {
		return nil, fmt.Errorf("%w: the call's model does not resolve for its record: %w", ErrGatewayRecordUnavailable, err)
	}
	writer, err := network.GatewayRecordWriter()
	if err != nil {
		return nil, fmt.Errorf("%w: no record writer: %w", ErrGatewayRecordUnavailable, err)
	}
	session, err := network.SessionGatewayRecorder()
	if err != nil {
		return nil, fmt.Errorf("%w: no session recorder: %w", ErrGatewayRecordUnavailable, err)
	}
	binding := *begin.Binding
	startedAt := self.clock.Now()
	sessionCall, err := session.Begin(ctx, gatewaySessionBinding(&binding), &SessionGatewayRequest{
		Api:      begin.Api,
		Renderer: begin.Renderer,
		Body:     begin.Body,
	})
	if err != nil {
		return nil, err
	}
	return &gatewayRecordedCall{
		recorder:  self,
		network:   network,
		writer:    writer,
		session:   sessionCall,
		binding:   &binding,
		call:      call,
		requestId: begin.ResponseId,
		startedAt: startedAt,
	}, nil
}

// One call being recorded: Begin's answer. Its methods are called in order from one goroutine.
type gatewayRecordedCall struct {
	recorder  *GatewayCallRecorder
	network   GatewayRecordNetwork
	writer    RecordWriter
	session   *SessionGatewayCall
	binding   *GatewayBinding
	call      *InferCall
	requestId string
	startedAt time.Time
	// the response items journaled
	itemCount int
}

// See GatewayRecordCall.
func (self *gatewayRecordedCall) ResponseItem(ctx context.Context, item []byte) (Id, error) {
	nodeId, err := self.session.ResponseItem(ctx, item)
	if err != nil {
		return Id{}, err
	}
	self.itemCount += 1
	return nodeId, nil
}

// See GatewayRecordCall: the session call ended for its context, then the call's model_call written (see the file
// header's end row).
func (self *gatewayRecordedCall) End(ctx context.Context, end *GatewayRecordEnd) error {
	if end == nil {
		end = &GatewayRecordEnd{Outcome: GatewayRecordFailed}
	}
	requestId := self.requestId
	if end.RequestId != "" {
		requestId = end.RequestId
	}
	ended, sessionErr := self.session.End(ctx, &SessionGatewayEnd{RequestId: requestId})
	var attestation *protocol.AttestationResult
	if 0 < len(end.Attestations) {
		attestation = end.Attestations[len(end.Attestations)-1]
	}
	ran := end.Usage != nil || attestation != nil || 0 < self.itemCount
	if end.Outcome != GatewayRecordCompleted && !ran {
		// refused before any model took it: no model_call claims a call that never ran
		return sessionErr
	}
	now := self.recorder.clock.Now()
	var catalogVersion uint64
	if end.Outcome == GatewayRecordCompleted && end.Error == nil && end.Usage != nil &&
		self.call != nil && self.call.Entry != nil && self.call.Entry.Kind == InferCatalogKindDirect {
		if reference := inferDirectReceiptOf(ctx); reference.validFor(self.call.Name) {
			// Keep the front's response id for hook merging. The existing record
			// schema can retain the admitted catalog version, not the distinct
			// broker operation or any claim that it settled.
			catalogVersion = reference.catalogVersion
		}
	}
	body, err := InferModelCall(&InferModelCallArgs{
		Call:           self.call,
		RequestId:      requestId,
		Usage:          end.Usage,
		Attestation:    attestation,
		CatalogVersion: catalogVersion,
		StartedAt:      self.startedAt,
		Duration:       now.Sub(self.startedAt),
	})
	if err != nil {
		self.recorder.gap(ctx, self.network, self.binding.RunId, RecordCoverageGapMissedEvent)
		return errors.Join(err, sessionErr)
	}
	if sessionErr == nil && ended != nil && ended.Context != nil {
		body.Context = ended.Context
		if recordModelCallValidate(body) != nil {
			// a context the record's rule does not hold: the call stands without its place in the session tree
			body.Context = nil
		}
	}
	if err := gatewayAppendModelCall(self.writer, self.binding, body); err != nil {
		self.recorder.gap(ctx, self.network, self.binding.RunId, RecordCoverageGapMissedEvent)
		return errors.Join(err, sessionErr)
	}
	return sessionErr
}

// The network a Cut names, nil where none hosted reads as one the recorder can write into.
func (self *GatewayCallRecorder) networkOf(networkId Id) GatewayRecordNetwork {
	if self.hosts == nil {
		return nil
	}
	for _, hosted := range self.hosts.GatewayNetworks() {
		if hosted.NetworkId != networkId {
			continue
		}
		if network, ok := hosted.Network.(GatewayRecordNetwork); ok {
			return network
		}
	}
	return nil
}

// The model_call of a call a crash cut, from what the kept file names: its model as the catalog resolves it now, or as
// it was asked where it resolves to none, its request id and when it began. No usage, no attestation and no context,
// which the kept file does not hold.
func gatewayCutModelCall(ctx context.Context, network GatewayRecordNetwork, cut *GatewayRecordCut) (*protocol.ModelCallBody, error) {
	body := &protocol.ModelCallBody{Model: cut.Model, RequestId: cut.ResponseId, StartedMillis: cut.BeganMillis}
	if call, err := gatewayRecordResolve(ctx, network, cut.Model, cut.Reasoning); err == nil {
		route, err := inferModelCallRoute(call.Entry.Kind)
		if err != nil {
			return nil, err
		}
		body.Model, body.Provider, body.Route = call.Name, call.Entry.Provider, route
	}
	if err := recordModelCallValidate(body); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInferModelCallInvalid, err)
	}
	return body, nil
}

// See GatewayRecorder: the cut call's model_call and its run's downtime gap. A cut naming no run writes nothing and is
// done; one whose network is not hosted now, or whose entry does not write, is tried again at the next start.
func (self *GatewayCallRecorder) Cut(ctx context.Context, cut *GatewayRecordCut) error {
	if cut == nil || cut.Binding == nil || cut.Binding.RunId == (Id{}) {
		return nil
	}
	network := self.networkOf(cut.NetworkId)
	if network == nil {
		return fmt.Errorf("%w: network %s is not hosted", ErrGatewayRecordUnavailable, cut.NetworkId)
	}
	writer, err := network.GatewayRecordWriter()
	if err != nil {
		return err
	}
	body, err := gatewayCutModelCall(ctx, network, cut)
	if err != nil {
		// a body no rule holds is never written: the cut's gap stands for it
		self.gap(ctx, network, cut.Binding.RunId, RecordCoverageGapMissedEvent)
		return nil
	}
	if err := gatewayAppendModelCall(writer, cut.Binding, body); err != nil {
		return err
	}
	self.gap(ctx, network, cut.Binding.RunId, RecordCoverageGapDowntime)
	return nil
}
