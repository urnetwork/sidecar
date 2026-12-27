//go:build !ios_extension && !sidecar_http

// The automatic decision, the signer's half (DESIGN-COMPUTE §27.9, CF-21; SAFE-M13-09; R-SAFE-7, D-SAFE-6, IC-22,
// I-8, I-9; Appendix D's §2.9, §16.6 and §16.8 rows): SafetyAutoApprover answers the gate's ApprovalAutoEvidence
// (record_gate_auto.go) for one sidecar.
//
//	verdict    auto_ok (SafetyAutoOk, over the Sidecar's SafetyComponent) on the request as the ledger stores it: its
//	           kind, its version-5 action with field 70, its taint, its run, the member whose setting applies, the
//	           action's text (SafetyActionPayload), what it reaches (SafetyDestinationOf) and, for kind 25, the
//	           calendar's facts. A verdict made in auto mode, allow or ask, is journaled as its kind-56 auto_verdict
//	           entry (RecordApprovals.FileVerdict) before AutoVerdict returns; one made before auto applies, a rule
//	           field 70 names or the person's own ask, journals nothing, and the person decides as before
//	stands     an allowing entry is decided on only while auto still stands (SafetyComponent.AutoStands): the person's
//	           setting, their acknowledgment, the network's switch and the run's flag, read again as the decision is
//	           signed, since the check took its time, or a restart lay between. Where one changed, the person decides
//	decision   on an allowing entry, an ApprovalDecision at version 3, channel 4, auto set, auto_verdict the entry's
//	           AutoVerdict, approver_member_id the member whose setting applied, evidence_sha256 the SHA-256 of the
//	           entry's body as stored, requester_sidecar_id this sidecar, one use until the request's own not_after,
//	           the pin the gate judged it at, and for kind 25 selected naming every event; signed with this sidecar's
//	           identity key (Sidecar.SignAutoDecision), as it signs harness decisions. An asking entry signs nothing
//	decline    the person's decline of a request in a run ends auto there (SafetyLimits.Flag; §27.8's run_flagged)
//
// The classifier raises no action's risk and changes no ApprovalRequest (owner decision 279): it decides only whether
// the request goes to the person. The agent learns none of it (§27.8): it sees the action's result, or
// approval_pending and then the person's answer. Every failure here asks the person.
//
// Safe for concurrent use: the approver holds no state of its own, and its sources are each safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What signs a channel-4 decision: *Sidecar.
type SafetyDecisionSigner interface {
	Identity() *SidecarIdentity
	SignAutoDecision(request *StoredApprovalRequest, memberId Id, pin *bridge.AuthPin, entry *SafetyVerdictEntry) ([]byte, error)
}

var _ SafetyDecisionSigner = (*Sidecar)(nil)

// What journals a verdict entry: *RecordApprovals.
type SafetyVerdictFiler interface {
	FileVerdict(entry *SafetyVerdictEntry, runId *Id) (*RecordEntryRef, error)
}

var _ SafetyVerdictFiler = (*RecordApprovals)(nil)

// What an approver decides with.
type SafetyAutoApproverArgs struct {
	// auto_ok's verdict (SafetyComponent.AutoOk).
	AutoOk func(ctx context.Context, args *SafetyAutoArgs) *SafetyVerdict
	// Why auto may no longer decide action for memberId in runId, nil where it may, read as a decision is signed on a
	// verdict made before (SafetyComponent.AutoStands).
	Stands func(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction) error
	// Ends auto in a run (SafetyLimits.Flag); nil flags nothing, and a decline is only logged.
	Flag   func(ctx context.Context, runId Id) error
	Signer SafetyDecisionSigner
	// The record's approval family, where verdict entries are journaled (SidecarRecord.Approvals).
	Verdicts func() (SafetyVerdictFiler, error)
	// Kind 25's facts, which the calendar reports (MAILCAL C§23.9): nil, or an error, leaves audience and flagged_url
	// holding, which asks.
	Calendar func(ctx context.Context, request *StoredApprovalRequest) (*SafetyCalendarFacts, error)
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil logs to connect's default logger.
	Log Logger
}

// One sidecar's automatic decisions (see the file comment).
type SafetyAutoApprover struct {
	args     *SafetyAutoApproverArgs
	settings *SafetySettings
	log      Logger
}

var _ ApprovalAutoEvidence = (*SafetyAutoApprover)(nil)

// The approver over args, which must name auto_ok, what says it still stands, a signer and a verdict filer.
func NewSafetyAutoApprover(args *SafetyAutoApproverArgs) (*SafetyAutoApprover, error) {
	if args == nil || args.AutoOk == nil || args.Stands == nil || args.Signer == nil || args.Verdicts == nil {
		return nil, errors.New("an automatic approver needs auto_ok, what says it still stands, a signer and a record")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyAutoApprover{args: args, settings: settings, log: loggerOrDefault(args.Log)}, nil
}

// This Sidecar's automatic decisions: its safety component's auto_ok and limits, its record and its identity key. An
// error wrapping ErrComputeComponentUnavailable where the Sidecar runs no safety component, whose gate then files
// every taint-driven request for the person.
func (self *Sidecar) SafetyAutoApprover() (*SafetyAutoApprover, error) {
	component, err := self.Safety()
	if err != nil {
		return nil, err
	}
	return NewSafetyAutoApprover(&SafetyAutoApproverArgs{
		AutoOk: component.AutoOk,
		Stands: component.AutoStands,
		Flag:   component.Limits().Flag,
		Signer: self,
		Verdicts: func() (SafetyVerdictFiler, error) {
			record, err := self.Record()
			if err != nil {
				return nil, err
			}
			approvals := record.Approvals()
			if approvals == nil {
				return nil, errors.New("this sidecar's record files no approvals")
			}
			return approvals, nil
		},
		Calendar: self.safetyCalendarFacts,
		Settings: component.settings,
		Log:      self.log,
	})
}

// The request's checks every step makes: a request this sidecar filed, at version 5 of one of the five kinds.
func (self *SafetyAutoApprover) checkRequest(args *ApprovalAutoArgs) error {
	if args == nil || args.Request == nil || args.Request.Request == nil || args.Request.Action == nil {
		return errors.New("no request to decide")
	}
	identity := self.args.Signer.Identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if !bytes.Equal(args.Request.Request.GetRequesterSidecarId(), identity.SidecarId.Bytes()) {
		return errors.New("another sidecar's request")
	}
	return nil
}

// auto_ok's arguments for a request (see the file comment).
func (self *SafetyAutoApprover) autoArgsOf(ctx context.Context, request *StoredApprovalRequest, memberId Id) *SafetyAutoArgs {
	action := request.Action.Action
	args := &SafetyAutoArgs{
		Kind:     SidecarActionKind(action.GetKind()),
		Action:   action,
		Tainted:  request.Request.GetTainted(),
		RunId:    recordIdOf(request.Request.GetRunId()),
		MemberId: memberId,
		Payload:  SafetyActionPayload(action),
	}
	// a destination this rule cannot know leaves new_destination holding
	if destination, err := SafetyDestinationOf(action); err == nil {
		args.Destination = destination
	}
	if args.Kind == SidecarActionCalendarWrite && self.args.Calendar != nil {
		if facts, err := self.args.Calendar(ctx, request); err == nil {
			args.Calendar = facts
		}
	}
	return args
}

// See ApprovalAutoEvidence: auto_ok on the request, its entry journaled where the verdict was made in auto mode.
func (self *SafetyAutoApprover) AutoVerdict(ctx context.Context, args *ApprovalAutoArgs) ([]byte, error) {
	if err := self.checkRequest(args); err != nil {
		return nil, err
	}
	request := args.Request
	if args.enclave != nil {
		ctx = context.WithValue(ctx, approvalEnclaveContextKey{}, args.enclave)
	}
	verdict := self.args.AutoOk(ctx, self.autoArgsOf(ctx, request, args.MemberId))
	if verdict == nil || !verdict.AutoMode {
		// before auto applies: field 70's rule, a kind or version it never decides, or the person's own ask
		return nil, nil
	}
	entry, err := NewSafetyVerdictEntry(verdict, request.ApprovalId(), request.Request.GetActionId(), self.settings)
	if err != nil {
		return nil, err
	}
	filer, err := self.args.Verdicts()
	if err != nil {
		return nil, err
	}
	var runId *Id
	if run := request.Request.GetRunId(); len(run) != 0 {
		id := recordIdOf(run)
		runId = &id
	}
	if _, err := filer.FileVerdict(entry, runId); err != nil {
		return nil, err
	}
	if self.log.V(1).Enabled() {
		self.log.Infof("[safety]approval %s: verdict %d, %s", request.ApprovalId(), verdict.Verdict, verdict.Reason)
	}
	return entry.Bytes, nil
}

// See ApprovalAutoEvidence: on an allowing entry of this request, the channel-4 decision, signed, while auto still
// stands for it.
func (self *SafetyAutoApprover) AutoDecision(ctx context.Context, args *ApprovalAutoArgs, verdict []byte) ([]byte, error) {
	if err := self.checkRequest(args); err != nil {
		return nil, err
	}
	entry, err := ParseSafetyVerdictEntry(verdict, self.settings)
	if err != nil {
		return nil, err
	}
	request := args.Request
	if !bytes.Equal(entry.Body.GetApprovalId(), request.Request.GetApprovalId()) ||
		!bytes.Equal(entry.Body.GetActionId(), request.Request.GetActionId()) {
		return nil, fmt.Errorf("%w: a verdict entry of another request", ErrSafetyVerdictInvalid)
	}
	if SafetyVerdictKind(entry.Body.GetVerdict()) != SafetyVerdictAllow {
		return nil, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if args.enclave != nil {
		classifier, ok := any(self).(approvalEnclaveClassifier)
		if !ok || !classifier.checkEnclaveAuto(ctx, args, verdict, nil) {
			return nil, nil
		}
	} else if err := self.args.Stands(ctx, args.MemberId, recordIdOf(request.Request.GetRunId()), request.Action.Action); err != nil {
		self.log.Infof("[safety]approval %s goes to the person: its check found nothing, and since then %s", request.ApprovalId(), err)
		return nil, nil
	}
	decision, err := self.args.Signer.SignAutoDecision(request, args.MemberId, args.Pin, entry)
	if err != nil {
		return nil, err
	}
	testHookBarrier("safety.decision.signed", request.ApprovalId().String())
	return decision, nil
}

// See ApprovalAutoEvidence: the request's run flagged, so each later taint-driven approval in it asks.
func (self *SafetyAutoApprover) Declined(ctx context.Context, request *StoredApprovalRequest) {
	if request == nil || request.Request == nil || len(request.Request.GetRunId()) == 0 {
		return
	}
	runId := recordIdOf(request.Request.GetRunId())
	if self.args.Flag == nil {
		self.log.Warningf("[safety]a decline in run %s ends nothing: no limits to flag", runId)
		return
	}
	if err := self.args.Flag(ctx, runId); err != nil {
		self.log.Warningf("[safety]a decline in run %s did not flag it: %s", runId, err)
	}
}

// The action's text as the classifier reads it (§27.6's third row): every string the daemon-built action carries,
// whole and unescaped, as the card shows them field by field: the URL (23); the tool, the command, stdin, prompt,
// message or launch instructions (24); each event's fields (25); the method, path, query and body (26); the message
// (27). One "name: value" line each, a nested message's fields under its name, a list's entries by index, in field
// number order; bytes, numbers and switches carry no words and are left out, and so is field 70, the daemon's own.
func SafetyActionPayload(action *protocol.CanonicalAction) string {
	if action == nil {
		return ""
	}
	var text strings.Builder
	var walk func(prefix string, message protoreflect.Message)
	value := func(name string, field protoreflect.FieldDescriptor, item protoreflect.Value) {
		switch field.Kind() {
		case protoreflect.StringKind:
			text.WriteString(name + ": " + item.String() + "\n")
		case protoreflect.MessageKind, protoreflect.GroupKind:
			walk(name, item.Message())
		}
	}
	walk = func(prefix string, message protoreflect.Message) {
		fields := message.Descriptor().Fields()
		for i := 0; i < fields.Len(); i += 1 {
			field := fields.Get(i)
			if !message.Has(field) || field.IsMap() {
				continue
			}
			if prefix == "" && field.Number() == protoreflect.FieldNumber(canonicalActionFieldAuto) {
				continue
			}
			name := string(field.Name())
			if prefix != "" {
				name = prefix + "." + name
			}
			if field.IsList() {
				list := message.Get(field).List()
				for j := 0; j < list.Len(); j += 1 {
					value(fmt.Sprintf("%s[%d]", name, j), field, list.Get(j))
				}
				continue
			}
			value(name, field, message.Get(field))
		}
	}
	walk("", action.ProtoReflect())
	return text.String()
}

// A channel-4 decision's body on request (see the file comment): deterministic bytes.
func SafetyAutoDecisionBody(request *StoredApprovalRequest, memberId Id, pin *bridge.AuthPin, entry *SafetyVerdictEntry) ([]byte, error) {
	if request == nil || request.Request == nil || request.Action == nil || pin == nil || entry == nil {
		return nil, fmt.Errorf("%w: a decision on nothing", ErrSafetyVerdictInvalid)
	}
	if !bytes.Equal(request.Request.GetApprovalId(), entry.Body.GetApprovalId()) ||
		!bytes.Equal(request.Request.GetActionId(), entry.Body.GetActionId()) {
		return nil, fmt.Errorf("%w: verdict evidence belongs to another request", ErrSafetyVerdictInvalid)
	}
	autoVerdict, err := entry.AutoVerdict()
	if err != nil {
		return nil, err
	}
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	body := &protocol.ApprovalDecision{
		ApprovalId:         bytes.Clone(request.Request.GetApprovalId()),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   memberId.Bytes(),
		Channel:            uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO),
		EvidenceSha256:     bytes.Clone(entry.Sha256[:]),
		RequesterSidecarId: bytes.Clone(request.Request.GetRequesterSidecarId()),
		AuthPin:            &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())},
		Version:            approvalDecisionVersionAuto,
		Auto:               true,
		AutoVerdict:        autoVerdict,
	}
	if SidecarActionKind(request.Action.Action.GetKind()) == SidecarActionCalendarWrite {
		// every event of the batch: the check decides the whole batch or none of it (§27.9)
		for i := range request.Action.Action.GetCalendarEvents() {
			body.Selected = append(body.Selected, uint32(i))
		}
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(body)
}

// Signs a channel-4 decision on this sidecar's own request with its identity key, the Signed as stored, which the
// gate's inbox keeps and its spend takes. The caller holds an allowing verdict entry of the request.
func (self *Sidecar) SignAutoDecision(request *StoredApprovalRequest, memberId Id, pin *bridge.AuthPin, entry *SafetyVerdictEntry) ([]byte, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if request == nil || request.Request == nil || !bytes.Equal(request.Request.GetRequesterSidecarId(), identity.SidecarId.Bytes()) {
		return nil, errors.New("a channel-4 decision on another sidecar's request")
	}
	body, err := SafetyAutoDecisionBody(request, memberId, pin, entry)
	if err != nil {
		return nil, err
	}
	signed, err := self.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}
