//go:build !ios_extension && !sidecar_http

// Kind 26, service_write (DESIGN-COMPUTE §16.3, §25.10, §27.7, §27.9; R-CONN-8, D-CONN-6, D-MCP-17, IC-20, I-8, I-9, AU1
// to AU4; Q-CONN-14 as QD-1268 answers it; CONN-M13-08): the outward action a write or a send of a tainted run files,
// and of any run an MCP session holds, with the request as its effect.
//
//	action   CanonicalAction version 5 with CACL's fields: 3 the SHA-256 of exactly the body sent (the empty string's
//	         where there is none), 5 the API host in punycode, 48 the run's taint reasons, 60 ServiceCallFields (the
//	         connection's repo id, label, service and account; the method, the canonical path, the query, the content
//	         type and the body whole; the class and the feature) and 70 AutoFields, its basis taint and the rules that
//	         follow from the call alone: reaches_people for a send, unclassified where no rule classes the call,
//	         own_definition for a person's own, secret and hidden_text by the text it would send. CACL's renderer shows
//	         every string as untrusted text. Nothing in it reads a clock or a history, so a retry builds it byte for byte
//	effect   one request, under its effect key. A key this device keeps an answer of answers it and sends nothing; one it
//	         keeps noted as sending answers uncertain, sending nothing, since an arbitrary API offers no idempotency a
//	         retry could rest on (§25.10). Otherwise the call is judged again, since the decision took its time: the
//	         connection, its definition's rules, the policy and the disclosure, and any difference is not_done; the rates
//	         are taken; and the sending is noted, committed durably in this device's state, before the request leaves. A
//	         stand-in of a call of the native loop was filled before the use was reserved (human_service.go's Ask). A
//	         request no byte of which left takes its note back, and is not_done; one that may have left with no answer is
//	         uncertain, its note kept; an answer is kept under the key before the effect answers. A 401 applied nothing
//	         (RFC 9110 section 15.5.2): its note is taken back, the token refreshed or the connection rejected, and the
//	         use is not_done, never sent a second time under one decision
//	lookup   ServiceComponent.Lookup, kind 26's: done from a kept answer, uncertain otherwise, never sending
//	entries  where the keys are kept: the run's call entry once CTXH's record carries the effect key (§24.4); until then
//	         this device's own sealed state, one file a key, for EffectEntryKeepTimeout and at most EffectEntryMaxCount,
//	         past which a call is refused before it leaves, so no use still reconcilable is forgotten and sent again. A
//	         kept answer is the write's result, its status and short tokens, and nothing of the call
//
// Barriers: oauth_action.sending.after once a sending is noted and before the request, oauth_action.answered.before once
// it was answered and before the answer is kept, keyed by the connection's repo. Safe for concurrent use: the gate runs
// one flight of a key at a time.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A kept use's names in the device's state: identifiers.
const (
	serviceEffectFormat uint32 = 1
	serviceEffectPrefix        = "service-effect-"
)

// The taint reason field 48 names for a session that counts as tainted whatever its run read (Q-CONN-14): an MCP
// session's, whose harness's own reads the daemon does not see.
const ServiceTaintSession RunTaintReason = "mcp_session"

var (
	// A use of kind 26 this device noted as sending and kept no answer of.
	errServiceEffectUncertain = errors.New("service: the approved call may have been sent before, and is never sent again")
	// The kept uses are at their bound, every one younger than EffectEntryKeepTimeout.
	errServiceEffectFull = errors.New("service: this device keeps as many approved calls as it may")
)

// What ServiceWriteAction builds kind 26's action from.
type ServiceWriteActionArgs struct {
	// The call, a write or a send.
	Call *ServiceCall
	// The run's taint reasons, each once: field 48.
	TaintReasons []RunTaintReason
	// The daemon's credentials, which field 70's secret rule reads; nil holds it.
	Secrets SafetySecretMatcher
	// Nil takes DefaultSafetySettings.
	Safety *SafetySettings
}

// Kind 26's action for args (see the file header), held to version 5's rules by NewCanonicalAction; refused for a call
// of any other class.
func ServiceWriteAction(args *ServiceWriteActionArgs) (*StoredCanonicalAction, error) {
	if args == nil || args.Call == nil {
		return nil, fmt.Errorf("%w: a service call to approve", ErrCanonicalActionInvalid)
	}
	call := args.Call
	class := approvalComputeServiceClassSend
	switch call.Class {
	case ServiceRuleWrite:
		class = approvalComputeServiceClassWrite
	case ServiceRuleSend:
	default:
		return nil, fmt.Errorf("%w: a service call that neither writes nor sends", ErrCanonicalActionInvalid)
	}
	reasons := []string{}
	for _, reason := range args.TaintReasons {
		if reason != "" {
			reasons = append(reasons, string(reason))
		}
	}
	if len(reasons) == 0 {
		// tainted, its reasons unread: what a run whose file does not read is
		reasons = append(reasons, string(RunTaintFileMissing))
	}
	contentType := ""
	if call.HasBody {
		contentType = serviceCallContentType
	}
	bodySha256 := sha256.Sum256([]byte(call.Body))
	action := &protocol.CanonicalAction{
		Kind:         uint32(SidecarActionServiceWrite),
		BodySha256:   bodySha256[:],
		Host:         call.Host,
		TaintReasons: reasons,
		ServiceCall: &protocol.ServiceCallFields{
			Connection:  call.RepoId.Bytes(),
			Label:       call.Label,
			Service:     call.Service,
			Account:     call.Account,
			Method:      call.Method,
			Path:        call.Path,
			Query:       call.Query,
			ContentType: contentType,
			Body:        call.Body,
			Class:       class,
			Feature:     call.Feature,
		},
	}
	action.Auto = SafetyAutoFields(SidecarActionServiceWrite, &SafetyAutoFacts{
		ReachesPeople: call.Class == ServiceRuleSend,
		Unclassified:  !call.Ruled,
		OwnDefinition: call.OwnDefinition,
		Text:          call.leaving(),
		Secrets:       args.Secrets,
		HumanInput:    strings.Contains(call.Body, humanOpen),
	}, args.Safety)
	return NewCanonicalAction(action)
}

// What a use of kind 26 came to on this device: noted as sending while Result is nil, answered once it is not.
type ServiceEffectEntry struct {
	// serviceEffectFormat.
	Format uint32 `json:"format"`
	// The write's result, nil until the service answered.
	Result *ServiceWriteResult `json:"result,omitempty"`
}

// Where kind 26's uses are kept (see the file header's entries row): the device's own state in production, a test's
// otherwise. Implementations are safe for concurrent use.
type ServiceEffectEntries interface {
	// Notes durably that effectKey's request is about to leave: once this returns nil, a power cut keeps it.
	Begin(effectKey []byte) error
	// Keeps what effectKey's request was answered.
	Finish(effectKey []byte, result *ServiceWriteResult) error
	// Takes back a Begin whose request never left, or applied nothing.
	Drop(effectKey []byte) error
	// What is kept under effectKey, nil for nothing.
	Find(effectKey []byte) (*ServiceEffectEntry, error)
}

// ServiceEffectEntries in the device's own sealed state, one file a key, named by the key and when it was noted.
type serviceEffectStore struct {
	notes    func() (SidecarStore, error)
	settings *OauthSettings
	clock    Clock

	// one change at a time on this device, held across its I/O
	changeLock sync.Mutex
}

// Entries over notes, read at each use.
func newServiceEffectStore(notes func() (SidecarStore, error), settings *OauthSettings, clock Clock) *serviceEffectStore {
	return &serviceEffectStore{notes: notes, settings: settings, clock: clock}
}

// The name a key is kept under, but for its time.
func serviceEffectKeyPrefix(effectKey []byte) string {
	return serviceEffectPrefix + hex.EncodeToString(effectKey) + "-"
}

// The name effectKey is kept under in notes, "" for none.
func (self *serviceEffectStore) name(notes SidecarStore, effectKey []byte) (string, error) {
	listed, err := notes.List(serviceEffectKeyPrefix(effectKey))
	if err != nil {
		return "", err
	}
	if len(listed) == 0 {
		return "", nil
	}
	return listed[0].Name, nil
}

// Writes entry under name, whole and durably.
func (self *serviceEffectStore) write(notes SidecarStore, name string, entry *ServiceEffectEntry) error {
	content, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	writer, err := notes.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Makes room for one more key: those kept past EffectEntryKeepTimeout go, and a store still at EffectEntryMaxCount is
// errServiceEffectFull.
func (self *serviceEffectStore) makeRoom(notes SidecarStore, now time.Time) error {
	listed, err := notes.List(serviceEffectPrefix)
	if err != nil {
		return err
	}
	if len(listed) < self.settings.EffectEntryMaxCount {
		return nil
	}
	kept := len(listed)
	for _, file := range listed {
		_, timeText, _ := strings.Cut(strings.TrimPrefix(file.Name, serviceEffectPrefix), "-")
		atMs, err := strconv.ParseInt(timeText, 10, 64)
		if err != nil || now.Sub(time.UnixMilli(atMs)) < self.settings.EffectEntryKeepTimeout {
			continue
		}
		if err := notes.Remove(file.Name); err != nil {
			return err
		}
		kept -= 1
	}
	if self.settings.EffectEntryMaxCount <= kept {
		return errServiceEffectFull
	}
	return nil
}

// See ServiceEffectEntries.
func (self *serviceEffectStore) Begin(effectKey []byte) error {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	notes, err := self.notes()
	if err != nil {
		return err
	}
	now := self.clock.Now()
	if err := self.makeRoom(notes, now); err != nil {
		return err
	}
	return self.write(notes, serviceEffectKeyPrefix(effectKey)+strconv.FormatInt(now.UnixMilli(), 10), &ServiceEffectEntry{Format: serviceEffectFormat})
}

// See ServiceEffectEntries.
func (self *serviceEffectStore) Finish(effectKey []byte, result *ServiceWriteResult) error {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	notes, err := self.notes()
	if err != nil {
		return err
	}
	name, err := self.name(notes, effectKey)
	if err != nil {
		return err
	}
	if name == "" {
		name = serviceEffectKeyPrefix(effectKey) + strconv.FormatInt(self.clock.Now().UnixMilli(), 10)
	}
	return self.write(notes, name, &ServiceEffectEntry{Format: serviceEffectFormat, Result: result})
}

// See ServiceEffectEntries.
func (self *serviceEffectStore) Drop(effectKey []byte) error {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	notes, err := self.notes()
	if err != nil {
		return err
	}
	name, err := self.name(notes, effectKey)
	if err != nil || name == "" {
		return err
	}
	return notes.Remove(name)
}

// See ServiceEffectEntries: an entry that does not read is an error, never nothing, so nothing is sent over it.
func (self *serviceEffectStore) Find(effectKey []byte) (*ServiceEffectEntry, error) {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	notes, err := self.notes()
	if err != nil {
		return nil, err
	}
	name, err := self.name(notes, effectKey)
	if err != nil || name == "" {
		return nil, err
	}
	reader, err := notes.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	entry := &ServiceEffectEntry{}
	if err := json.Unmarshal(content, entry); err != nil || entry.Format != serviceEffectFormat {
		return nil, errors.New("service: a kept use that does not read")
	}
	return entry, nil
}

// What a done use's reference holds: the status the service answered, nothing of the call or its result.
type serviceEffectRef struct {
	Status int `json:"status"`
}

// Kind 26's effect for one call: its request, once under its key (see the file header).
type serviceWriteEffect struct {
	component *ServiceComponent
	env       *ServiceToolEnv
	judgment  *serviceJudgment
	arguments *serviceCallArguments

	stateLock sync.Mutex
	result    *ServiceWriteResult
	err       error
	// why the private input the call asks for ahead of its use was not given (human_service.go)
	askErr error
}

var _ SidecarAskingEffect = (*serviceWriteEffect)(nil)

// See SidecarEffect and the file header's effect row.
func (self *serviceWriteEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	result, err := self.component.dispatch(ctx, self, effectKey)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.result, self.err = result, err
	}()
	if err != nil {
		return nil, err
	}
	return json.Marshal(&serviceEffectRef{Status: result.Status})
}

// What the effect came to in this call; nil and nil where it did not run in it.
func (self *serviceWriteEffect) outcome() (*ServiceWriteResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.result, self.err
}

// err as the proof that nothing happened.
func serviceNotDone(err error) error {
	return errors.Join(ErrSidecarEffectNotDone, err)
}

// The request of effect's call, once under effectKey (see the file header's effect row).
func (self *ServiceComponent) dispatch(ctx context.Context, effect *serviceWriteEffect, effectKey []byte) (*ServiceWriteResult, error) {
	if len(effectKey) == 0 {
		// with no key a second run could not be told from a first
		return nil, serviceNotDone(serviceRefusal(ServiceCodeRefused, nil, "a call with no use to send it under"))
	}
	kept, err := self.entries.Find(effectKey)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, err, "this device cannot read the approved calls it keeps")
	}
	if kept != nil {
		if kept.Result == nil {
			return nil, serviceRefusal(ServiceCodeUnreachable, errServiceEffectUncertain, "the approved call may have been sent before")
		}
		return kept.Result, nil
	}
	// nothing was sent under this key. Judged again by what is read now, the person asked nothing more: what they
	// approved is sent or it is not
	judgment, err := self.judge(ctx, effect.arguments)
	if err != nil {
		return nil, serviceNotDone(err)
	}
	if *judgment.call != *effect.judgment.call {
		return nil, serviceNotDone(serviceRefusal(ServiceCodeRefused, nil, "the connection or its service changed since the approval was asked: call again"))
	}
	if err := self.disclosed(ctx, judgment.definition, nil); err != nil {
		return nil, serviceNotDone(err)
	}
	access, err := self.token(ctx, judgment, effect.arguments, nil)
	if err != nil {
		return nil, serviceNotDone(err)
	}
	defer access.Clear()
	mask, err := self.mask(access)
	if err != nil {
		return nil, serviceNotDone(err)
	}
	device, err := self.admitSend(ctx, effect.env, judgment.call, effect.arguments)
	if err != nil {
		return nil, serviceNotDone(err)
	}
	defer device.end()
	ctx = device.context(ctx)
	if err := self.entries.Begin(effectKey); err != nil {
		return nil, serviceNotDone(serviceRefusal(ServiceCodeRefused, err, "this device cannot keep the approved call's record"))
	}
	testHookBarrier("oauth_action.sending.after", judgment.call.RepoId.String())
	answer, sent, err := self.send(ctx, judgment, access, effect.arguments)
	testHookBarrier("oauth_action.answered.before", judgment.call.RepoId.String())
	switch {
	case err != nil && !sent:
		self.dropEffect(effectKey)
		return nil, serviceNotDone(err)
	case err != nil:
		return nil, err
	case answer.status == http.StatusUnauthorized:
		// nothing was applied, and nothing is sent a second time under one decision
		self.dropEffect(effectKey)
		return nil, serviceNotDone(self.unauthorized(ctx, access))
	}
	result := newServiceWriteResult(answer, mask, self.settings)
	if err := self.entries.Finish(effectKey, result); err != nil {
		// the sending stays noted, so a later use of the key reads uncertain and sends nothing; this one is done
		self.log.Warningf("[connections]an approved call's answer was not kept: %s", err)
	}
	return result, nil
}

// Takes back the note of a request that never left or applied nothing; one that stays reads uncertain, and sends
// nothing.
func (self *ServiceComponent) dropEffect(effectKey []byte) {
	if err := self.entries.Drop(effectKey); err != nil {
		self.log.Warningf("[connections]the note of an approved call that was not sent stays: %s", err)
	}
}

// A 401 for access where the request is not sent again: the token dropped and refreshed, or the connection rejected,
// and the refusal the call answers.
func (self *ServiceComponent) unauthorized(ctx context.Context, access *ConnectionAccess) error {
	client, err := self.client()
	if err != nil {
		return err
	}
	again, err := client.Unauthorized(ctx, access)
	if err != nil {
		return err
	}
	again.Clear()
	return serviceRefusal(ServiceCodeUnreachable, nil, "the service refused the token, and nothing was applied")
}

// A done use's result where its effect did not run in this call, marked as sent before: what this device kept of it under
// its key, else the status its reference holds; nil for neither.
func (self *ServiceComponent) keptResult(outcome *SidecarOutcome) *ServiceWriteResult {
	sentTime := ""
	if at, before := outcome.DoneBefore(); before {
		zone := (*TimeZone)(nil)
		if self.zone != nil {
			zone = self.zone()
		}
		sentTime = zone.TimeText(at)
	}
	if 0 < len(outcome.effectKey) {
		if kept, err := self.entries.Find(outcome.effectKey); err == nil && kept != nil && kept.Result != nil {
			result := *kept.Result
			result.SentBefore, result.SentTime = true, sentTime
			return &result
		}
	}
	ref := &serviceEffectRef{}
	if err := json.Unmarshal(outcome.EffectRef, ref); err != nil || ref.Status == 0 {
		return nil
	}
	return &ServiceWriteResult{Status: ref.Status, SentBefore: true, SentTime: sentTime}
}

// Kind 26's SidecarEffectLookup (see the file header's lookup row): done with the reference of the answer kept under
// the key, uncertain with none or one this device cannot read; it never sends.
func (self *ServiceComponent) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if len(effectKey) == 0 {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	kept, err := self.entries.Find(effectKey)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
	}
	if kept == nil || kept.Result == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	effectRef, err := json.Marshal(&serviceEffectRef{Status: kept.Result.Status})
	if err != nil {
		return nil, err
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}, nil
}
