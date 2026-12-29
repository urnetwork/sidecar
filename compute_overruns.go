//go:build !ios_extension && !sidecar_http

// Human provider choices share the verified config writer. Only a stop or a
// resume edits policy. A keep acknowledges the broker's question.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Content-free event. The person-facing screen reads the authorized view.
const SidecarEventComputeOverrun SidecarEventKind = "compute_overrun"

// A request presented without a current, eligible human confirmation.
var ErrComputeProviderChoice = errors.New("refresh model providers and confirm the choice on an untagged administrator device")

// The same, to a caller with a harness process among its ancestors, who is shown no question either.
var ErrComputeProviderUnderHarness = fmt.Errorf("%w: a person decides on a provider, never under a harness process (§44.8)", ErrComputeProviderChoice)

// Counts are scoped to the caller's own charges unless their role sees the network.
type ComputeProviderStatus struct {
	Provider       string                      `json:"provider"`
	State          string                      `json:"state"`
	Open           bool                        `json:"open"`
	Revision       int64                       `json:"revision"`
	Count          int64                       `json:"count"`
	OverrunNanoUsd int64                       `json:"overrun_nano_usd"`
	SinceAnswer    int64                       `json:"since_answer,omitempty"`
	AnswerTimeMs   int64                       `json:"answer_time_ms,omitempty"`
	AnsweredBy     *Id                         `json:"answered_by,omitempty"`
	AnsweredByName *ComputeDisplayName         `json:"answered_by_name,omitempty"`
	StopPreview    *ComputeProviderStopPreview `json:"stop_preview,omitempty"`
}

// The amounts describe one settled call. They never contain prompt text.
type ComputeOverrunItem struct {
	ChargeId       Id                  `json:"charge_id"`
	AgentId        *Id                 `json:"agent_id,omitempty"`
	MemberId       *Id                 `json:"member_id,omitempty"`
	AgentName      *ComputeDisplayName `json:"agent_name,omitempty"`
	ProviderSlug   string              `json:"provider_slug"`
	Provider       int16               `json:"provider"`
	CatalogId      string              `json:"catalog_id"`
	DeclaredId     string              `json:"declared_id,omitempty"`
	BindingBudget  string              `json:"binding_budget,omitempty"`
	AmountNanoUsd  int64               `json:"amount_nano_usd"`
	OverrunNanoUsd int64               `json:"overrun_nano_usd"`
	SettleTimeMs   int64               `json:"settle_time_ms"`
}

// Names the call's provider and agent as this device may: another member's agent, whose card it does not read, by its
// member (§9.13).
func (self *ComputeOverrunItem) nameBy(names *ComputeLabeler) {
	self.ProviderSlug = computeProviderSlugs[self.Provider]
	self.AgentName = names.Agent(self.AgentId, self.MemberId)
}

// The charge in the words a call's own usage event has (§44.4).
func (self *ComputeOverrunItem) DirectCharge() *InferDirectChargeNote {
	note := &InferDirectChargeNote{Provider: self.ProviderSlug, ChargeNanoUsd: uint64(max(self.AmountNanoUsd, 0)),
		OverrunNanoUsd: uint64(max(self.OverrunNanoUsd, 0)), BindingBudget: self.BindingBudget}
	if self.AgentName != nil {
		note.Agent = self.AgentName.Text
	}
	if self.DeclaredId != "" {
		note.ServedModel = inferServedModelOther
		if _, served := inferDirectModelPart(self.CatalogId); served != "" {
			note.ServedModel = served
		}
		_, note.DeclaredModel = inferDirectModelPart(self.DeclaredId)
	}
	return note
}

// Provider choices with a page of the evidence the current caller may see.
type ComputeOverrunsView struct {
	CanAnswer        bool                     `json:"can_answer"`
	Providers        []*ComputeProviderStatus `json:"providers"`
	Overruns         []*ComputeOverrunItem    `json:"overruns"`
	NextCursor       string                   `json:"next_cursor,omitempty"`
	VerifiedHardware []string                 `json:"verified_hardware,omitempty"`
}

// The revision identifies the choice the user confirmed. It remains fixed on retries.
type ComputeProviderDecision struct {
	Provider string `json:"provider"`
	Answer   string `json:"answer"`
	Revision int64  `json:"revision"`
	// A local stop confirmation also names the exact preview displayed.
	PolicyRevision string `json:"policy_revision,omitempty"`
}

// Only direct providers can be stopped or paused.
func computeDirectProvider(provider string) bool {
	return provider == computeProviderSlugs[2] || provider == computeProviderSlugs[3]
}

// The route never turns a provider name or an amount from an unchecked reply into a prompt.
func (self *SidecarApi) computeOverruns(ctx context.Context, cursor string) (*ComputeOverrunsView, error) {
	const route = "GET /compute/overruns"
	settings := self.computeSettings()
	if !computeCursorValid(cursor, settings) {
		return nil, computeArgsError(route, "cursor")
	}
	query := url.Values{}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	result := &ComputeOverrunsView{}
	err := self.sendJson(ctx, &sidecarApiRequest{route: route, operation: "compute_overruns", method: "GET", url: self.computeUrl("/compute/overruns", query), bearer: true}, nil, result)
	if err != nil {
		return nil, err
	}
	if result.Providers == nil || result.Overruns == nil || len(result.Overruns) > settings.AnswerMaxRowCount || !computeCursorValid(result.NextCursor, settings) {
		return nil, computeReplyError(route, "invalid page")
	}
	// A broker cannot propose a model move or designate a trusted route.
	result.VerifiedHardware = nil
	seen := map[string]bool{}
	for _, p := range result.Providers {
		if p == nil || !computeDirectProvider(p.Provider) || seen[p.Provider] || p.Count < 0 || p.OverrunNanoUsd < 0 || p.Revision < 0 || p.SinceAnswer < 0 {
			return nil, computeReplyError(route, "invalid provider")
		}
		seen[p.Provider] = true
		p.StopPreview = nil
		if !slices.Contains([]string{"in_use", "kept", "paused", "stopped"}, p.State) || (p.State == "paused" && !p.Open) || (p.Open && (p.State == "kept" || p.State == "stopped")) {
			return nil, computeReplyError(route, "invalid provider state")
		}
	}
	for _, item := range result.Overruns {
		if item == nil || item.ChargeId == (Id{}) || !seen[computeProviderSlugs[item.Provider]] || item.OverrunNanoUsd <= 0 || item.AmountNanoUsd < item.OverrunNanoUsd || item.SettleTimeMs <= 0 || !computeBindingBudgetValid(item.BindingBudget) || !computeCatalogIdValid(item.CatalogId, settings) || (item.DeclaredId != "" && !computeCatalogIdValid(item.DeclaredId, settings)) {
			return nil, computeReplyError(route, "invalid charge")
		}
	}
	return result, nil
}

// Community has no broker projection. Apply the local device checks on
// every network. A desktop app also checks its own process ancestry.
func (self *Sidecar) overrunReader(ctx context.Context, identity *SidecarIdentity) bool {
	state, err := self.configState()
	if err != nil || state == nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return false
	}
	row := state.SidecarRow(identity.SidecarId)
	if !configRowMemberDevice(row) || configRowEnclave(row) || len(row.GetDelegationId()) > 0 || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 {
		return false
	}
	if desktop, ok := any(self).(interface {
		HarnessAncestor(context.Context, int) bool
	}); ok && desktop.HarnessAncestor(ctx, os.Getpid()) {
		return false
	}
	return true
}

// All decisions are made on devices with a verified untagged policy writer, by the built-in role or by an own role's
// policy right.
func (self *Sidecar) mayAnswerOverrun() bool {
	identity := self.Identity()
	state, err := self.configState()
	if err != nil || state == nil || identity == nil || identity.NetworkId != state.NetworkId() {
		return false
	}
	_, signer, untagged := (&computeNetworkDisclosureConfig{state: state}).device(identity.SidecarId)
	row := state.SidecarRow(identity.SidecarId)
	memberId, _ := configRowMember(row)
	return untagged && signer != nil && !configRowReadOnly(row) && signer.approvalCapable && state.Rights(memberId).Has(MemberRightPolicy)
}

// Whether the signed policy this device stands on stops the provider's direct calls.
func (self *Sidecar) directStopped(provider string) bool {
	state, err := self.configState()
	if err != nil || state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl != nil && slices.Contains(acl.Rows().GetComputeRows().GetDirectStopped(), provider)
}

// Whether the network's settings stop the provider's direct calls: the policy this device stands on, or the newest
// config head, which holds a stop whose base never landed and puts it in force with whichever base comes next. An error
// where the policy holds none and this device can't read the head.
func (self *Sidecar) directStopSaved(ctx context.Context, provider string) (bool, error) {
	if self.directStopped(provider) {
		return true, nil
	}
	_, _, tip, err := self.aclSaveContext(ctx, true)
	if err != nil {
		return false, err
	}
	source, err := tip.Head.ReadFile(ConfigHeadPolicyPath)
	if err == nil && source == nil {
		source, err = tip.Head.ReadFile(ConfigHeadComputePath)
	}
	if err != nil || source == nil {
		return false, err
	}
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return false, err
	}
	return policy.Compute != nil && slices.Contains(policy.Compute.DirectStopped, provider), nil
}

// Takes a stop the broker has no answer of back out of the network's settings, for a person who keeps the provider: out
// of the policy in force, or out of the head alone where its base never landed. Done once neither holds it, though the
// base of this edit is still to land. A device that can't read the head goes by the policy it stands on.
func (self *Sidecar) liftDirectStop(ctx context.Context, decision ComputeProviderDecision) error {
	stopped, err := self.directStopSaved(ctx, decision.Provider)
	if err != nil {
		self.log.Warningf("[compute]whether the newest settings stop %s is not known: %s", decision.Provider, err)
	}
	if !stopped {
		return nil
	}
	if err := self.setDirectStopped(ctx, decision); err != nil {
		if stopped, readErr := self.directStopSaved(ctx, decision.Provider); readErr != nil || stopped {
			return err
		}
	}
	return nil
}

// The signed edit can only change one provider on the direct path. Compare
// the compiled rows after removing just that field to protect all other rules.
// In a browser it takes the person's presence key once, since the work of every
// agent of the network follows it (harness_save.go). Where the log takes an entry
// before the base, it is planned and checked again and the person isn't asked
// again (saveOverNewEntries).
func (self *Sidecar) setDirectStopped(ctx context.Context, decision ComputeProviderDecision) error {
	actor, err := self.directStopActor(ctx, decision)
	if err != nil {
		return err
	}
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSavePolicy, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		if decision.Answer == "stop" {
			facts.part(HarnessSaveWordProviderStopped, "the whole network stops using a provider")
		} else {
			facts.part(HarnessSaveWordProviderResumed, "the whole network uses a provider again")
		}
		facts.name(ApprovalLineProvider, decision.Provider).network(HarnessSaveFactNetwork, self.TokenNetworkName(), actor.state.NetworkId())
	}),
		content: fmt.Appendf(nil, "%s %s %d %s", decision.Answer, decision.Provider, decision.Revision, decision.PolicyRevision)})
	if err != nil {
		return err
	}
	asked := gate.waits(nil)
	if asked {
		if err := gate.confirm(ctx, actor.state.NetworkId()); err != nil {
			return err
		}
	}
	// the person took their time: they confirmed one change to the policy they were shown
	writer, confirmed, again := actor.writer, actor.tip, asked
	_, err = self.saveOverNewEntries(ctx, func() (*bridge.AuthPin, error) {
		if again {
			if actor, err = self.directStopActor(ctx, decision); err != nil {
				return nil, err
			}
			if asked && (actor.tip.Version != confirmed.Version || actor.tip.Chain != confirmed.Chain || !self.mayAnswerOverrun()) {
				return nil, ErrComputeProviderChoice
			}
			writer = actor.writer
		}
		again = true
		return nil, actor.setDirectStopped(ctx, decision.Provider, decision.Answer == "stop")
	})
	return self.finishPolicySave(ctx, writer, err)
}

// The writer of a stop or a resume at the head it edits. A stop is refused
// unless its outcomes are still those the person was shown.
func (self *Sidecar) directStopActor(ctx context.Context, decision ComputeProviderDecision) (*computeNetworkDisclosureActor, error) {
	var writer *ConfigWriter
	var state *ConfigState
	var tip *ConfigHeadTip
	at := func() (*ConfigState, *ConfigHeadTip, error) {
		var err error
		writer, state, tip, err = self.aclSaveContext(ctx, false)
		return state, tip, err
	}
	if decision.Answer == "stop" {
		// Check the same dispositions again at the exact head the writer will edit.
		status := &ComputeProviderStatus{Provider: decision.Provider}
		if err := self.computeProviderPreviews(ctx, &ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{status}}, at); err != nil {
			return nil, err
		}
		if !status.confirmsStop(decision) {
			return nil, ErrComputeProviderChoice
		}
	} else if _, _, err := at(); err != nil {
		return nil, err
	}
	return &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: self.clock.Now(), repoKeyAt: self.aclRepoKeyAt()}, nil
}

// A stop must describe exactly the routes shown at confirmation.
func (self *ComputeProviderStatus) confirmsStop(decision ComputeProviderDecision) bool {
	return self.Provider == decision.Provider && decision.Answer == "stop" && self.StopPreview.Complete(decision.Provider) && self.StopPreview.PolicyRevision == decision.PolicyRevision
}

// The writer compiles the before and after policy at one verified head.
func (self *computeNetworkDisclosureActor) setDirectStopped(ctx context.Context, provider string, stopped bool) error {
	if !computeDirectProvider(provider) {
		return ErrComputeProviderChoice
	}
	_, err := self.saveChecked(ctx, func(source []byte) ([]byte, error) {
		return editDirectStopped(source, provider, stopped)
	}, func(before, after *protocol.AclRows) bool {
		want := slices.Clone(before.GetComputeRows().GetDirectStopped())
		want = slices.DeleteFunc(want, func(s string) bool { return s == provider })
		if stopped {
			want = append(want, provider)
		}
		slices.Sort(want)
		if !slices.Equal(want, after.GetComputeRows().GetDirectStopped()) {
			return false
		}
		strip := func(rows *protocol.AclRows) {
			if rows.GetComputeRows() != nil {
				rows.ComputeRows.DirectStopped = nil
			}
		}
		return computeNetworkDisclosureRowsCompare(before, after, strip)
	})
	return err
}

// Refresh the projection for a hint or a screen read. Recheck the device before display.
func (self *ComputeClient) Overruns(ctx context.Context, cursor string) (*ComputeOverrunsView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	identity := self.host.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if device, ok := self.host.(*Sidecar); ok && !device.overrunReader(ctx, identity) {
		return nil, ErrComputeProviderChoice
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	result, err := api.computeOverruns(ctx, cursor)
	if err != nil {
		return nil, err
	}
	current := self.host.currentIdentity()
	if current == nil || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId {
		return nil, ErrComputeProviderChoice
	}
	// The broker cannot supply display text. Names are read under the
	// current device's own permissions and carry their trust markers.
	names := self.labeler(ctx)
	for _, p := range result.Providers {
		if device, ok := self.host.(*Sidecar); ok && p.Open {
			// the person's answer, or that of anyone else who may write the policy, is what its calls wait for once paused
			device.noteHeldWait(&HarnessWait{Row: "K-129", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "an answer about " + p.Provider})
		}
		p.AnsweredByName = nil
		if p.AnsweredBy != nil {
			p.AnsweredByName = self.answererName(names, *p.AnsweredBy)
		}
	}
	for _, item := range result.Overruns {
		item.nameBy(names)
	}
	device, ok := self.host.(*Sidecar)
	result.CanAnswer = result.CanAnswer && ok && device.mayAnswerOverrun()
	if cursor == "" {
		self.observeOverruns(result, identity.NetworkId)
	}
	if ok {
		// a device that reads no settings shows its providers without previews
		_ = device.computeProviderPreviews(ctx, result, func() (*ConfigState, *ConfigHeadTip, error) {
			if result.CanAnswer {
				_, writable, head, err := device.aclSaveContext(ctx, true)
				if err == nil {
					return writable, head, nil
				}
				device.log.Infof("[compute]the network's settings can't be saved from this device: %s", err)
			}
			state, _, err := device.computePolicySnapshot()
			return state, nil, err
		})
		current = self.host.currentIdentity()
		if current == nil || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId ||
			current.ClientId != identity.ClientId || current.Generation != identity.Generation ||
			!device.overrunReader(ctx, current) || result.CanAnswer && !device.mayAnswerOverrun() {
			return nil, ErrComputeProviderChoice
		}
	}
	return result, nil
}

// Whether a read of the questions that failed asks for another. The hint that asked for it does not come twice, so a
// person would hear nothing of an overrun whose one read the network or the service failed. A device that may not read
// them, and a refusal, stay as they are.
func computeOverrunReadRepeats(err error) bool {
	if err == nil || errors.Is(err, ErrComputeProviderChoice) || errors.Is(err, ErrSidecarNoIdentity) {
		return false
	}
	var refusal *SidecarApiError
	return !errors.As(err, &refusal) || refusal.Status/100 != 4 || refusal.Status == http.StatusTooManyRequests
}

// A confirmed act. Recheck the state against what the person saw before
// committing a signed change. The broker serializes against other writers.
func (self *ComputeClient) AnswerOverrun(ctx context.Context, decision ComputeProviderDecision, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || !computeDirectProvider(decision.Provider) || decision.Revision < 0 {
		return ErrComputeProviderChoice
	}
	device, ok := self.host.(*Sidecar)
	if !ok || !device.mayAnswerOverrun() {
		return ErrComputeProviderChoice
	}
	view, err := self.Overruns(ctx, "")
	if err != nil {
		return err
	}
	if !view.CanAnswer {
		return ErrComputeProviderChoice
	}
	for _, p := range view.Providers {
		if p.Provider != decision.Provider {
			continue
		}
		// A reply may have been lost after the previous write committed. Let
		// the broker verify this exact replay without signing another edit.
		if p.Revision == decision.Revision+1 {
			return self.postOverrun(ctx, decision)
		}
		if p.Revision != decision.Revision {
			return ErrComputeProviderChoice
		}
		switch decision.Answer {
		case "keep":
			if !p.Open {
				return ErrComputeProviderChoice
			}
			// A stop whose answer the broker never took leaves its question open and its edit in the policy, which
			// would go on refusing the provider the person now keeps, with no stop on record for a resume to lift.
			if err := device.liftDirectStop(ctx, decision); err != nil {
				return err
			}
		case "stop", "resume":
			if (decision.Answer == "resume") != (p.State == "stopped") {
				return ErrComputeProviderChoice
			}
			if decision.Answer == "stop" && !p.confirmsStop(decision) {
				return ErrComputeProviderChoice
			}
			if err := device.setDirectStopped(ctx, decision); err != nil {
				return err
			}
		default:
			return ErrComputeProviderChoice
		}
		return self.postOverrun(ctx, decision)
	}
	return ErrComputeProviderChoice
}

// An identical replay returns the revision the first answer created.
func (self *ComputeClient) postOverrun(ctx context.Context, decision ComputeProviderDecision) error {
	api, err := self.api()
	if err != nil {
		return err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	const route = "POST /compute/overruns"
	// The local routing observation never leaves this device.
	decision.PolicyRevision = ""
	var reply struct {
		Revision int64 `json:"revision"`
	}
	if err := api.sendJson(ctx, &sidecarApiRequest{route: route, operation: "compute_answer_overrun", method: "POST", url: api.computeUrl("/compute/overruns", nil), bearer: true}, &decision, &reply); err != nil {
		return err
	}
	if reply.Revision != decision.Revision+1 {
		return computeReplyError(route, "unexpected revision")
	}
	self.answeredOverrun(decision.Provider, reply.Revision)
	self.ask()
	return nil
}

// Every accepted answer ends the provider's pause, so this device's next call goes out without waiting for the read
// ask starts; revision keeps a read taken before the answer from bringing the pause back.
func (self *ComputeClient) answeredOverrun(provider string, revision int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	last, ok := self.overrunNotices[provider]
	if !ok || revision < last.revision {
		return
	}
	last.revision = revision
	self.overrunNotices[provider] = last
	self.pausedProviders = slices.DeleteFunc(slices.Clone(self.pausedProviders), func(paused string) bool { return paused == provider })
}

// A host that can say whose a device of its network is.
type computeMemberHost interface {
	// The member the verified config admits sidecarId for, nil for a tagged device or one it does not name.
	sidecarMember(sidecarId Id) *Id
}

// See computeMemberHost.
func (self *Sidecar) sidecarMember(sidecarId Id) *Id {
	authority := self.authority()
	if authority == nil {
		return nil
	}
	admission := authority.Admission(sidecarId)
	if admission == nil || len(admission.TagIds) != 0 || admission.MemberId == (Id{}) {
		return nil
	}
	memberId := admission.MemberId
	return &memberId
}

// Who gave an answer: the person whose device signed it, as DESIGN-UI's T60 names them, or that device where the config
// names no person for it.
func (self *ComputeClient) answererName(names *ComputeLabeler, sidecarId Id) *ComputeDisplayName {
	if host, ok := self.host.(computeMemberHost); ok {
		if memberId := host.sidecarMember(sidecarId); memberId != nil {
			if name := names.Member(memberId); name.Trust == ComputeNamePlain {
				return name
			}
		}
	}
	return names.Sidecar(sidecarId)
}

// The UTC day each kept provider was last told of, by provider. A device that starts again reads it, so that a day has
// one notice whatever starts it holds (D-OVR-7): a phone's app starts many times in a day.
type computeNoticeDays struct {
	KeptDays map[string]string `json:"kept_days"`
}

const (
	computeNoticeStoreName = "compute-notices"
	computeNoticeDaysName  = "overruns.json"
)

// A host that keeps this device's notices, sealed in the network's local state.
type computeNoticeHost interface {
	computeNoticeStore() (SidecarStore, error)
}

// See computeNoticeHost.
func (self *Sidecar) computeNoticeStore() (SidecarStore, error) {
	return self.LocalStore().Directory(computeNoticeStoreName, computeNoticeStoreName)
}

// The kept days of an earlier run, none on a host that keeps none. One that does not read may tell a day twice, which
// is better than telling it never.
func (self *ComputeClient) readKeptDays() map[string]string {
	host, ok := self.host.(computeNoticeHost)
	if !ok {
		return nil
	}
	days, err := func() (*computeNoticeDays, error) {
		store, err := host.computeNoticeStore()
		if err != nil {
			return nil, err
		}
		reader, err := store.Open(computeNoticeDaysName)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		// a sealed file is whole only once its last byte has been read
		data, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		days := &computeNoticeDays{}
		return days, json.Unmarshal(data, days)
	}()
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		self.log.Warningf("[compute]the days of the earlier overrun notices do not read: %s", err)
		return nil
	}
	return days.KeptDays
}

// Keeps the day each kept provider was last told of.
func (self *ComputeClient) writeKeptDays(keptDays map[string]string) {
	host, ok := self.host.(computeNoticeHost)
	if !ok {
		return
	}
	if err := func() error {
		store, err := host.computeNoticeStore()
		if err != nil {
			return err
		}
		writer, err := store.Create(computeNoticeDaysName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if err := json.NewEncoder(writer).Encode(&computeNoticeDays{KeptDays: keptDays}); err != nil {
			return err
		}
		return writer.Commit()
	}(); err != nil {
		self.log.Warningf("[compute]the day of an overrun notice is not kept: %s", err)
	}
}

// One small cursor per provider, never a list of the network's calls.
type computeOverrunNotice struct {
	revision int64
	chargeId Id
	latestMs int64
	// how many overruns the view that moved the cursor counted
	count   int64
	keptDay string
}

// Whether a view whose latest overrun is item holds one the cursor has not passed. The broker keeps a settlement's time
// to the minute (compute-1) and draws its call's id at random, so neither says which of one minute's overruns came
// later: the view's count does, and so it does for one that settled in an earlier minute and was booked after. A view
// read before the cursor's counts fewer.
func (self *computeOverrunNotice) behind(item *ComputeOverrunItem, count int64) bool {
	if item.SettleTimeMs != self.latestMs {
		return self.latestMs < item.SettleTimeMs
	}
	return self.count < count || self.chargeId.Cmp(item.ChargeId) < 0
}

// Coalesce duplicate refreshes and throttle accepted providers to one notice
// per UTC day, whose first read after a start leaves out the days before it.
// The event carries no account, model, agent or charge details.
func (self *ComputeClient) observeOverruns(view *ComputeOverrunsView, networkId Id) {
	for _, notice := range self.overrunNoticesOf(view, networkId) {
		self.host.emitEvent(notice)
	}
}

// What view tells this device for the first time, with the cursors moved past it. The day of a kept provider's notice is
// on the disk before the notice is raised, so that a run that ends between the two does not tell the day again.
func (self *ComputeClient) overrunNoticesOf(view *ComputeOverrunsView, networkId Id) []SidecarEvent {
	// one read's notices at a time, so that the days are kept in the order they were told
	self.noticeLock.Lock()
	defer self.noticeLock.Unlock()
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.overrunNetworkId == networkId
	}()
	var earlierDays map[string]string
	if !started {
		earlierDays = self.readKeptDays()
	}
	notices := []SidecarEvent{}
	keptDays, told := map[string]string{}, false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !started {
			self.overrunNetworkId = networkId
			self.overrunNotices = map[string]computeOverrunNotice{}
		}
		paused := []string{}
		for _, p := range view.Providers {
			last, known := self.overrunNotices[p.Provider]
			if !known {
				last.keptDay = earlierDays[p.Provider]
			}
			if p.Revision < last.revision {
				if slices.Contains(self.pausedProviders, p.Provider) {
					paused = append(paused, p.Provider)
				}
				continue
			}
			if p.State == "paused" {
				paused = append(paused, p.Provider)
			}
			fresh := p.Revision > last.revision
			last.revision = p.Revision
			notify := fresh && p.Open && view.CanAnswer
			for _, item := range view.Overruns {
				if computeProviderSlugs[item.Provider] != p.Provider {
					continue
				}
				if last.behind(item, p.Count) {
					last.latestMs = item.SettleTimeMs
					last.chargeId = item.ChargeId
					last.count = p.Count
					if p.State == "kept" {
						day := time.UnixMilli(last.latestMs).UTC().Format(time.DateOnly)
						// an overrun in the answer's own minute has a time before the answer: the broker counts those since
						if day != last.keptDay && (p.SinceAnswer > 0 || item.SettleTimeMs > p.AnswerTimeMs) {
							// a device that starts again tells of no earlier day it may not have told of: only of today
							notify = known || day == self.clock.Now().UTC().Format(time.DateOnly)
							last.keptDay = day
							told = true
						}
					} else if p.Open {
						notify = true
					}
				}
				break
			}
			self.overrunNotices[p.Provider] = last
			if notify {
				notices = append(notices, SidecarEvent{Kind: SidecarEventComputeOverrun, Outcome: p.Provider})
			}
		}
		self.pausedProviders = paused
		for provider, last := range self.overrunNotices {
			if last.keptDay != "" {
				keptDays[provider] = last.keptDay
			}
		}
	}()
	if told {
		self.writeKeptDays(keptDays)
	}
	return notices
}

// A projection cached only for the currently running network. The broker
// always enforces its own durable pause, even before a hint has arrived.
func (self *Sidecar) pausedDirectProviders() []string {
	client, err := self.ComputeClient()
	identity := self.Identity()
	if err != nil || client == nil || identity == nil {
		return nil
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	if client.overrunNetworkId != identity.NetworkId {
		return nil
	}
	return slices.Clone(client.pausedProviders)
}
