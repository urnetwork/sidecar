//go:build !ios_extension && !sidecar_http && !js

// Human provider choices share the verified config writer. Only a stop or a
// resume edits policy. A keep acknowledges the broker's question.
package sidecar

import (
	"context"
	"errors"
	"fmt"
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

// All decisions are made on devices with a verified untagged policy writer.
func (self *Sidecar) mayAnswerOverrun() bool {
	identity := self.Identity()
	state, err := self.configState()
	if err != nil || state == nil || identity == nil || identity.NetworkId != state.NetworkId() {
		return false
	}
	_, signer, untagged := (&computeNetworkDisclosureConfig{state: state}).device(identity.SidecarId)
	return untagged && signer != nil && !configRowReadOnly(state.SidecarRow(identity.SidecarId)) && signer.approvalCapable && (configAdminSignerRole(signer.role) || signer.role == bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)
}

// The signed edit can only change one provider on the direct path. Compare
// the compiled rows after removing just that field to protect all other rules.
func (self *Sidecar) setDirectStopped(ctx context.Context, decision ComputeProviderDecision) error {
	var writer *ConfigWriter
	var state *ConfigState
	var tip *ConfigHeadTip
	at := func() (*ConfigState, *ConfigHeadTip, error) {
		var err error
		writer, state, tip, err = self.aclSaveContext(ctx, false)
		return state, tip, err
	}
	stopped := decision.Answer == "stop"
	if stopped {
		// Check the same dispositions again at the exact head the writer will edit.
		status := &ComputeProviderStatus{Provider: decision.Provider}
		if err := self.computeProviderPreviews(ctx, &ComputeOverrunsView{CanAnswer: true, Providers: []*ComputeProviderStatus{status}}, at); err != nil {
			return err
		}
		if !status.confirmsStop(decision) {
			return ErrComputeProviderChoice
		}
	} else if _, _, err := at(); err != nil {
		return err
	}
	actor := &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: self.clock.Now(), repoKeyAt: self.aclRepoKeyAt()}
	return self.finishDirectStopped(ctx, writer, actor.setDirectStopped(ctx, decision.Provider, stopped))
}

// Publishes the base the API refused for now, one a minute being a network's allowance (§7.9). The config head holds
// the person's change by then, and a stop is confirmed only against settings whose base has landed, so on a phone
// that is a person's one device no second try could finish it. A refusal of any other request, or a wait longer than
// one publish may take, is the answer.
func (self *Sidecar) finishDirectStopped(ctx context.Context, writer *ConfigWriter, err error) error {
	for {
		var limited *SidecarApiError
		if !errors.As(err, &limited) || limited.Route != sidecarApiConfigBaseRoute || limited.Status != http.StatusTooManyRequests {
			return err
		}
		wait := time.Duration(limited.RetryAfterMs) * time.Millisecond
		if wait <= 0 || writer.settings.PublishTimeout < wait {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-self.clock.After(wait):
		}
		if _, err = writer.PublishBase(ctx, false); errors.Is(err, ErrConfigWriterNothing) {
			// another device's base names the head already
			return nil
		}
	}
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
			p.AnsweredByName = names.Sidecar(*p.AnsweredBy)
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

// One small cursor per provider, never a list of the network's calls.
type computeOverrunNotice struct {
	revision int64
	chargeId Id
	latestMs int64
	keptDay  string
}

// Coalesce duplicate refreshes and throttle accepted providers to one notice
// per UTC day, whose first read after a start leaves out the days before it.
// The event carries no account, model, agent or charge details.
func (self *ComputeClient) observeOverruns(view *ComputeOverrunsView, networkId Id) {
	notices := []SidecarEvent{}
	paused := []string{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.overrunNetworkId != networkId {
			self.overrunNetworkId = networkId
			self.overrunNotices = map[string]computeOverrunNotice{}
		}
		for _, p := range view.Providers {
			last, known := self.overrunNotices[p.Provider]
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
				if item.SettleTimeMs > last.latestMs || item.SettleTimeMs == last.latestMs && last.chargeId.Cmp(item.ChargeId) < 0 {
					last.latestMs = item.SettleTimeMs
					last.chargeId = item.ChargeId
					if p.State == "kept" {
						day := time.UnixMilli(last.latestMs).UTC().Format(time.DateOnly)
						if day != last.keptDay && item.SettleTimeMs > p.AnswerTimeMs {
							// a device that starts again can't tell what it showed on an earlier day, so it says nothing of one
							notify = known || day == self.clock.Now().UTC().Format(time.DateOnly)
							last.keptDay = day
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
	}()
	for _, notice := range notices {
		self.host.emitEvent(notice)
	}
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
