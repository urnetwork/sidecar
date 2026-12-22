//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// One recorded Claude hook on two distinct devices in the private hosted
// world. There is no harness process, external provider or release override.
package sidecar

import (
	"context"
	"sync/atomic"
	"time"
)

// The transcript supplies each turn explicitly. Keep its wait and refresh
// jobs on the test thread so timer callbacks cannot consume a later turn.
type recordedFloorClock struct {
	Clock
}

// Leave callbacks dormant so only the recorded turns advance the fixture.
func (recordedFloorClock) AfterFunc(time.Duration, func()) func() bool {
	return func() bool { return true }
}

// A transcript for the session, the asking phone and its current signed thread.
// Tests exercise the actual dispatch queue and read replies from the sender.
type RecordedFloorSession struct {
	live         atomic.Bool
	host         *AttachedHarnessHost
	relay        *AttachedHarnessRelay
	phone        *Sidecar
	registration *AgentRegistration
	session      *attachedSession
	sent         *AgentSendResult
	recorded     int
	delivered    int
}

// Only the enrolled member's own fixture agent can be the destination. Reopen
// the local vault at every use and supply exactly one in-memory recorded path.
func NewRecordedFloorSessionForTest(phone, laptop *Sidecar, registration *AgentRegistration) (*RecordedFloorSession, error) {
	if phone == nil || laptop == nil {
		return nil, errAttachedStale
	}
	sender, err := phone.attachedVault()
	if err != nil {
		return nil, err
	}
	recipient, err := laptop.attachedVault()
	if err != nil {
		return nil, err
	}
	origin, target := phone.Identity(), laptop.Identity()
	if origin == nil || target == nil || origin.NetworkId != target.NetworkId || sender.place.sidecarId == recipient.place.sidecarId ||
		sender.place.memberId != recipient.place.memberId || registration == nil || registration.Card == nil ||
		registration.Name != "floor-review" || registration.Card.Name != registration.Name ||
		registration.Card.SidecarId != recipient.place.sidecarId || registration.Card.AgentId != registration.AgentId {
		return nil, errAttachedStale
	}
	host, err := laptop.NewAttachedHarnessHost()
	if err != nil {
		return nil, err
	}
	host.clock = recordedFloorClock{Clock: host.clock}
	if err := host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		return nil, err
	}
	row := &attachedSession{
		Agent: registration.Name, Harness: "claude", Version: "2.1.334", Session: "recorded-floor", Label: "private fixture",
		Idle: true, Permissions: "ask", Path: "hook",
		Models: []*attachedModel{{Id: "claude-opus-5-5", Name: "Opus 5.5", Efforts: []string{"low", "max"}, By: "subagent"}},
	}
	relay := &AttachedHarnessRelay{NetworkId: target.NetworkId, Binary: row.Harness, Agent: string(row.Agent), Version: row.Version,
		Client: "claude-code", Process: ProcessIdentity{Pid: 73, StartMillis: 91}}
	fixture := &RecordedFloorSession{host: host, relay: relay, phone: phone, registration: registration, session: row}
	fixture.live.Store(true)
	relay.Current = fixture.live.Load
	host.register = func(_ context.Context, vault *attachedVault, seen *AttachedHarnessRelay, hook *AttachedHarnessHook) (AgentName, error) {
		if seen != relay || hook.Session != row.Session || hook.Process != relay.Process || registration.Card.SidecarId != vault.place.sidecarId ||
			registration.Card.IsRetired() || !fixture.live.Load() {
			return "", errAttachedStale
		}
		return registration.Name, nil
	}
	host.vault = func() (*attachedVault, error) {
		vault, err := laptop.attachedVault()
		if err != nil {
			return nil, err
		}
		if vault.place.sidecarId != recipient.place.sidecarId || vault.place.memberId != recipient.place.memberId {
			return nil, errAttachedStale
		}
		// attachedVault parses its own fresh copy. The release table and
		// every other caller's view of the release stay unchanged.
		for _, path := range vault.paths.Paths {
			if path.Binary == row.Harness && path.Version == row.Version && path.Path == row.Path {
				path.State = "pass"
			}
		}
		return vault, nil
	}
	// The simulated peer accepts only its fixed test terms. No disclosure
	// is stored as acknowledged, even in this private network.
	host.consent = func(_ context.Context, binary string) error {
		if binary != row.Harness {
			return errAttachedDisclosure
		}
		return nil
	}
	return fixture, nil
}

// Project the recorded offer through the current personal and network gates.
// The fixture text exists only for this display and gives no send authority.
func (self *RecordedFloorSession) Picker(ctx context.Context, all bool) (*InferPicker, error) {
	vault, err := self.phone.attachedVault()
	if err != nil {
		return nil, err
	}
	identity := self.phone.Identity()
	offer := &attachedOffer{hostId: self.registration.Card.SidecarId, agentId: self.registration.AgentId,
		device: "dana-laptop", updated: self.host.clock.Now(), session: self.session}
	notices := &ComputeDisclosureList{Disclosures: []*ComputeDisclosureView{{
		Id: "harness:claude", Version: 1, Revision: 1, Locale: "en", Label: ComputeLabelNone,
		Asks: true, Summary: "recorded harness", Exposed: []string{"task"}, Private: []string{"local"},
	}}}
	choices, err := attachedChoices(vault, identity.NetworkId, identity.Generation, []*attachedOffer{offer}, notices)
	if err != nil {
		return nil, err
	}
	gate, err := self.phone.attachedGate(ctx)
	if err != nil {
		return nil, err
	}
	rows := attachedModelRows(choices, "", gate.allowsAttached)
	return BuildInferPicker(&InferModelsListing{Entries: rows}, nil, PickerChat, all, "")
}

// Publish the recorded session's offer from its host, as its start hook does.
func (self *RecordedFloorSession) Offer(ctx context.Context) error {
	// A withdrawn binding ends the recording while the request waits. Only
	// a new synthetic turn may reopen it. Never reuse a prior reservation.
	row := self.session
	model := row.Models[0]
	hook := &AttachedHarnessHook{
		NetworkId: self.relay.NetworkId, Process: self.relay.Process, Binary: row.Harness, Version: row.Version, Session: row.Session,
		Project: row.Label, Permission: row.Permissions, Model: model.Id, Effort: "max", Start: true, Idle: true, Paths: []string{row.Path},
		Models: []AttachedHarnessModel{{Id: model.Id, Name: model.Name, Efforts: model.Efforts}},
		RecordStart: func(context.Context, AttachedTaskOrigin) error {
			self.recorded++
			return nil
		},
	}
	return self.host.Observe(ctx, self.relay, hook)
}

// Simulate a pre-floor client by posting exactly one fixed request with
// the actual sender's signature. All recipient checks still apply.
func (self *RecordedFloorSession) SendLegacy(ctx context.Context) error {
	if err := self.Offer(ctx); err != nil {
		return err
	}
	sender, err := self.phone.attachedVault()
	if err != nil {
		return err
	}
	sent, err := sender.postPerson(ctx, self.session.Agent, nil, &AgentAttachedRun{
		Op: "request", Offer: agentCardIdText(self.registration.Card.SidecarId) + "/" + self.session.Session,
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "inspect the recorded fixture", WhenBusy: "queue",
	})
	if err != nil {
		return err
	}
	self.sent = sent
	return nil
}

// Return each receipt as verified on the phone and independently counted
// recording and delivery attempts. No API can forward the recorded payload.
func (self *RecordedFloorSession) Turn(ctx context.Context, idle bool) (state, reason string, messages, recorded, delivered int, err error) {
	if self.sent == nil {
		return "", "", 0, 0, 0, errAttachedStale
	}
	delivery, err := self.host.Next(ctx, self.relay, self.session.Session, self.session.Path, idle)
	if err != nil {
		return "", "", 0, 0, 0, err
	}
	if delivery != nil {
		if delivery.Thread != self.sent.Message.Thread || delivery.Op != "request" || delivery.Text == "" {
			return "", "", 0, 0, 0, errAttachedStale
		}
		self.delivered++
	}
	sender, err := self.phone.attachedVault()
	if err != nil {
		return "", "", 0, 0, 0, err
	}
	thread, err := sender.agents.Thread(ctx, self.sent.RepoId, self.sent.Message.Thread)
	if err != nil {
		return "", "", 0, 0, 0, err
	}
	card, err := sender.card(ctx, thread, nil)
	if err != nil {
		return "", "", 0, 0, 0, err
	}
	return card.State, card.Reason, len(thread.Messages), self.recorded, self.delivered, nil
}

// Withdraw only this isolated relay.
func (self *RecordedFloorSession) Close(ctx context.Context) error {
	self.live.Store(false)
	return self.host.CloseRelay(ctx, self.relay)
}

// Render a fixed lab recording against the current enrolled device's real
// policy. Its ids are never published, and there is no send or grant path.
func RecordedFloorTaskForTest(ctx context.Context, core *Sidecar, binary string) ([]*AttachedModelChoice, error) {
	if core == nil || (binary != "claude" && binary != "codex") {
		return nil, errAttachedInput
	}
	identity := core.Identity()
	vault, err := core.attachedVault()
	if err != nil {
		return nil, err
	}
	if identity == nil || identity.SidecarId != vault.place.sidecarId {
		return nil, errAttachedStale
	}
	if err := core.checkAttachedModel(ctx, binary); err != nil {
		return nil, err
	}
	notices, err := core.ComputeDisclosures(ctx, "en")
	if err != nil {
		return nil, err
	}
	if current := core.Identity(); current == nil || current.Generation != identity.Generation || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId {
		return nil, errAttachedStale
	}
	offer := &attachedOffer{
		device: "private recording", updated: vault.agents.clock.Now(),
		session: &attachedSession{
			Session: "recorded-training", Harness: binary, Permissions: "ask", Idle: true,
			Models: []*attachedModel{{Id: "recorded", Name: "recorded lab", Efforts: []string{"low"}}},
		},
	}
	return attachedChoices(vault, identity.NetworkId, identity.Generation, []*attachedOffer{offer}, notices)
}
