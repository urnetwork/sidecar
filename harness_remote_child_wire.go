//go:build !ios_extension && !sidecar_http && !js

// One bounded child on an independently authenticated management channel
// (QD-2073). No workspace, credentials, program, sessions or event stream.
package sidecar

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"time"
)

// The parent is an equality check against the carried origin. The card
// binds its durable identity separately from the Harness's ephemeral id.
type harnessChildOffer struct {
	Egress       EnclaveEgressMode `json:"egress"`
	Dials        bool              `json:"dials"`
	Parent       Id                `json:"parent"`
	Card         Id                `json:"parent_card"`
	ParentName   AgentName         `json:"parent_name"`
	Leaf         string            `json:"parent_node"`
	Depth        int               `json:"depth"`
	Marks        HarnessMark       `json:"marks"`
	Name         string            `json:"name"`
	Model        string            `json:"model"`
	Instructions string            `json:"instructions"`
	Tools        []string          `json:"tools"`
	Budget       *HarnessBudget    `json:"budget"`
	Turns        int               `json:"turns"`
	Deadline     time.Time         `json:"deadline"`
	AnswerSchema json.RawMessage   `json:"answer_schema,omitempty"`
	// The connected harness's session that asked, for a subagent of its own (harness_subagent_remote_wire.go)
	Asker *RunAsker `json:"asker,omitempty"`
}

// Registration replies never contain model output.
type harnessChildRegistration struct {
	Agent Id     `json:"agent"`
	Run   Id     `json:"run"`
	Name  string `json:"name"`
	Card  Id     `json:"card"`
}

// A terminal answer can be read only for this same child on this link.
type harnessChildCompletion struct {
	Agent   Id          `json:"agent"`
	Run     Id          `json:"run"`
	Ended   bool        `json:"ended"`
	Checked bool        `json:"checked"`
	Marks   HarnessMark `json:"marks"`
	// Whether the run was tainted once it had its answer, which its end always says. Nil where the host said nothing,
	// which its reader takes for tainted (answerTaints).
	Tainted *bool  `json:"tainted,omitempty"`
	Text    string `json:"text"`
	// Set while a call of the child has waited for its device past the hold.
	// It says neither what the call waits for nor who is at the device.
	Held bool `json:"held,omitempty"`
	// whether it leaves an outward act whose outcome isn't known, which the parent's session goes on asking about
	Open bool `json:"open,omitempty"`
	// for the subagent of a connected harness alone: what its session may read before the end
	Asked *harnessAskedProgress `json:"asked,omitempty"`
}

// Whether the host said that the run is tainted.
func (self *harnessChildCompletion) saysTainted() bool { return self.Tainted != nil && *self.Tainted }

// The exact card, run and assigned name must all be present.
func (self *harnessChildRegistration) valid() bool {
	return self.Agent != (Id{}) && self.Run != (Id{}) && self.Card != (Id{}) && self.Name != ""
}

// One encoder for names, types and required fields at both ends.
func (self *harnessChildOffer) command() (*HarnessRpcCommand, error) {
	data, err := json.Marshal(self)
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcLaunchAgent)
	if err != nil || cmd.fields.UnmarshalJSON(data) != nil {
		return nil, ErrHarnessRpcMalformed
	}
	return cmd, nil
}

// Reject duplicate members before Pi's normal last-value rule, as for
// the separately admitted program entry. Never accept another grant.
func harnessOfferedChild(cmd *HarnessRpcCommand) (*harnessChildOffer, error) {
	if cmd == nil || cmd.Type != HarnessRpcLaunchAgent || cmd.Id == "" || !sshLaunchRun(cmd.Origin) {
		return nil, ErrHarnessRpcRefused
	}
	data, err := cmd.fields.MarshalJSON()
	offer := &harnessChildOffer{}
	if err != nil || jsonv2.Unmarshal(data, offer, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, ErrHarnessRpcMalformed
	}
	want, err := offer.command()
	if err != nil || len(want.fields) != len(cmd.fields) {
		return nil, ErrHarnessRpcMalformed
	}
	for _, field := range want.fields {
		if cmd.Field(field.name) == nil {
			return nil, ErrHarnessRpcMalformed
		}
	}
	return offer, nil
}

// A parent cannot revive an expired or launch an unbounded, deeper
// chain by crossing to another host. An explicit tool set is mandatory.
func (self *harnessChildOffer) valid(origin *HarnessOrigin, h *Harness) bool {
	if !sshLaunchRun(origin) || self.Parent != *origin.AgentId || self.Card == (Id{}) || self.ParentName == "" || self.Leaf == "" ||
		self.Marks & ^harnessMarkAll != 0 || self.Depth < 2 || self.Depth > h.settings.AgentDepthCount ||
		self.Name == "" || self.Model == "" || self.Instructions == "" || len(self.Tools) == 0 || self.Turns <= 0 || self.Turns > h.settings.MaxTurnCount ||
		!self.Deadline.IsZero() && !h.clock.Now().Before(self.Deadline) {
		return false
	}
	for i, name := range self.Tools {
		if name == "" || slices.Contains(self.Tools[:i], name) {
			return false
		}
	}
	return true
}

// The native reader verifies the same closed schema at each end. On
// the calling host it also records the tainted values before delivery.
type harnessRemoteReader interface {
	remoteReader(json.RawMessage, *harnessAgentStart) (func(context.Context, *harnessAgent, string) (string, error), error)
}

// Without the native compiler on either endpoint, typed work stays local.
func (self *harnessChildOffer) reader(h *Harness, start *harnessAgentStart) (func(context.Context, *harnessAgent, string) (string, error), error) {
	if len(self.AnswerSchema) == 0 {
		return nil, nil
	}
	compiler, ok := any(h).(harnessRemoteReader)
	if !ok {
		return nil, ErrHarnessRpcRefused
	}
	check, err := compiler.remoteReader(self.AnswerSchema, start)
	if err != nil || check == nil {
		return nil, ErrHarnessRpcRefused
	}
	return check, nil
}

// Status names the live run. The independently authenticated signer,
// unretired card and full ancestry are required on both sides.
func (self *Harness) childAncestry(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin, peer Id) bool {
	return self.childAncestryRefusal(ctx, offer, origin, peer) == nil
}

// Why the ancestry of a child doesn't hold, for this device's own log, or nil
// where it does.
func (self *Harness) childAncestryRefusal(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin, peer Id) error {
	skill, ok := self.skill.(*AgentsHarnessSkill)
	if !ok || skill == nil || skill.client == nil || peer == (Id{}) || !offer.valid(origin, self) {
		return ErrHarnessRpcRefused
	}
	client, err := skill.client()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	if client == nil {
		return ErrHarnessRpcRefused
	}
	status, err := client.Status(ctx, offer.ParentName)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	if status == nil || status.Status == nil || len(status.PassedOver) != 0 {
		return fmt.Errorf("%w: the parent has no status that stands", ErrHarnessRpcRefused)
	}
	if status.Status.RunId != *origin.RunId || status.WriterSidecarId != peer || status.State == AgentStateOffline {
		return fmt.Errorf("%w: the parent's status is another run's, another device's or offline", ErrHarnessRpcRefused)
	}
	if !verifyChildAncestry(ctx, offer, peer, client.Card) {
		return fmt.Errorf("%w: the cards of the parent's line", ErrHarnessRpcRefused)
	}
	return nil
}

// Require the exact root distance. Missing, replaced, retired, repeated
// or superseded cards cannot shorten a chain or inherit another grant.
func verifyChildAncestry(ctx context.Context, offer *harnessChildOffer, peer Id, read func(context.Context, AgentName) (*AgentCardView, error)) bool {
	name := offer.ParentName
	seen := map[AgentName]bool{}
	for depth := offer.Depth - 1; depth > 0; depth-- {
		if name == "" || seen[name] || ctx.Err() != nil {
			return false
		}
		seen[name] = true
		view, err := read(ctx, name)
		if err != nil || view == nil || view.AgentCardRead == nil || view.Card == nil || view.Version == 0 ||
			view.Version != view.Newest || len(view.PassedOver) != 0 {
			return false
		}
		card := view.Card
		if card.Name != name || card.SidecarId == (Id{}) || card.AgentId == (Id{}) || card.SidecarId != view.WriterSidecarId ||
			card.Person() || card.IsRetired() || card.Program != (Id{}) && (name != offer.ParentName || offer.Depth != 2) ||
			name == offer.ParentName && (card.SidecarId != peer || card.AgentId != offer.Card) {
			return false
		}
		name = card.Parent
	}
	return ctx.Err() == nil && name == ""
}
