//go:build !ios_extension && !sidecar_http

// An enclave's internet access as it is, beside what it was chosen to be, and a change of it that waits for its person
// (DESIGN-COMPUTE §11.8):
//
//	chosen   what the config's rows and the sponsor's settings give it, read on this device
//	held     what its running incarnation says that it holds now, which its daemon reads back from its firewall and its tun
//	         (EnclaveEgressFollower.Report). It comes over this device's own session with it, in EVIDENCE's answer. Without
//	         one it is unknown, and never the mode that was chosen
//	why      where it holds none and another mode may have been chosen: its daemon couldn't read the choice, or couldn't
//	         apply it
//	choices  what may be asked for, each with what keeps it from being taken now, by the rules that a review has
//	change   a review's one act, asked for again once the person approved it, if it is still the act that they read
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Why an incarnation holds none (EnclaveEgressReport.Reason).
const (
	EnclaveEgressReasonUnread     = "unread"
	EnclaveEgressReasonNotApplied = "not_applied"
)

// Why a choice can't be taken now (EnclaveEgressOption.Bar): a rule of the network's or of the enclave's kind, input that
// it took while it had no internet, or an incarnation that hasn't said what it took.
const (
	EnclaveEgressBarPolicy     = "policy"
	EnclaveEgressBarAfterInput = "after_input"
	EnclaveEgressBarUnasked    = "unasked"
)

// What an incarnation says of its egress. Mode is "" while it is between two.
type EnclaveEgressReport struct {
	Mode EnclaveEgressMode `json:"mode"`
	// Under exits, which: sidecar:<id> or tag:<id>, as EnclaveEgressState has it.
	Exit string `json:"exit,omitempty"`
	// Under none, an EnclaveEgressReason* value, "" where none was chosen.
	Reason string `json:"reason,omitempty"`
}

// What an incarnation says of itself to its sponsor's device.
type EnclaveEgressAnswer struct {
	// Nil where it gave none.
	Report *EnclaveEgressReport
	// What it took while its internet was off (QD-1991).
	InputKnown  bool
	TookTainted bool
}

// One mode that may be asked for.
type EnclaveEgressOption struct {
	// What Plan takes.
	Choice string            `json:"choice"`
	Mode   EnclaveEgressMode `json:"mode"`
	// The exit's name in the network, its id where it has none.
	ExitName string `json:"exit_name,omitempty"`
	Chosen   bool   `json:"chosen"`
	// An EnclaveEgressBar* value, "" where it can be asked for now.
	Bar string `json:"bar,omitempty"`
}

// See the file header.
type EnclaveEgressStatus struct {
	EnclaveId      Id                `json:"enclave_id"`
	Name           string            `json:"name"`
	Role           string            `json:"role"`
	Incarnation    uint64            `json:"incarnation"`
	Chosen         EnclaveEgressMode `json:"chosen"`
	ChosenExit     string            `json:"chosen_exit,omitempty"`
	ChosenExitName string            `json:"chosen_exit_name,omitempty"`
	// Nil where the enclave didn't answer.
	Held         *EnclaveEgressReport   `json:"held,omitempty"`
	HeldExitName string                 `json:"held_exit_name,omitempty"`
	Options      []*EnclaveEgressOption `json:"options"`
}

// The report as EVIDENCE carries it.
func (self *EnclaveEgressReport) wire() *protocol.EnclaveEgressNow {
	if self == nil {
		return nil
	}
	return &protocol.EnclaveEgressNow{Mode: string(self.Mode), Exit: self.Exit, Reason: self.Reason}
}

// The report that an answer carries, nil for none and for one that doesn't read whole.
func enclaveEgressReportOf(said *protocol.EnclaveEgressNow) *EnclaveEgressReport {
	if said == nil {
		return nil
	}
	report := &EnclaveEgressReport{Mode: EnclaveEgressMode(said.GetMode()), Exit: said.GetExit(), Reason: said.GetReason()}
	if report.Mode != "" && !slices.Contains(EnclaveEgressModes, report.Mode) {
		return nil
	}
	if report.Mode == EnclaveEgressExits {
		if _, ok := enclaveEgressExitId(report.Exit); !ok {
			return nil
		}
	} else if report.Exit != "" {
		return nil
	}
	switch report.Reason {
	case "":
	case EnclaveEgressReasonUnread, EnclaveEgressReasonNotApplied:
		if report.Mode != EnclaveEgressNone {
			return nil
		}
	default:
		return nil
	}
	return report
}

// The prefix of a choice that names an exit tag.
const enclaveEgressTagPrefix = "tag:"

// The sidecar or the tag that a state's exit names.
func enclaveEgressExitId(exit string) (Id, bool) {
	kind, text, ok := strings.Cut(exit, ":")
	if !ok || kind != "sidecar" && kind != "tag" {
		return Id{}, false
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return Id{}, false
	}
	id, err := IdFromBytes(raw)
	return id, err == nil && id != (Id{})
}

// How the enclave's internet access is chosen and is, and what may be asked for (the file header).
func (self *EnclaveEgressChoices) Status(ctx context.Context, id Id) (*EnclaveEgressStatus, error) {
	if id == (Id{}) {
		return nil, ErrEnclaveEgressRefused
	}
	subject, err := self.subject(ctx, id)
	if err != nil {
		return nil, err
	}
	file, target := subject.read.File, subject.target
	specs, err := self.egress.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return nil, err
	}
	exits, err := self.egress.args.Filer.EgressExits(ctx, target.SidecarId)
	if err != nil {
		return nil, err
	}
	answer := self.host.AskEnclaveEgress(ctx, target)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	chosen := enclaveEgressStateIn(specs, id, target.SidecarId, file)
	if file.Role == "indexer" && enclaveEgressSpecOf(specs, id, target.SidecarId) == nil {
		// its daemon reads no settings file, and stays at none until a row names an exit
		chosen = &EnclaveEgressState{Mode: EnclaveEgressNone}
	}
	status := &EnclaveEgressStatus{
		EnclaveId: id, Name: file.Name, Role: file.Role, Incarnation: target.Incarnation,
		Chosen: chosen.Mode, ChosenExit: chosen.Exit, ChosenExitName: exits.name(chosen.Exit), Held: answer.Report,
	}
	if answer.Report != nil {
		status.HeldExitName = exits.name(answer.Report.Exit)
	}
	add := func(facts *EnclaveEgressObservation, exit string) error {
		facts.Target, facts.InputKnown, facts.TookTainted = target, answer.InputKnown, answer.TookTainted
		review := &EnclaveEgressReview{Target: target, Role: file.Role, Choice: facts.Choice}
		if err := review.destination(facts); err != nil {
			return err
		}
		bar := ""
		switch err := review.policy(specs, file, facts); {
		case err == nil:
		case errors.Is(err, errEnclaveEgressNoReport):
			bar = EnclaveEgressBarUnasked
		case errors.Is(err, errEnclaveEgressAfterInput):
			bar = EnclaveEgressBarAfterInput
		case errors.Is(err, ErrEnclaveEgressRefused):
			bar = EnclaveEgressBarPolicy
		default:
			return err
		}
		status.Options = append(status.Options, &EnclaveEgressOption{
			Choice: facts.Choice, Mode: review.Mode, ExitName: exits.name(exit), Chosen: review.Mode == chosen.Mode && exit == chosen.Exit, Bar: bar,
		})
		return nil
	}
	if err := add(&EnclaveEgressObservation{Choice: string(EnclaveEgressAuto)}, ""); err != nil {
		return nil, err
	}
	exitIds := exits.ExitIds
	chosenId, _ := enclaveEgressExitId(chosen.Exit)
	if strings.HasPrefix(chosen.Exit, enclaveEgressTagPrefix) {
		if err := add(&EnclaveEgressObservation{Choice: enclaveEgressTagPrefix + chosenId.String(), ExitTagId: chosenId}, chosen.Exit); err != nil {
			return nil, err
		}
	} else if chosenId != (Id{}) && !slices.Contains(exitIds, chosenId) {
		// it was chosen, and lets nobody leave now
		exitIds = append([]Id{chosenId}, exitIds...)
	}
	for _, exitId := range exitIds {
		exit := "sidecar:" + hex.EncodeToString(exitId.Bytes())
		if err := add(&EnclaveEgressObservation{Choice: exitId.String(), ExitSidecarId: exitId}, exit); err != nil {
			return nil, err
		}
	}
	for _, mode := range []EnclaveEgressMode{EnclaveEgressNone, EnclaveEgressDirect} {
		if err := add(&EnclaveEgressObservation{Choice: string(mode)}, ""); err != nil {
			return nil, err
		}
	}
	return status, nil
}

// Confirm for a person's own act: it waits until they answered the request that the act files, on any of their devices,
// and does it then. ErrSidecarGateDenied where they said no, or nobody answered in time. ask, nil for none, asks them on
// this device at once, and its error is their no.
func (self *EnclaveEgressChoices) Change(ctx context.Context, review EnclaveEgressReview, origin SidecarActOrigin,
	ask func(ctx context.Context, approvalId Id, requestSha256 string) error) error {
	waited := Id{}
	for {
		err := self.Confirm(ctx, review, origin)
		pending, ok := errors.AsType[*ApprovalPendingError](err)
		if !ok || pending.ApprovalId == waited || self.awaitApproval == nil {
			return err
		}
		waited = pending.ApprovalId
		if err := self.awaitApproval(ctx, waited, ask); err != nil {
			if self.withdraw != nil {
				err = errors.Join(err, self.withdraw(waited))
			}
			return err
		}
		next, err := self.Plan(ctx, review.Target.EnclaveId, review.Choice)
		if err != nil {
			return err
		}
		if !review.approves(next) {
			return ErrEnclaveSettingsConflict
		}
		review = *next
	}
}

// Whether next, made once the person approved the request of this review, is the act that they read. The config and the
// settings may have moved on meanwhile without touching it. Leaving direct ends that before the request is filed.
func (self *EnclaveEgressReview) approves(next *EnclaveEgressReview) bool {
	before, after := *self, *next
	if before.Current == EnclaveEgressDirect && before.Mode != EnclaveEgressDirect && after.Current == after.BridgeMode {
		if before.Mode == EnclaveEgressNone && after.BridgeMode == EnclaveEgressNone {
			before.BridgeMode, before.BridgeExit = after.BridgeMode, after.BridgeExit
		}
		before.Current = before.BridgeMode
	}
	for _, review := range []*EnclaveEgressReview{&before, &after} {
		review.ConfigVersion, review.ConfigChain, review.Version, review.Base = 0, "", 0, 0
	}
	return before == after
}

// Waits until the person answered the request approvalId on any of their devices: nil for their yes, ErrSidecarGateDenied
// for their no and for a request that ended without one. ask, nil for none, asks them on this device at once, and its
// error ends the wait as their no.
func (self *Sidecar) awaitApproval(ctx context.Context, approvalId Id, ask func(ctx context.Context, approvalId Id, requestSha256 string) error) error {
	gate, err := self.ApprovalGate()
	if err != nil {
		return err
	}
	changed := make(chan struct{}, 1)
	remove := gate.inbox.AddUpdateCallback(func(Id) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	var asked chan error
	if ask != nil {
		_, request, err := gate.inbox.heldRequest(approvalId)
		if err != nil {
			return err
		}
		requestSha256 := request.Sha256()
		asked = make(chan error, 1)
		askCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			asked <- ask(askCtx, approvalId, hex.EncodeToString(requestSha256[:]))
		}()
	}
	for {
		status, err := gate.inbox.freshStatus(ctx, approvalId)
		if err != nil {
			return err
		}
		if current, err := self.ApprovalGate(); err != nil || current != gate {
			return ErrSidecarGateDenied
		}
		switch status.State {
		case ApprovalStatusApproved:
			return nil
		case ApprovalStatusPending:
		default:
			return ErrSidecarGateDenied
		}
		wait := min(gate.args.Settings.ApprovalPollInterval, status.NotAfter.Sub(gate.args.Clock.Now()))
		if wait <= 0 {
			return ErrSidecarGateDenied
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-asked:
			asked = nil
			if err != nil {
				return errors.Join(ErrSidecarGateDenied, err)
			}
		case <-changed:
		case <-gate.args.Clock.After(wait):
		}
	}
}
