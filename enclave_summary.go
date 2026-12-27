//go:build !ios_extension && !sidecar_http

// The member's read-only enclave cards (§11.7). Settings and provisioning
// material stay in the device. The host's current status may be unavailable,
// in which case a saved file is never presented as proof of a running machine.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The host's independently verified current status. Address and PrivateName
// belong to the admission for this exact incarnation. A stop cause comes from
// the member's record, or from the broker for the balance and an operator's hold. Do not substitute a setup endpoint or
// a provider error.
type EnclaveInspection struct {
	View        *protocol.EnclaveView
	Address     netip.Addr
	PrivateName string
	StopCause   string
}

// A host with current device observations. Supplying an observation never
// installs a new provider or initiates a lifecycle change.
type EnclaveInspector interface {
	InspectEnclave(ctx context.Context, enclaveId Id, incarnation uint64) (*EnclaveInspection, error)
}

// Only these fields are safe to show through a control or app response.
// State is unavailable if the verified settings outlive the status source.
type EnclaveSummary struct {
	EnclaveId   Id     `json:"enclave_id"`
	Name        string `json:"name"`
	Incarnation uint64 `json:"incarnation"`
	State       string `json:"state"`
	Unreachable bool   `json:"unreachable,omitempty"`
	StopCause   string `json:"stop_cause,omitempty"`
	Role        string `json:"role"`
	// The admitted device of this incarnation, nil before its admission: its row in the network's own list.
	SidecarId   *Id    `json:"sidecar_id,omitempty"`
	Address     string `json:"address,omitempty"`
	PrivateName string `json:"private_name,omitempty"`
	Shape       string `json:"shape"`
	Provider    string `json:"provider"`
	Label       string `json:"label,omitempty"`
	Badge       string `json:"badge,omitempty"`
	HourNanoUsd int64  `json:"hour_nano_usd,omitempty"`
	Egress      string `json:"egress"`
	Keeper      *Id    `json:"keeper,omitempty"`
	// Where no device keeps it, or its keeper is suspended, what follows and how the person appoints one, as the command
	// and the apps say it.
	KeeperHint string `json:"keeper_hint,omitempty"`
	Disclosure string `json:"disclosure,omitempty"`
	// Its pill, empty where no policy is current, and that its switch is off: it then takes no new task.
	Tier    ModelTier `json:"tier,omitempty"`
	TierOff bool      `json:"tier_off,omitempty"`
	// What a lost incarnation leaves waiting, each in the wait's own words (K-45, K-47).
	Waits []string `json:"waits,omitempty"`
	// The settings don't say yet that this incarnation runs (FinishEnclaveStarts).
	unsaved bool
	// When its start was saved, where it was never admitted and the broker holds nothing of it; 0 otherwise.
	unplacedMs int64
}

// Who holds the enclave's machine, as its card says beside the label (§4.3.1).
func enclaveHolderBadge(file *EnclaveSettingsFile) string {
	return enclaveHolderWord(file.Provider, file.Label)
}

// Cathedral, the cloud a person's own machine runs in, or an anonymous holder; empty without a label.
func enclaveHolderWord(provider string, label string) string {
	switch {
	case provider == EnclaveProviderCathedral:
		return EnclaveCathedralBadge
	case label == "":
		return ""
	case provider == EnclaveProviderGcp:
		return "Google Cloud"
	case provider == EnclaveProviderAws:
		return "AWS"
	}
	return "anonymous holder"
}

// The saved cards for this member only. A nonempty name must resolve uniquely.
// The policy's one-line disclosure stays available without a live provider.
func (self *Sidecar) EnclaveSummaries(ctx context.Context, name string, locale string) ([]*EnclaveSummary, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	var inspector EnclaveInspector
	launch, err := self.EnclaveLauncher()
	if err == nil {
		inspector, _ = launch.host.(EnclaveInspector)
	}
	var line func(string, string) (string, error)
	if registry, err := self.ComputeDisclosureRegistry(); err == nil {
		line = registry.Line
	}
	cards, err := store.summaries(ctx, name, locale, inspector, line, self.enclaveCardAcl())
	if err == nil {
		if lifecycle, err := self.EnclaveLifecycle(); err == nil {
			for _, card := range cards {
				card.holdLost(ctx, lifecycle.Keeper)
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	for _, card := range cards {
		card.giveUp(self.clock.Now().UnixMilli(), store.settings)
	}
	var starts []*EnclaveSummary
	if launch != nil && (err == nil || errors.Is(err, ErrEnclaveNameMissing)) {
		starts = launch.startCards(cards, name)
	}
	if err == nil || 0 < len(starts) {
		tiers := self.enclaveTiers(ctx)
		for _, card := range slices.Concat(cards, starts) {
			card.Tier, card.TierOff = tiers.of(card.Provider, ComputeLabel(card.Label))
		}
	}
	if len(starts) == 0 {
		return cards, err
	}
	for _, card := range starts {
		card.disclose(line, locale)
	}
	cards = append(cards, starts...)
	slices.SortFunc(cards, enclaveSummaryOrder)
	return cards, nil
}

// By name, and by id between two of one name.
func enclaveSummaryOrder(a *EnclaveSummary, b *EnclaveSummary) int {
	if order := cmp.Compare(a.Name, b.Name); order != 0 {
		return order
	}
	return bytes.Compare(a.EnclaveId[:], b.EnclaveId[:])
}

// Who holds the machine, in a word. An as-offered room never carries a trust label.
func (self *EnclaveSummary) badge() {
	if self.Provider == EnclaveProviderCathedral {
		self.Label = ""
	}
	self.Badge = enclaveHolderWord(self.Provider, self.Label)
}

// The seller's own line, where the policy holds one.
func (self *EnclaveSummary) disclose(line func(string, string) (string, error), locale string) {
	if line == nil {
		return
	}
	if summary, err := line("enclave:"+self.Provider, locale); err == nil {
		self.Disclosure = summary
	}
}

// Fills Waits from the keeper's card of the same incarnation. Only a failed enclave can have lost it, so no other is
// read again, and a card this device cannot read leaves the summary as it is.
func (self *EnclaveSummary) holdLost(ctx context.Context, keeper *EnclaveKeeper) {
	if self.State != "failed" || ctx.Err() != nil {
		return
	}
	card, err := keeper.Card(ctx, self.EnclaveId)
	if err != nil || card.Target.Incarnation != self.Incarnation {
		return
	}
	self.Waits = nil
	for _, held := range card.Waits {
		self.Waits = append(self.Waits, held.On)
	}
}

// The newest config's access rules for a card's egress; nil where this device reads none.
func (self *Sidecar) enclaveCardAcl() *AclState {
	state, err := self.verifiedConfigState()
	if err != nil || state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	return acl
}

// The egress the enclave's card says (§11.8): the mode in force for its newest incarnation by acl's rows, a rule's
// before what the settings say, the indexer's none where no row names it an exit; and the settings' own word where acl
// is nil or that incarnation doesn't run.
func (self *EnclaveSettingsFile) cardEgress(acl *AclState) string {
	if acl == nil || len(self.Incarnations) == 0 {
		return self.Egress
	}
	last := self.Incarnations[len(self.Incarnations)-1]
	if last == nil || last.SidecarId == nil || last.Step != EnclaveStepRunning {
		return self.Egress
	}
	rows := acl.EgressMode(AclSidecarSubject(*last.SidecarId))
	if self.Role == "indexer" && rows == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
		return string(EnclaveEgressNone)
	}
	return string(enclaveCrossingMode(rows, self))
}

// Inspect only after checking all names. Ambiguous names cannot select an
// arbitrary file even when one incarnation still answers.
func (self *EnclaveSettingsStore) summaries(ctx context.Context, name string, locale string, inspector EnclaveInspector,
	line func(string, string) (string, error), acl *AclState) ([]*EnclaveSummary, error) {
	var cards []*EnclaveSummary
	hashes := map[Id][]byte{}
	// when an incarnation that was never admitted was saved
	saved := map[Id]int64{}
	err := self.walk(ctx, func(file *EnclaveSettingsFile) error {
		if name != "" && file.Name != name {
			return nil
		}
		if name != "" && len(cards) != 0 {
			return ErrEnclaveNameAmbiguous
		}
		card := &EnclaveSummary{
			EnclaveId: file.EnclaveId, Name: file.Name, Shape: file.Shape, Provider: file.Provider, Role: file.Role,
			Label: file.Label, Egress: file.cardEgress(acl), Keeper: file.Keeper, State: "unavailable",
		}
		switch {
		case file.Keeper == nil:
			card.KeeperHint = fmt.Sprintf("No device keeps it, so after a loss it waits for you. To appoint one, run `ur enclave keeper %s <device>`, or choose Keeper on its card.", file.Name)
		case acl != nil && acl.held(*file.Keeper):
			card.KeeperHint = fmt.Sprintf("The device that keeps it is suspended, so until that is restored it waits for you after a loss. To appoint another, run `ur enclave keeper %s <device>`, or choose Keeper on its card.", file.Name)
		}
		card.badge()
		if len(file.Incarnations) > 0 {
			last := file.Incarnations[len(file.Incarnations)-1]
			card.Incarnation, card.SidecarId = last.Incarnation, last.SidecarId
			card.unsaved = last.Step != EnclaveStepRunning
			hash := EnclaveBootstrapSha256(last.Bootstrap)
			hashes[file.EnclaveId] = hash[:]
			if enclaveUnadmitted(last) {
				saved[file.EnclaveId] = last.StepMs
			}
		}
		cards = append(cards, card)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if name != "" && len(cards) == 0 {
		return nil, ErrEnclaveNameMissing
	}
	slices.SortFunc(cards, enclaveSummaryOrder)
	for _, card := range cards {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		card.disclose(line, locale)
		if inspector == nil || card.Incarnation == 0 {
			continue
		}
		observation, err := enclaveInspect(ctx, inspector, card.EnclaveId, card.Incarnation)
		if errors.Is(err, ErrEnclaveSettingsUnavailable) {
			if errors.Is(err, errEnclaveUnplaced) {
				card.unplacedMs = saved[card.EnclaveId]
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := card.apply(observation, hashes[card.EnclaveId]); err != nil {
			return nil, err
		}
	}
	return cards, nil
}

// A live answer is bound to the saved role, provider, shape and bootstrap.
// Silence is shown independently of state. It cannot end a billed interval.
func (self *EnclaveSummary) apply(observation *EnclaveInspection, hash []byte) error {
	if observation == nil || observation.View == nil {
		return ErrEnclaveSettingsUnavailable
	}
	view := observation.View
	role, ok := enclaveSettingsRole(self.Role)
	if !ok || !bytes.Equal(view.EnclaveId, self.EnclaveId.Bytes()) || view.Incarnation != self.Incarnation ||
		view.Role != role || view.Provider != self.Provider || view.Shape != self.Shape || view.Label != self.Label ||
		!bytes.Equal(view.BootstrapSha256, hash) || view.PricePerHour > math.MaxInt64 ||
		view.State < protocol.EnclaveState_ENCLAVE_STATE_REQUESTED || view.State > protocol.EnclaveState_ENCLAVE_STATE_FAILED {
		return ErrEnclaveSettingsConflict
	}
	self.State = strings.ToLower(strings.TrimPrefix(view.State.String(), "ENCLAVE_STATE_"))
	self.HourNanoUsd = int64(view.PricePerHour)
	switch view.State {
	case protocol.EnclaveState_ENCLAVE_STATE_RUNNING:
		self.Unreachable = view.Unreachable
		if observation.Address.IsValid() {
			self.Address = observation.Address.String()
		}
		self.PrivateName = observation.PrivateName
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_STOPPING:
		switch observation.StopCause {
		case "person", "run", "balance", "loss", string(EnclaveStopHold):
			self.StopCause = observation.StopCause
		}
	}
	return nil
}
