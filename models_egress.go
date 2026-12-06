//go:build !ios_extension && !sidecar_http

// The member's model egress choice and the device's eligible choices (DESIGN-COMPUTE §30.8).

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A choice in the member's models.egress map.
type ModelEgress string

const (
	ModelEgressDevice ModelEgress = "device"
	ModelEgressAuto   ModelEgress = "auto"
)

// The admission refusal while the router cannot dispatch through a selected or required route.
var ErrModelEgressUnwired = errors.New("model egress selection awaits routing support")

// The model_refused rule used when dispatch cannot honor an egress.
const inferRefusedRuleModelEgress = "egress"

// A choice and the kind of address its route uses. Refusal is empty when the current policy offers it.
type ModelEgressChoice struct {
	Egress      ModelEgress `json:"egress"`
	AddressKind string      `json:"address_kind"`
	Refusal     string      `json:"refusal,omitempty"`
}

// Separates a choice's kind from its optional country, exit or enclave name.
func (self ModelEgress) parts() (string, string, bool) {
	return strings.Cut(string(self), ":")
}

// Holds the known egress vocabulary, using the application's lowercase two-letter country codes.
func (self ModelEgress) valid() bool {
	kind, target, hasTarget := self.parts()
	if !hasTarget {
		return self == ModelEgressDevice || self == ModelEgressAuto
	}
	switch kind {
	case "auto":
		return len(target) == 2 && 'a' <= target[0] && target[0] <= 'z' && 'a' <= target[1] && target[1] <= 'z'
	case "exit":
		return aclComputeSlug(target)
	case "enclave":
		return target != "" && strings.TrimSpace(target) == target && strings.IndexFunc(target, func(c rune) bool {
			return c == ':' || !unicode.IsGraphic(c) || c == unicode.ReplacementChar
		}) < 0
	}
	return false
}

// An egress key is default or one remote provider slug, with one strictly checked choice.
func checkModelEgressEntry(provider string, egress ModelEgress) error {
	if provider != harnessModelsFieldDefault && (provider == computeLocalProvider || !aclComputeProviderSlug(provider) ||
		DefaultAclComputeBlockSettings().ProviderMaxByteCount < len(provider)) {
		return fmt.Errorf("%w: egress names an invalid provider", ErrModelsKeyInvalid)
	}
	if !egress.valid() {
		return fmt.Errorf("%w: egress holds an unknown choice", ErrModelsKeyInvalid)
	}
	return nil
}

// Parses the map without discarding a duplicate key or accepting a missing value.
func readModelEgress(value []byte) (map[string]ModelEgress, error) {
	object, err := parseHarnessJsonObject(value, 0, len(value))
	if err != nil {
		return nil, fmt.Errorf("%w: egress must be an object with unique keys", ErrModelsKeyInvalid)
	}
	egress := make(map[string]ModelEgress, len(object.members))
	for _, member := range object.members {
		var choice ModelEgress
		if err := harnessModelsDecode(value[member.valueStart:member.valueEnd], &choice, "egress"); err != nil {
			return nil, err
		}
		if err := checkModelEgressEntry(member.key, choice); err != nil {
			return nil, err
		}
		egress[member.key] = choice
	}
	return egress, nil
}

// The applicable explicit choice, empty where this provider takes the path's default.
func (self *HarnessModelsKey) modelEgressOverride(provider string) ModelEgress {
	if self == nil || provider == computeLocalProvider {
		return ""
	}
	if choice := self.Egress[provider]; choice != "" {
		return choice
	}
	return self.Egress[harnessModelsFieldDefault]
}

// The native choice for a remote provider, with its default determined by whether it uses the person's plan.
func (self *HarnessModelsKey) ModelEgressFor(provider string, plan bool) ModelEgress {
	if provider == computeLocalProvider {
		return ""
	}
	if choice := self.modelEgressOverride(provider); choice != "" {
		return choice
	}
	if plan {
		return ModelEgressDevice
	}
	return ModelEgressAuto
}

// Whether the Team's policy allows the choice, independently of the availability of its route.
func (self AclComputeModelEgress) allows(choice ModelEgress) bool {
	if !choice.valid() {
		return false
	}
	kind, _, _ := choice.parts()
	switch self {
	case AclComputeModelEgressAny:
		return true
	case AclComputeModelEgressExits:
		return kind == "exit"
	case AclComputeModelEgressAuto:
		return kind == "auto"
	case AclComputeModelEgressDevice:
		return kind == "device"
	}
	return false
}

// The native choices backed by current network policy, with names from the device's authorized bridge routes.
func (self *Sidecar) ModelEgresses() ([]ModelEgressChoice, error) {
	identity := self.Identity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil {
		return nil, ErrComputePolicyUnread
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || engine.sidecarId != identity.SidecarId {
		return nil, ErrComputePolicyUnread
	}
	state := client.VerifiedState()
	installed := engine.installed.Load()
	if state == nil || client.Fork() != nil || state.NetworkId() != identity.NetworkId || installed == nil || installed.local == nil ||
		!proto.Equal(installed.state.Pin(), state.Pin()) {
		return nil, ErrComputePolicyUnread
	}

	now := self.clock.Now()
	if _, standing := state.standingSidecar(identity.SidecarId, now.UnixMilli()); !standing {
		return nil, ErrComputePolicyUnread
	}
	mode := installed.state.EgressMode(installed.self)
	policy := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy)).ModelEgressPolicy()
	var exits []ModelEgress
	if mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		exits = self.modelEgressNamedExits(state, installed, now)
	}
	current := self.Identity()
	if current == nil || current.SidecarId != identity.SidecarId || current.NetworkId != identity.NetworkId ||
		current.Generation != identity.Generation || client.VerifiedState() != state || client.Fork() != nil ||
		engine.installed.Load() != installed {
		return nil, ErrComputePolicyUnread
	}
	currentEngine, currentClient := follower.StandingPolicy()
	if currentEngine != engine || currentClient != client {
		return nil, ErrComputePolicyUnread
	}
	return modelEgressChoices(policy, mode, exits), nil
}

// Projects only exits named by the bridge's exact verified compile, with a live route and a name held at that pin.
func (self *Sidecar) modelEgressNamedExits(state *ConfigState, installed *aclEngineInstall, now time.Time) []ModelEgress {
	component := self.bridgeComponent()
	if component == nil {
		return nil
	}
	compiled := component.Compiled()
	if compiled == nil || compiled.State == nil || !proto.Equal(compiled.State.GetAuth(), state.Pin()) {
		return nil
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil ||
		rules.GetEgress().GetMode() != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		return nil
	}
	current, head, ok := self.computeConfigHead()
	if !ok || current != state {
		return nil
	}
	table, err := head.Names()
	if err != nil {
		return nil
	}
	ids := state.SidecarIds()
	rows := make([]*bridge.SidecarRow, 0, len(ids))
	for _, id := range ids {
		rows = append(rows, state.SidecarRow(id))
	}
	names, err := ConfigNames(table, rows, state.TeamScopeLabels())
	if err != nil {
		return nil
	}
	exits := []ModelEgress{}
	for _, link := range rules.GetEgress().GetExits() {
		id, err := IdFromBytes(link.GetTargetSidecarId())
		if err != nil || len(link.GetRuleId()) == 0 || link.GetDrainingSince() != 0 {
			continue
		}
		if _, standing := state.standingSidecar(id, now.UnixMilli()); !standing {
			continue
		}
		reach := installed.state.ExitRules(installed.self, AclSidecarSubject(id), now)
		if !slices.ContainsFunc(reach, func(rule AclReachRule) bool { return rule.Internet && !rule.PortsLimited }) {
			continue
		}
		if name := names[id]; aclComputeSlug(name) {
			exits = append(exits, ModelEgress("exit:"+name))
		}
	}
	if self.bridgeComponent() != component || component.Compiled() != compiled {
		return nil
	}
	slices.Sort(exits)
	return slices.Compact(exits)
}

// Lists offers and refusals from the verified Team setting and the device's network egress mode.
func modelEgressChoices(policy AclComputeModelEgress, mode bridge.BridgeEgressMode, exits []ModelEgress) []ModelEgressChoice {
	choices := []ModelEgressChoice{{Egress: ModelEgressDevice, AddressKind: "device"}, {Egress: ModelEgressAuto, AddressKind: "network_exit"}}
	for _, exit := range exits {
		choices = append(choices, ModelEgressChoice{Egress: exit, AddressKind: "named_exit"})
	}
	for i, choice := range choices {
		switch {
		case !policy.allows(choice.Egress):
			choices[i].Refusal = "the network's compute policy does not allow this route"
		case choice.Egress == ModelEgressAuto && mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
			choices[i].Refusal = "the network's egress mode does not allow automatic exits"
		}
	}
	return choices
}
