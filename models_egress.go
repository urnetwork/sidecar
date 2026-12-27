//go:build !ios_extension && !sidecar_http

// The model egress format and policy choices (DESIGN-COMPUTE §30.8): the person's models.egress, a default and one
// choice per remote provider, each device, auto, auto:<country>, exit:<name> or enclave:<name>, its bounds the models
// key's settings; the defaults, device for a plan's calls and auto for direct ones; the network's compute.egress,
// which only narrows what its members may choose; and ModelEgresses, what this device may choose, each choice with what
// the company would see and, for a refused one, why.
//
// On ur.io's page, every js leg, the Worker opens no connection of its own: its calls travel over its connect client to
// URnetwork's hosts alone (§7.5). So device is never offered there, and a call whose choice is device, the person's or a
// plan's default, leaves by auto there unless the person picks an exit (§30.8's ur.io paragraph); every other choice
// reads as it does on the other legs. This file picks; it dials nothing (PLAN-M12-12 dials).

package sidecar

import (
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A choice in the member's models.egress map.
type ModelEgress string

const (
	ModelEgressDevice ModelEgress = "device"
	ModelEgressAuto   ModelEgress = "auto"
)

// The kinds of address the company sees, by choice (§30.8's table).
const (
	// This device's own address.
	ModelEgressAddressDevice = "device"
	// An exit's address, the network choosing the exit, in a country where the person picks one.
	ModelEgressAddressNetworkExit = "network_exit"
	// The selected enclave’s configured exit.
	ModelEgressAddressEnclave = "enclave"
)

// Why a choice is not offered on this device.
type ModelEgressRefusal string

const (
	// ur.io's page opens no connection of its own, so device is never offered there.
	ModelEgressRefusedPage ModelEgressRefusal = "page"
	// The network's compute.egress narrows its members' choices and leaves this one out.
	ModelEgressRefusedPolicy ModelEgressRefusal = "policy"
	// The network's egress mode for this device, none or exits alone, offers no automatic exit.
	ModelEgressRefusedEgressMode ModelEgressRefusal = "egress_mode"
)

// The admission refusal while the router cannot dispatch through a selected or required route.
var ErrModelEgressUnwired = errors.New("model egress selection awaits routing support")

// Which choice a call that broke off left by, for the person to judge the exit by (§30.8).
func modelEgressLeftBy(choice ModelEgress) string {
	return "the call left by " + HarnessSanitizeLine(string(choice))
}

// The model_refused rule used when dispatch cannot honor an egress.
const inferRefusedRuleModelEgress = "egress"

// A choice and the kind of address its route shows the company. RefusedBy and Refusal are empty when this device may
// take it.
type ModelEgressChoice struct {
	Egress      ModelEgress `json:"egress"`
	AddressKind string      `json:"address_kind"`
	// Why the choice is refused here, as a code a screen words for itself.
	RefusedBy ModelEgressRefusal `json:"refused_by,omitempty"`
	// Why the choice is refused here, in words.
	Refusal string `json:"refusal,omitempty"`
}

// Separates a choice's kind from its optional country, exit or enclave name.
func (self ModelEgress) parts() (string, string, bool) {
	return strings.Cut(string(self), ":")
}

// Holds the known egress vocabulary, using the application's lowercase two-letter country codes: the syntax alone,
// which the models key's settings bound (checkModelEgressEntry).
func (self ModelEgress) valid() bool {
	return modelExitSyntax(string(self))
}

// An egress key and its choice by their syntax alone: the key is default or a remote provider's slug, never the local
// provider, which sends nothing; the choice one this build knows.
func checkModelEgressSyntax(provider string, egress ModelEgress) error {
	if provider == PlanIdGoogle && egress != ModelEgressDevice && !strings.HasPrefix(string(egress), "enclave:") {
		return fmt.Errorf("%w: %w", ErrModelsKeyInvalid, ErrGooglePlanMachineEgress)
	}
	if provider != harnessModelsFieldDefault && (provider == computeLocalProvider || !aclComputeProviderSlug(provider)) {
		return fmt.Errorf("%w: egress names an invalid provider", ErrModelsKeyInvalid)
	}
	if !egress.valid() {
		return fmt.Errorf("%w: egress holds an unknown choice", ErrModelsKeyInvalid)
	}
	return nil
}

// An egress key and its choice, by their syntax and within settings' bounds.
func checkModelEgressEntry(provider string, egress ModelEgress, settings *ModelsKeySettings) error {
	if err := checkModelEgressSyntax(provider, egress); err != nil {
		return err
	}
	if provider != harnessModelsFieldDefault && settings.EgressProviderMaxByteCount < len(provider) {
		return fmt.Errorf("%w: egress names an invalid provider", ErrModelsKeyInvalid)
	}
	if _, target, named := egress.parts(); named && settings.EgressTargetMaxByteCount < len(target) {
		return fmt.Errorf("%w: egress names an exit or enclave longer than %d bytes", ErrModelsKeyInvalid, settings.EgressTargetMaxByteCount)
	}
	return nil
}

// Whether count egress entries fit settings.
func checkModelEgressCount(count int, settings *ModelsKeySettings) error {
	if settings.EgressMaxCount < count {
		return fmt.Errorf("%w: egress holds more than %d entries", ErrModelsKeyInvalid, settings.EgressMaxCount)
	}
	return nil
}

// Parses the map without discarding a duplicate key or accepting a missing value, within settings' bounds.
func readModelEgress(value []byte, settings *ModelsKeySettings) (map[string]ModelEgress, error) {
	object, err := parseHarnessJsonObject(value, 0, len(value))
	if err != nil {
		return nil, fmt.Errorf("%w: egress must be an object with unique keys", ErrModelsKeyInvalid)
	}
	if err := checkModelEgressCount(len(object.members), settings); err != nil {
		return nil, err
	}
	egress := make(map[string]ModelEgress, len(object.members))
	for _, member := range object.members {
		var choice ModelEgress
		if err := harnessModelsDecode(value[member.valueStart:member.valueEnd], &choice, "egress"); err != nil {
			return nil, err
		}
		if err := checkModelEgressEntry(member.key, choice, settings); err != nil {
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

// The choice a remote provider's call takes on this leg, with its default determined by whether it uses the person's
// plan (modelEgressOnLeg).
func (self *HarnessModelsKey) ModelEgressFor(provider string, plan bool) ModelEgress {
	return self.modelEgressOnLeg(provider, plan, modelEgressInPage)
}

// The choice a remote provider's call takes: the person's for the provider, else their default, else the path's own,
// device for a plan's calls and auto for direct ones. In a page, which opens no connection of its own, device, the
// person's or a plan's default, leaves by auto (§30.8's ur.io paragraph). Empty for the local provider, which sends
// nothing.
func (self *HarnessModelsKey) modelEgressOnLeg(provider string, plan bool, page bool) ModelEgress {
	if plan && provider == PlanIdGoogle {
		if self != nil && self.Egress[provider] != "" {
			return self.Egress[provider]
		}
		return ModelEgressDevice
	}
	if provider == computeLocalProvider {
		return ""
	}
	choice := self.modelEgressOverride(provider)
	if choice == "" {
		choice = ModelEgressAuto
		if plan {
			choice = ModelEgressDevice
		}
	}
	return choice.onLeg(page)
}

// The way out a choice takes from a page or from another leg: a page opens no connection of its own, so this device's
// way is URnetwork's there (§30.8's ur.io paragraph). The person's choice stays what they chose.
func (self ModelEgress) onLeg(page bool) ModelEgress {
	if page && self == ModelEgressDevice {
		return ModelEgressAuto
	}
	return self
}

// Whether this device's calls leave as a page's do: in ur.io's Worker, and on a device that stands in for it in a test.
func (self *Sidecar) modelEgressPage() bool {
	if modelEgressInPage {
		return true
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	return err == nil && plans.standsForPage.Load()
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

// What this device may choose for its remote model calls (§30.8), from the effective signed config and the exact
// installed ACL at one pin: device and auto, each with what the company would see and, for a refused one, why.
// ErrComputePolicyUnread while this device has not read its network's policy or does not stand in it.
func (self *Sidecar) ModelEgresses() ([]ModelEgressChoice, error) {
	state, installed, err := self.computePolicySnapshot()
	if err != nil {
		return nil, err
	}
	if _, standing := state.standingSidecar(installed.self.Id, self.clock.Now().UnixMilli()); !standing {
		return nil, ErrComputePolicyUnread
	}
	view := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	// Named exits need the sink's accepted route links. The BridgeComponent exposes attempted compiles.
	choices := modelEgressChoices(view.ModelEgressPolicy(), installed.state.EgressMode(installed.self), self.modelEgressPage())
	return append(choices, self.modelEnclaveChoices(state, installed.self.Id, view.ModelEgressPolicy())...), nil
}

// Why a browser cannot send plan traffic over the local network.
const modelPageDeviceRefusal = "a page opens no connection of its own, so calls made here leave by URnetwork unless an exit is picked"

// The choices and their refusals from the verified compute policy, the device's network egress mode and whether it
// runs in a page: device, never offered in a page; auto, refused where the egress mode offers no automatic exit;
// either refused where the policy narrows members' choices past it.
func modelEgressChoices(policy AclComputeModelEgress, mode bridge.BridgeEgressMode, page bool) []ModelEgressChoice {
	choices := []ModelEgressChoice{
		{Egress: ModelEgressDevice, AddressKind: ModelEgressAddressDevice},
		{Egress: ModelEgressAuto, AddressKind: ModelEgressAddressNetworkExit},
	}
	for i := range choices {
		choice := &choices[i]
		switch {
		case choice.Egress == ModelEgressDevice && page:
			choice.RefusedBy = ModelEgressRefusedPage
			choice.Refusal = modelPageDeviceRefusal
		case !policy.allows(choice.Egress):
			choice.RefusedBy = ModelEgressRefusedPolicy
			choice.Refusal = "the network's compute policy does not allow this route"
		case choice.Egress == ModelEgressAuto && mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
			choice.RefusedBy = ModelEgressRefusedEgressMode
			choice.Refusal = "the network's egress mode does not allow automatic exits"
		}
	}
	return choices
}
