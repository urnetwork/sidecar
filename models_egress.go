//go:build !ios_extension && !sidecar_http

// The model egress format and policy choices (DESIGN-COMPUTE §30.8).

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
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
