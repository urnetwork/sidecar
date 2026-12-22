//go:build !ios_extension && !sidecar_http

// A direct call's charge in a person's words (DESIGN-COMPUTE §44.4): which budget it ran past and by how much, and the
// model that served where the provider's receipt names another than the one declared. The call's usage event carries the
// fields, and the Harness's terminal, `ur compute charges` and the console's question write the same sentence of them.

package sidecar

import (
	"slices"
	"strings"
)

// The model a charge names where the provider served one outside the catalog: the broker's own word for it.
const inferServedModelOther = "other"

// One direct call's charge, where there is something to say of it. Every member but Agent is a catalog word or an
// amount; the agent's name is the device's own.
type InferDirectChargeNote struct {
	// The provider's slug.
	Provider       string `json:"provider"`
	ChargeNanoUsd  uint64 `json:"charge_nano_usd"`
	OverrunNanoUsd uint64 `json:"overrun_nano_usd,omitempty"`
	// The budget the overrun ran past, by category and period (agent_day); empty where the broker names none.
	BindingBudget string `json:"binding_budget,omitempty"`
	// Whose call it was, empty for one no agent made.
	Agent string `json:"agent,omitempty"`
	// The model that served and the one declared, by their catalog names without the provider, both empty where they
	// are the same.
	ServedModel   string `json:"served_model,omitempty"`
	DeclaredModel string `json:"declared_model,omitempty"`
}

// Older charges omit the binding budget. A new one carries only the
// category and period. Never display policy text received from the wire.
func computeBindingBudgetValid(binding string) bool {
	switch binding {
	case "", "agent_day", "agent_month", "device_day", "device_month", "tagged_day", "tagged_month",
		"ceiling_day", "ceiling_month", "policy_day", "policy_month":
		return true
	}
	return false
}

// The note of a call named name that usage charged, nil where it stayed within its budgets and served what it declared.
func newInferDirectChargeNote(name string, agent string, usage *InferUsage) *InferDirectChargeNote {
	if usage == nil || usage.OverrunNanoUsd == 0 && usage.ServedModel == "" {
		return nil
	}
	provider, declared := inferDirectModelPart(name)
	note := &InferDirectChargeNote{Provider: provider, ChargeNanoUsd: usage.ChargeNanoUsd, OverrunNanoUsd: usage.OverrunNanoUsd,
		BindingBudget: usage.BindingBudget, Agent: agent}
	if usage.ServedModel != "" {
		note.ServedModel, note.DeclaredModel = usage.ServedModel, declared
	}
	return note
}

// name's provider and its model, the effort left out.
func inferDirectModelPart(name string) (string, string) {
	provider, model, _ := strings.Cut(name, "-")
	if last := strings.LastIndexByte(model, '-'); 0 < last {
		if _, err := ParseInferEffort(model[last+1:]); err == nil {
			model = model[:last]
		}
	}
	return provider, model
}

// The budget the overrun ran past, as a person names it.
func (self *InferDirectChargeNote) budgetText() string {
	category, period, _ := strings.Cut(self.BindingBudget, "_")
	word := map[string]string{"day": "daily", "month": "monthly"}[period]
	if word == "" {
		return "its budget"
	}
	switch category {
	case "agent":
		if agent := HarnessSanitizeLine(self.Agent); agent != "" {
			return agent + "'s " + word + " budget"
		}
		return "the agent's " + word + " budget"
	case "device":
		return "the device's " + word + " budget"
	case "ceiling":
		return "the device's " + word + " ceiling"
	case "tagged":
		return "the tagged devices' " + word + " budget"
	}
	return "a " + word + " budget your network sets"
}

// "$1.95 past build-helper's daily budget", empty for a charge within its budgets.
func (self *InferDirectChargeNote) OverrunText() string {
	if self.OverrunNanoUsd == 0 {
		return ""
	}
	return harnessMeterMoney(self.OverrunNanoUsd) + " past " + self.budgetText()
}

// The whole sentence: "SayGM charged $2.00: $1.95 past build-helper's daily budget. It served deepseek-r2, not
// deepseek-v4.1-flash."
func (self *InferDirectChargeNote) Text() string {
	text := InferProviderName(self.Provider) + " charged " + harnessMeterMoney(self.ChargeNanoUsd)
	if overrun := self.OverrunText(); overrun != "" {
		text += ": " + overrun
	}
	text += "."
	if self.ServedModel == "" {
		return text
	}
	served := HarnessSanitizeLine(self.ServedModel)
	if served == inferServedModelOther {
		served = "another model"
	}
	return text + " It served " + served + ", not " + HarnessSanitizeLine(self.DeclaredModel) + "."
}

// A direct provider as a person reads it, a slug this build does not know as its own word.
func InferProviderName(slug string) string {
	if slug == "engy" {
		return "Engy"
	}
	return HarnessSanitizeLine(inferProviderWord(slug))
}

// The catalog's name for the model the broker says served, empty where it is the one the call declared.
func inferDirectServedModel(plan *inferDirectPlan, servedModelId string) string {
	names := func(model *ComputePolicyDirectModel) bool {
		return model != nil && (model.ProviderModelId == servedModelId || slices.Contains(model.Aliases, servedModelId))
	}
	if servedModelId == "" || names(plan.policyModel) {
		return ""
	}
	if index := slices.IndexFunc(plan.direct.Models, names); 0 <= index {
		return plan.direct.Models[index].Model
	}
	// the provider's own words for a model the signed policy does not list are never shown
	return inferServedModelOther
}
