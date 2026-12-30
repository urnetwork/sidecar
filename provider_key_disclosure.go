//go:build !ios_extension && !sidecar_http

// What a person reads and says yes to before their own provider key is used (DESIGN-THIRD-PASS §56.9; R-OWN-8, OWN-13):
// key:<provider>, one for every listed provider and key:custom for every address. Its label is none, because the
// provider reads what it is sent.
//
//	texts   this build's, in English, since a key works with no compute policy. A verified policy's entry stands in a
//	        text's place where its version, or at the same version its revision, is higher and the registry takes its
//	        form (disclosure_registry.go). An older one, or one in a form no surface would show, changes nothing
//	one     text for all of a person's devices, since one acknowledgment covers them all: what holds on some of them
//	        only says on which
//	whose   the person's own acknowledgment alone, as for a plan (computeDisclosurePersonal). A network's never counts
//	when    before a key is checked or saved, and before each call (infer_check_disclosure.go)
//
// The words about what each company keeps were read on its own pages on 2026-12-23; §56's Research lists them. A changed
// fact raises a text's version, and other words its revision. Package values are fixed; every function is safe for
// concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// When version 1 of these texts took effect: 2026-12-23, in Unix milliseconds.
const providerKeyDisclosureSinceMs = 1797984000000

// Why a key's disclosure can't be acknowledged on this sidecar: it reads no person's acknowledgments.
var ErrProviderKeyDisclosureNotPersonal = errors.New("a provider key is used only on its person's own devices, and no network acknowledgment stands for its disclosure")

// What one provider's text says of its own.
type providerKeyDisclosureWords struct {
	provider string
	// one line every card shows
	summary string
	// who reads it, as the lists name them
	reader string
	// the first item, whole: what is read, by whom, under what terms
	read string
	// where a key is ended
	end string
}

// Each provider's own words, in providerKeyDefinitions' order.
var providerKeyDisclosureWordings = []*providerKeyDisclosureWords{
	{
		provider: ProviderKeyAnthropic, reader: "Anthropic",
		summary: "Uses your own Anthropic API key from your own devices. Anthropic reads everything in these conversations.",
		read:    "Its API page says retained data is never used for training without your permission, and that some models require it to keep what is sent for 30 days.",
		end:     "Only you can, in Anthropic's console.",
	},
	{
		provider: ProviderKeyOpenAi, reader: "OpenAI",
		summary: "Uses your own OpenAI API key from your own devices. OpenAI reads everything in these conversations.",
		read:    "OpenAI says it doesn't train its models on what the API gets unless you opt in, but may use some customers' content to train the systems that detect abuse. It may keep what it gets for up to 30 days to look for abuse.",
		end:     "Only you can, on OpenAI's page for API keys.",
	},
	{
		provider: ProviderKeyGemini, reader: "Google",
		summary: "Uses your own Gemini API key from your own devices. Google reads everything in these conversations.",
		read:    "If your key's project has no billing, Google uses what you send to improve its products and people may read it. With billing on, it doesn't. We can't tell which yours is.",
		end:     "Only you can, in Google AI Studio.",
	},
	{
		provider: ProviderKeyXai, reader: "xAI",
		summary: "Uses your own xAI API key from your own devices. xAI reads everything in these conversations.",
		read:    "xAI says it never trains on what the API gets without your permission, and keeps it for 30 days to look for abuse.",
		end:     "Only you can, in xAI's console.",
	},
	{
		provider: ProviderKeyOpenRouter, reader: "OpenRouter",
		summary: "Uses your own OpenRouter API key from your own devices. OpenRouter, and a company it picks for each call, read everything in these conversations.",
		read:    "OpenRouter passes each call to a company it picks, and both can read it. It says it doesn't store your prompts unless you turn that on. We ask it to use only companies that don't collect data for training.",
		end:     "Only you can, on OpenRouter's page for keys.",
	},
	{
		provider: ProviderKeyCustom, reader: "Whoever runs the address",
		summary: "Uses an address you entered, and your key for it, from your own devices. Whoever runs that address reads everything in these conversations.",
		read:    "Whoever runs the address can read everything sent there. URnetwork can't check who that is, or what they keep.",
		end:     "Only whoever gave you the key can.",
	},
}

// This build's texts, one for each provider.
var providerKeyDisclosures = func() []*ComputePolicyDisclosure {
	disclosures := []*ComputePolicyDisclosure{}
	for _, words := range providerKeyDisclosureWordings {
		disclosures = append(disclosures, words.disclosure())
	}
	return disclosures
}()

// The provider's text, whole.
func (self *providerKeyDisclosureWords) disclosure() *ComputePolicyDisclosure {
	sentTo, account, costs := self.reader, "your account and your contract with it", "Each call costs you money at "+self.reader+"."
	if self.provider == ProviderKeyCustom {
		sentTo, account, costs = "the address you entered", "whatever you agreed with whoever runs it", "Each call may cost you money there."
	}
	return &ComputePolicyDisclosure{
		Id:      providerKeyDisclosurePrefix + self.provider,
		Version: 1,
		SinceMs: providerKeyDisclosureSinceMs,
		Locales: []*ComputePolicyDisclosureText{{
			Locale:  computePolicyEnglish,
			Summary: self.summary,
			Exposed: []string{
				"Everything in the conversation, your prompts and files, the tools' results, and the mail and calendar items the agent reads, goes in plaintext to " + sentTo + ", under " + account + ". " + self.read,
				costs + " A limit here counts only what your devices run through URnetwork.",
				"Anyone who can use one of your devices unlocked can spend from your key, and so can an agent you run on it.",
				"Removing the key here doesn't end it. " + self.end,
				self.reader + " sees the address your calls leave from, which you choose: this device's unless you change it. On ur.io it is always another one, because a page can't open its own connections.",
				"If a computer, iPhone or iPad of yours trusts a certificate your company or a program added, whoever runs that can read the calls it makes too.",
				"If you use ur.io, the key is kept in that browser too, encrypted.",
			},
			Private: []string{
				"URnetwork's servers never see your key, your prompts, the answers or which model you use.",
				"Your key is encrypted to your own devices. No other member of your network can open it.",
			},
		}},
	}
}

// Whether id is a provider key's disclosure, key:<provider>.
func providerKeyDisclosureId(id string) bool {
	return strings.HasPrefix(id, providerKeyDisclosurePrefix)
}

// The text of id that counts under policy, which may be nil: this build's, or the policy's where that is newer and in a
// form the registry takes. Nil for a provider this build doesn't list.
func providerKeyDisclosureOf(policy *ComputePolicy, id string, settings *ComputeDisclosureSettings) *ComputePolicyDisclosure {
	return computeDisclosureNewest(providerKeyDisclosures, policy, id, settings)
}

// The text of id that counts under policy, which may be nil, where this build ships one: shipped's, or the policy's where
// that is newer and in a form the registry takes. Nil for an id shipped has none of.
func computeDisclosureNewest(shipped []*ComputePolicyDisclosure, policy *ComputePolicy, id string, settings *ComputeDisclosureSettings) *ComputePolicyDisclosure {
	var newest *ComputePolicyDisclosure
	for _, held := range shipped {
		if held.Id == id {
			newest = held
		}
	}
	if newest == nil || policy == nil {
		return newest
	}
	for _, carried := range policy.Disclosures {
		if carried == nil || carried.Id != id || carried.Version < newest.Version ||
			carried.Version == newest.Version && carried.Revision <= newest.Revision {
			continue
		}
		if _, _, fault := computeDisclosureEntryTake(carried, policy, settings); fault == "" {
			newest = carried
		}
	}
	return newest
}

// The text of any id that counts under policy: a key's as above, a yes's for one session likewise
// (limited_use_yes.go), any other one the policy's alone. Nil for none.
func computeDisclosureEntryOf(policy *ComputePolicy, id string) *ComputePolicyDisclosure {
	if limitedUseYes(id) {
		return limitedUseYesDisclosureOf(policy, id, DefaultComputeDisclosureSettings())
	}
	if providerKeyDisclosureId(id) {
		return providerKeyDisclosureOf(policy, id, DefaultComputeDisclosureSettings())
	}
	if policy == nil {
		return nil
	}
	return policy.Disclosure(id)
}

// Nil where the person's own acknowledgment covers a key of the provider now; else disclosure_required, naming the
// version and the summary, which the connect sheet and ur answer with the whole text. A sidecar that reads no person's
// acknowledgments is refused for good.
func (self *ProviderKeyDefinition) acknowledged(ctx context.Context, check *ComputeDisclosureCheck) error {
	verdict, err := check.Check(ctx, self.DisclosureId())
	if err != nil {
		return err
	}
	summary, _ := check.registry.Line(verdict.Id, "")
	switch {
	case !verdict.Asks:
		return &DisclosureRequiredError{Id: verdict.Id, Version: verdict.Version, Scope: verdict.Scope,
			cause: fmt.Errorf("%w: it asks nothing", ErrComputeDisclosureRefused)}
	case verdict.Scope != ComputeDisclosureScopePerson:
		return &DisclosureRequiredError{Id: verdict.Id, Version: verdict.Version, Summary: summary, Scope: verdict.Scope,
			cause: ErrProviderKeyDisclosureNotPersonal}
	case !verdict.Covered:
		return verdict.Required(summary)
	}
	return nil
}

// Whether a key of the provider may be sent anywhere from this Sidecar now: no verified policy took the provider away,
// and the person said yes to its text. Held before a key is checked or saved; a call holds the same two rules beside the
// ones for its model.
func (self *Sidecar) providerKeyAdmit(ctx context.Context, definition *ProviderKeyDefinition) error {
	if err := self.providerKeyAllowed(definition.Id); err != nil {
		return err
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return err
	}
	return definition.acknowledged(ctx, check)
}
