//go:build !ios_extension && !sidecar_http

// A person's yes that their own API key may be used after an agent read their Google calendar (DESIGN-COMPUTE §25.10;
// owner decisions 1702 and 1708). The run carries limited_use then (infer_check_marks.go), and Google's rules let nobody
// train AI models on what it read, so:
//
//	named   only a company that the signed policy's limited_use line names, as key:<provider>: one that says it doesn't
//	        train its models on what its API gets unless the customer allows it. OpenAI says so too, and that some
//	        customers' content may train the systems that detect abuse, which its text tells the person (1708). A
//	        person's or an agent's word names none, and an address of the person's own is never one
//	yes     the person's, once for each session and company, given as any disclosure is (disclosure_ack.go): on an
//	        approval-capable device, at the version shown, never by an agent, MCP, a run, an automatic approval or a
//	        ui_response, and for the person's own key alone (computeDisclosurePersonal). Its id names the session,
//	        limited:<provider>-<the session's top run>, so another session, a continued one, a fork or a second company
//	        asks anew
//	text    this build's by the company, or a newer one the policy carries as limited:<provider>. It is answered by its
//	        whole id and never listed
//	no      the call answers service_model, as it does for every other model that may not have the data, and the session
//	        isn't asked again until the person picks the model again or retries it
//	kept    in compute.disclosures. A new yes drops those of sessions that began limitedUseYesKeep before its own
//
// Package values are fixed; every function is safe for concurrent use.

package sidecar

import (
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// A person's yes for one session and one company's key, limited:<provider>-<session>.
const ComputeDisclosureFamilyLimitedUse ComputeDisclosureFamily = "limited"

const (
	// The family of the yes's id, followed by the provider's id and the session.
	limitedUseYesPrefix = string(ComputeDisclosureFamilyLimitedUse) + ":"
	// When version 1 of these texts took effect: 2026-12-29, in Unix milliseconds.
	limitedUseYesSinceMs = 1798502400000
	// How much older than a new yes's session another one's session must be for its yes to be dropped.
	limitedUseYesKeep = 90 * 24 * time.Hour
)

// What a call is told whose model may not have what the session read, and what works instead.
const limitedUseRefusedText = "this session read a Google calendar, and this model may not get that. Use a model on this device, " +
	"your own API key of a company our signed list names for it, or a seller that list names"

// The id of the yes for provider's key in session.
func limitedUseYesId(provider string, session Id) string {
	return limitedUseYesPrefix + provider + "-" + hex.EncodeToString(session.Bytes())
}

// The provider and session of a yes's slug, the session zero in a policy's text, which is of no session; false for any
// other slug.
func limitedUseYesOf(slug string) (provider string, session Id, ok bool) {
	provider, encoded, scoped := strings.Cut(slug, "-")
	if provider == ProviderKeyCustom || ProviderKeyDefinitionOf(provider) == nil {
		return "", Id{}, false
	}
	if !scoped {
		return provider, Id{}, true
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || encoded != strings.ToLower(encoded) {
		return "", Id{}, false
	}
	session, err = IdFromBytes(decoded)
	if err != nil || session == (Id{}) {
		return "", Id{}, false
	}
	return provider, session, true
}

// Whether id is a yes for one session.
func limitedUseYes(id string) bool {
	_, ok := limitedUseYesSession(id)
	return ok
}

// The session a yes's id is for; false for every other id.
func limitedUseYesSession(id string) (Id, bool) {
	slug, found := strings.CutPrefix(id, limitedUseYesPrefix)
	if !found {
		return Id{}, false
	}
	_, session, ok := limitedUseYesOf(slug)
	return session, ok && session != (Id{})
}

// This build's texts, one for each company whose key can be named.
var limitedUseYesDisclosures = func() []*ComputePolicyDisclosure {
	disclosures := []*ComputePolicyDisclosure{}
	for _, words := range providerKeyDisclosureWordings {
		if words.provider != ProviderKeyCustom {
			disclosures = append(disclosures, words.limitedUseYes())
		}
	}
	return disclosures
}()

// The company's text, whole.
func (self *providerKeyDisclosureWords) limitedUseYes() *ComputePolicyDisclosure {
	return &ComputePolicyDisclosure{
		Id:      limitedUseYesPrefix + self.provider,
		Version: 1,
		SinceMs: limitedUseYesSinceMs,
		Locales: []*ComputePolicyDisclosureText{{
			Locale:  computePolicyEnglish,
			Summary: "Sends what this session read in your Google calendar to " + self.reader + ", through your own API key.",
			Exposed: []string{
				"What the agent read in your Google calendar, and what it made of it, goes to " + self.reader + " with each further message of this session and of the agents it starts.",
				self.read,
				"If you allowed " + self.reader + " to train on what your key sends, choose Not now.",
			},
			Private: []string{
				"Your yes is for this session and " + self.reader + " alone. Another session, a copy of this one or another company asks you again.",
				"Without it, a model on your device still works, and so does a seller our signed list names for calendar data.",
				"URnetwork's servers never see your calendar, your key, your prompts or the answers.",
			},
		}},
	}
}

// The text of id, a yes for one session, that counts under policy, which may be nil: under that id, this build's or the
// policy's newer one. Nil for every other id.
func limitedUseYesDisclosureOf(policy *ComputePolicy, id string, settings *ComputeDisclosureSettings) *ComputePolicyDisclosure {
	provider, session, ok := limitedUseYesOf(strings.TrimPrefix(id, limitedUseYesPrefix))
	if !ok || session == (Id{}) || !strings.HasPrefix(id, limitedUseYesPrefix) {
		return nil
	}
	newest := computeDisclosureNewest(limitedUseYesDisclosures, policy, limitedUseYesPrefix+provider, settings)
	if newest == nil {
		return nil
	}
	scoped := *newest
	scoped.Id = id
	return &scoped
}

// When a session began, by its run's id.
func limitedUseYesSessionMillis(session Id) int64 {
	return int64(binary.BigEndian.Uint64(session.Bytes()[:8]) >> 16)
}

// The held yeses that the yes id drops: those of sessions long before its own.
func limitedUseYesesDropped(held map[string]uint32, id string) []string {
	session, ok := limitedUseYesSession(id)
	if !ok {
		return nil
	}
	oldest := limitedUseYesSessionMillis(session) - limitedUseYesKeep.Milliseconds()
	dropped := []string{}
	for heldId := range held {
		if heldSession, ok := limitedUseYesSession(heldId); ok && limitedUseYesSessionMillis(heldSession) < oldest {
			dropped = append(dropped, heldId)
		}
	}
	slices.Sort(dropped)
	return dropped
}
