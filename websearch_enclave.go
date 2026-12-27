//go:build !ios_extension && !sidecar_http

// Web search on the enclave leg (DESIGN-COMPUTE §21.6's Where and Whose rows, §21.16's M14 leg, §7.5's enclave
// column, §11.10, §2.8, R-SRCH-1; SRCH-M14-01). An enclave is a full device of its sponsor (CO-43), and its daemon runs
// web search as a member's device does, outside the agents' container:
//
//	harness     web_search serves the enclave profile beside the local one (RegisterWebSearchEnclaveTools), built by
//	            the same constructor over the enclave daemon's Sidecar, so a search leaves through that daemon's own
//	            egress on auto (R-SRCH-4) and its stub and charge are as on a device, charged to the enclave's agent
//	disclosure  the sponsor's acknowledgment, which CTRUST's check reads from the sponsor's vault as their other
//	            devices do (§21.6's Whose); an enclave never searches under the network's acknowledgment, which is a
//	            tagged or cloud sidecar's (§2.8): a verdict of the network's scope on an enclave is no cover, and its
//	            refusal names the sponsor's acknowledgment and asks no one (webSearchEnclaveDisclosures). An enclave
//	            agent with no session attached gets disclosure_required, as any unattended run does
//	container   MCP's web_search through the container socket answers as any MCP call, every call a tainted run's
//	            (§11.10), the socket tainting before it forwards and before it passes the answer on; the agents'
//	            container holds no search state or credential, since nothing of search is mounted there
//
// Whether a Sidecar is an enclave is its own admission's: the row the verified config holds for it carries the enclave
// capability (DESIGN-COMPUTE §11.4); a Sidecar whose own row cannot be read is taken for an enclave, the closed reading,
// so a network acknowledgment is never taken where it might not be a tagged sidecar's. Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
)

// The enclave leg's registration (see the file header's harness row): spec, web_search's Harness registration, with
// the enclave profile among its profiles, so the one name keeps one registration (HarnessToolSpec). Called by
// websearch_tool.go's registration as it registers; spec is returned, a copy of its profiles holding the enclave's.
func RegisterWebSearchEnclaveTools(spec *HarnessToolSpec) *HarnessToolSpec {
	if spec == nil {
		return nil
	}
	if !slices.Contains(spec.Profiles, HarnessProfileEnclave) {
		spec.Profiles = append(slices.Clone(spec.Profiles), HarnessProfileEnclave)
	}
	return spec
}

// The search engines' acknowledgments, search:<engine>, on a Sidecar, an enclave's held to its sponsor's (see the file header's disclosure
// row): the base check's verdict, but on an enclave one of the network's scope covers nothing, asks no one and names
// the sponsor's acknowledgment.
type webSearchEnclaveDisclosures struct {
	base WebSearchDisclosures
	// Whether the Sidecar is an enclave; true where it cannot say.
	enclave func() bool
}

// The Sidecar's disclosures for web search: CTRUST's check and registry, an enclave held to its sponsor's.
func newWebSearchSidecarDisclosures(sidecar *Sidecar) *webSearchEnclaveDisclosures {
	return &webSearchEnclaveDisclosures{
		base:    &webSearchSidecarDisclosures{sidecar: sidecar},
		enclave: func() bool { return webSearchSidecarEnclave(sidecar) },
	}
}

// See WebSearchDisclosures.
func (self *webSearchEnclaveDisclosures) Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
	verdict, err := self.base.Check(ctx, id)
	if err != nil || verdict == nil || verdict.Scope != ComputeDisclosureScopeNetwork || !verdict.Asks || !self.enclave() {
		return verdict, err
	}
	// an enclave never searches under the network's acknowledgment: the sponsor's is missing, and no one here gives it
	held := *verdict
	held.Scope = ComputeDisclosureScopePerson
	held.Acknowledged = 0
	held.Covered, held.InGrace, held.Askable = false, false, false
	return &held, nil
}

// See WebSearchDisclosures.
func (self *webSearchEnclaveDisclosures) Line(id string, locale string) (string, error) {
	return self.base.Line(id, locale)
}

// Whether sidecar's own admission is an enclave incarnation's, by the enclave capability of the row its verified
// config holds for it; true where that row cannot be read (see the file header).
func webSearchSidecarEnclave(sidecar *Sidecar) bool {
	identity := sidecar.currentIdentity()
	follower := sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return true
	}
	state := follower.VerifiedState()
	if state == nil {
		return true
	}
	row := state.SidecarRow(identity.SidecarId)
	return row == nil || configRowEnclave(row)
}
