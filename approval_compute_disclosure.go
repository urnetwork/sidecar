//go:build !ios_extension && !sidecar_http

// The disclosure lines of a waiting request's card: a cloud computer's provider's, an import's and those a program's
// standing approval acknowledges (DESIGN-COMPUTE §16.3, §2.8; CACL-M12-02). Each is the summary line of CTRUST's registry
// (ComputeDisclosureRegistry.Line), which opens the disclosure's whole text, read from the newest verified policy alone,
// so no agent, event or server answer puts text in it. A device that holds no verified policy, or one from before the
// disclosure, renders none, and the card then takes no approval (approval_compute_render.go).
//
// Such a device asks for the policy here (ComputePolicyGate.Want), as one that does remote work does: a phone that uses
// no compute of its own holds its release's copy, and is asked to approve a laptop's cloud computer all the same. The
// ask starts the fetcher's own schedule, once for the device, and each render notes when the line was last missed
// (NoteUndisclosed), which has the schedule's next passes come after short pauses; no render fetches. Once a newer policy
// is taken, SidecarEventComputePolicyChanged has every list of requests read again, and the card opens.
//
// The line is the registry's English one: the core knows no person's locale, which the apps' Disclosures() set
// (SetDisclosureLocale); a card in the app's locale is the UI phase's. On the legs that hold a policy, ur.io's page
// among them. The sidecar_http leg holds none, and its program opens no request.

package sidecar

// This Sidecar's disclosure registry, read at each render, since components construct in no design's order.
type sidecarApprovalDisclosureLines struct {
	sidecar *Sidecar
}

// See ApprovalComputeDisclosureLines.
func (self *sidecarApprovalDisclosureLines) ApprovalDisclosureLine(id string) (string, error) {
	registry, err := self.sidecar.ComputeDisclosureRegistry()
	if err != nil {
		return "", err
	}
	line, err := registry.Line(id, "")
	if err != nil || line == "" {
		// a Sidecar with no gate fetches no policy, and the card goes on without the line
		if gate, err := self.sidecar.ComputePolicyGate(); err == nil {
			gate.NoteUndisclosed(id)
			gate.Want()
		}
	}
	return line, err
}

// Gives every Sidecar's approver kind 19's disclosure lines from its registry.
func init() {
	registerApprovalComputeDisclosureLines(func(sidecar *Sidecar) ApprovalComputeDisclosureLines {
		return &sidecarApprovalDisclosureLines{sidecar: sidecar}
	})
}
