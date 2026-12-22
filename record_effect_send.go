//go:build !ios_extension

// Kind 24's Lookup across its forms (DESIGN-COMPUTE §16.3's 24 rows: a message, a launch, ssh_exec, enclave_exec and ur
// ssh, harness_continue, a crossing, a release; the dispatch SKILL's plan names CACL's, built by SKILL-M13-01 as the first
// form to file kind 24). The gate takes one Lookup a kind (record_effect.go), and kind 24 is filed by several areas,
// each by its own tools, so its one Lookup dispatches each use by its action's field 45, the tool or ur command that
// sends, to the Lookup the filing area registered for that tool:
//
//	register  Sidecar.RegisterTaintedSendLookup(tools, lookup): the first registration installs the dispatch as kind 24's
//	          Lookup, which stays installed for the Sidecar's life; a later one for a tool replaces that tool's, as
//	          RegisterEffectLookup does a kind's, and its answer removes it if it is still the registered one
//	dispatch  the stored action parsed as every reader parses it; a tool no area registered, or an action that does not
//	          parse, answers uncertain, never done or not_done, so no use reads as settled that no form could read
//
// Kind 24 registers only here: a component calling RegisterEffectLookup for kind 24 itself would replace the dispatch
// for every other form.
//
// Safe for concurrent use. On every leg but the ios_extension legs, as record_effect.go.

package sidecar

import (
	"context"
	"fmt"
	"sync"
)

// Registers lookup as kind 24's Lookup for uses whose field 45 is one of tools (see the file header); the answer
// removes each tool's, if it is still the registered one.
func (self *Sidecar) RegisterTaintedSendLookup(tools []string, lookup SidecarEffectLookup) func() {
	entry := &sidecarEffectLookupEntry{lookup: lookup}
	install := false
	func() {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		if self.records.taintedSendLookups == nil {
			self.records.taintedSendLookups = map[string]*sidecarEffectLookupEntry{}
			install = true
		}
		for _, tool := range tools {
			self.records.taintedSendLookups[tool] = entry
		}
	}()
	if install {
		self.RegisterEffectLookup(SidecarActionTaintedSend, self.taintedSendLookup)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			self.records.stateLock.Lock()
			defer self.records.stateLock.Unlock()
			for _, tool := range tools {
				if self.records.taintedSendLookups[tool] == entry {
					delete(self.records.taintedSendLookups, tool)
				}
			}
		})
	}
}

// Kind 24's one Lookup: the use's tool's, see the file header's dispatch row.
func (self *Sidecar) taintedSendLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
	}
	if SidecarActionKind(stored.Action.GetKind()) != SidecarActionTaintedSend {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: fmt.Errorf("%w: kind %d", ErrSidecarActionInvalid, stored.Action.GetKind())}, nil
	}
	tool := stored.Action.GetTool()
	if device := stored.Action.GetDeviceAction(); device != nil {
		tool = device.GetTool()
	}
	lookup := func() SidecarEffectLookup {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		entry := self.records.taintedSendLookups[tool]
		if entry == nil {
			return nil
		}
		return entry.lookup
	}()
	if lookup == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return lookup(ctx, canonical, effectKey)
}

// A previously reserved SSH command never enters the generic retry
// path, even on a build with no registered command transport.
func approvalIsCommand(stored *StoredCanonicalAction) bool {
	if stored == nil || stored.Action.GetKind() != uint32(SidecarActionTaintedSend) {
		return false
	}
	switch stored.Action.GetTool() {
	case "ssh_exec", "enclave_exec", "ur ssh", "ur enclave ssh":
		return true
	}
	return false
}

// The sender comes from the exact signed request, never the lookup
// caller, an old process id or names inside the command itself.
type approvalCommandOrigin struct {
	run, agent, device Id
}

// This request binding lives only for the current use or an
// independent lookup of a reservation from the sealed ledger.
type approvalCommandOriginKey struct{}

// Dismiss an inherited purpose even if a nested gate has no request.
func approvalCommandContext(ctx context.Context, request *StoredApprovalRequest) context.Context {
	origin := approvalCommandOrigin{}
	if request != nil && approvalIsCommand(request.Action) && !request.Action.Action.GetScope() {
		origin = approvalCommandOrigin{run: recordIdOf(request.Request.GetRunId()), agent: recordIdOf(request.Request.GetAgentId()), device: recordIdOf(request.Request.GetRequesterSidecarId())}
	}
	return context.WithValue(ctx, approvalCommandOriginKey{}, origin)
}
