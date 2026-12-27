//go:build !ios_extension && !sidecar_http

// What a guest may spend: another member who was given one agent of this person's to prompt, with a spending limit
// (acl_agent_request.go). From their text until the agent stops, each priced call of the agent is held against that limit
// as well, in the ledger that holds the run's budget (harness_run_budget.go), and refused where the limit has no room for
// its worst case. That goes for a turn the person began and the guest steers too. The limit is one for the whole grant:
// its tally lasts until the grant's end, across runs and restarts.
//
// The work goes on in what the agent starts for it, so its guests go along: to another agent that its Harness starts or
// prompts for it, and with the result of a job or of a parked call that comes after the agent stopped. The person's next
// prompt is work of their own. Each text journaled for the model names the guests it is for, so a run that a restart takes
// up again still counts for them.
//
// A local model's call spends no money, so the limit doesn't bind it, as no budget does. What a guest's work may use at
// all, and that it stops with the grant, is harness_guest_tools.go's. An agent on another device counts in that device's
// ledger, so work for guests launches none there.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"
)

// The member of a journaled text, a message of the user role, that names the guests it was journaled for.
const harnessGuestsMember = "sidecarGuests"

// The member of a journaled text that a guest typed themselves, for whoever reads the conversation. It gives the text no
// trust: the model reads it between untrusted-data markers.
const harnessGuestAuthorMember = "guestMessage"

// Who typed it: their device, and the person by the address that the network's config gives them, "" for none.
type harnessGuestAuthor struct {
	Device Id     `json:"device"`
	Name   string `json:"name"`
}

// Work for a guest asked for an agent on another device.
var errHarnessGuestElsewhere = errors.New("this work is for somebody with a spending limit, which counts on this device alone: launch the agent here")

// One guest: the grant that lets them prompt, whom and what it is for, and its limit.
type harnessGuest struct {
	// the grant's name in the ledger, and its rule's id in hex
	Grant Id     `json:"grant"`
	Rule  string `json:"rule"`
	// the guest's device, and the agent the grant is for, also where another works for it
	Device       Id     `json:"device"`
	Agent        Id     `json:"agent"`
	LimitNanoUsd uint64 `json:"limit_nano_usd"`
	EndsMs       int64  `json:"ends_ms"`
}

// Whom a text or a result is for, as the agent it comes from knew it: its guests, none for the person's own work.
type harnessWork struct {
	guests []harnessGuest
	// nobody started it (plan_work.go)
	background bool
}

// The work that the guest at device asks for under grant.
func harnessGuestWork(grant *aclAgentGrant, device Id) *harnessWork {
	digest := sha256.Sum256(grant.grantId)
	return &harnessWork{guests: []harnessGuest{{Grant: Id(digest[:16]), Rule: hex.EncodeToString(grant.grantId), Device: device,
		Agent: grant.agentId, LimitNanoUsd: grant.spendLimitNanoUsd, EndsMs: grant.expiresMs}}}
}

// Says that the text is for whom agent works now.
func (self *HarnessOrigin) workOf(agent *harnessAgent) *HarnessOrigin {
	self.work = agent.currentWork()
	return self
}

// Whom the agent works for now.
func (self *harnessAgent) currentWork() *harnessWork {
	if self == nil {
		return &harnessWork{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &harnessWork{guests: slices.Clone(self.guests), background: self.background}
}

// Whether the agent works for a guest now, alone or beside its person.
func (self *harnessAgent) worksForGuest() bool {
	return len(self.currentWork().guests) != 0
}

// Takes up a text from origin, before it can reach the model. One that starts a run says alone whom the agent works for;
// one that comes into a run adds its guests. Where the origin can't say, as for text another process sends, whoever the
// agent worked for stays, so nothing sheds a limit by coming back in from outside.
func (self *harnessAgent) takeWork(origin *HarnessOrigin, starts bool) {
	if origin == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if starts {
		self.guestsHeld = ""
		self.background = self.startsBackgroundWithLock(origin)
	}
	if starts && (origin.work != nil || origin.Kind == HarnessOriginPerson || origin.Kind == HarnessOriginSchedule) {
		self.guests = nil
	}
	if origin.work == nil {
		return
	}
	for _, guest := range origin.work.guests {
		if !slices.ContainsFunc(self.guests, func(held harnessGuest) bool { return held.Grant == guest.Grant }) {
			self.guests = append(self.guests, guest)
		}
	}
}

// Names the agent's guests in message, which is about to be journaled, where it is a text. The model's own messages and
// the results of its calls follow a text and say nothing.
func (self *harnessAgent) stampGuests(message *HarnessPiMessage) error {
	if message.Role() != HarnessPiRoleUser {
		return nil
	}
	work := self.currentWork()
	if work.background {
		if err := message.SetField(harnessBackgroundMember, true); err != nil {
			return err
		}
	}
	if len(work.guests) != 0 {
		return message.SetField(harnessGuestsMember, work.guests)
	}
	return nil
}

// Takes the guests that a reopened run's message was journaled for; the newest text counts. Where they don't read, the
// agent sends no priced call before the person's next prompt.
func (self *harnessAgent) restoreGuests(message *HarnessPiMessage) {
	if message == nil || message.Role() != HarnessPiRoleUser {
		return
	}
	var guests []harnessGuest
	if message.Field(harnessGuestsMember) != nil && (!message.object.decode(harnessGuestsMember, &guests) || len(guests) == 0) {
		guests = []harnessGuest{{}}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.guests = guests
	self.background = message.Field(harnessBackgroundMember) != nil
}

// The budgets that one priced call of the agent spends: its run's and those above it, and its guests' limits.
func (self *harnessAgent) callBudgetChain() []*ComputeBudget {
	return append(self.runBudgetChain(), self.guestBudgets(self.currentWork())...)
}

// The guest's limit, which counts for as long as their grant stands.
func (self harnessGuest) budget() *ComputeBudget {
	return &ComputeBudget{Name: ComputeBudgetNameGuest, SubjectId: self.Grant, Period: ComputeBudgetPeriodRun,
		CapNanoUsd: self.LimitNanoUsd, DeviceCounts: true, Ends: time.UnixMilli(self.EndsMs)}
}

// The limits that work's guests may spend with the agent, nothing where a grant doesn't stand any more.
func (self *harnessAgent) guestBudgets(work *harnessWork) []*ComputeBudget {
	budgets := []*ComputeBudget{}
	for _, guest := range work.guests {
		budget := guest.budget()
		if !self.guestsStand([]harnessGuest{guest}) {
			budget.CapNanoUsd = 0
		}
		budgets = append(budgets, budget)
	}
	return budgets
}

// The limits that a tool call with a price of its own spends beside its agent's budgets: none for the person's own work,
// and for a call of no agent here.
func harnessGuestBudgetsOf(ctx context.Context) []*ComputeBudget {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil
	}
	return call.agent.guestBudgets(call.forWork())
}

// Whether it is a guest's limit in chain that has no room for worstCase. How much is left is the person's to see, so a
// refusal doesn't say it.
func harnessGuestShort(ledger HarnessRunBudgetLedger, chain []*ComputeBudget, worstCase uint64) bool {
	return slices.ContainsFunc(chain, func(budget *ComputeBudget) bool {
		return budget.Name == ComputeBudgetNameGuest && ledger.Room(budget) < worstCase
	})
}
