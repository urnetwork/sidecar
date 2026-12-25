//go:build !ios_extension

// §16.6's gate for a rule the person turned on in Burner (§15.9, §15.9.2): turning the rule on, over the lists it
// showed them, is the standing approval of each unsubscribe the rule sends after. The effect of such an action asks
// the mailbox's own record of the rule, at the gate, whether the rule is on and names this request.
//
//	covered   the rule is on, by the person's same turning on as when it decided, and the request is its own: the
//	          effect runs under an empty key with nothing filed, as under a standing grant. The rule's history holds it.
//	refused   anything else. A rule never files a request for a person to decide: it spends its own approval or nothing.
//
// Only kind 30 has such a rule, and only for the mail component's own work: an action of a run or an agent, a tainted
// one, a template, and one that comes with a decision are refused, so no agent can lend itself the person's rule.

package sidecar

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An effect that a rule of the person's may have decided on. personRule is nil for one that a person or an agent asked
// for, which the gate takes as any other; else what answers nil while the rule covers this very request.
type sidecarPersonRuleEffect interface {
	SidecarEffect
	personRule() func(ctx context.Context) error
}

// action's rule, nil where it has none.
func approvalPersonRule(action *SidecarAction) func(ctx context.Context) error {
	effect, ok := action.Effect.(sidecarPersonRuleEffect)
	if !ok {
		return nil
	}
	return effect.personRule()
}

// Runs a rule's action under the rule's standing approval, or refuses it (the file header).
func (self *ApprovalGate) authorizePersonRule(ctx context.Context, action *SidecarAction, decision *bridge.Signed, tainted bool, covers func(ctx context.Context) error) error {
	if action.Kind != SidecarActionMailUnsubscribe || action.RunId != nil || action.AgentId != nil || tainted || decision != nil ||
		action.Template != nil || 1 < action.Uses || action.asksPerson || action.earlier != nil || action.Detail != nil ||
		mailCompletionOf(ctx) != nil {
		return ErrApprovalRefused
	}
	if err := covers(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalRefused, err)
	}
	if action.mayReserve != nil && !action.mayReserve(Id{}) {
		return ErrApprovalRefused
	}
	effectRef, runErr := action.Effect.Run(ctx, nil)
	action.Outcome = approvalOutcomeOfRun(effectRef, runErr, false)
	return nil
}
