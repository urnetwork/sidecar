// ur mail indexer grant and revoke (§11.10). The person controls their own
// mailbox. Preview and confirmation both refuse callers under a harness.

package cli

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The preview never writes a decision.
const (
	urMailIndexerPlanMethod    = "mail.indexer_plan"
	urMailIndexerConfirmMethod = "mail.indexer_confirm"
)

// Registration uses the mail family's existing usage and dispatcher.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailIndexerMethods)
}

// Review is present only on the confirmed write.
type urMailIndexerParams struct {
	Network string                      `json:"network,omitempty"`
	Revoke  bool                        `json:"revoke"`
	Review  *sidecar.EnclaveMailboxPlan `json:"review,omitempty"`
}

// The member device resolves the member, mailbox and designated reader.
type urMailIndexerGrant interface {
	Plan(context.Context, bool, bool) (*sidecar.EnclaveMailboxPlan, error)
	Confirm(context.Context, sidecar.EnclaveMailboxPlan, *sidecar.MemberHarnessConfigUpdateArgs) error
}

// The daemon's current member on this network, or a synthetic control target.
type urMailIndexerTarget interface {
	mailIndexerGrant(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailIndexerGrant, error)
}

// Check ancestry before reading the grant or resolving a reader, including
// when the person requests withdrawal during a provider outage.
func (self *urDaemonNetwork) mailIndexerGrant(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailIndexerGrant, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return nil, err
	}
	pid := urCallPid(call)
	if pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessConfigRefused
	}
	return running.EnclaveIndexerGrant()
}

// The daemon reads peer identity from the control socket on each call. A
// Confirm call binds the exact operation to the reviewed reader.
func urMailIndexerMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urMailIndexerTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMailIndexerPlanMethod,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailIndexerParams{}
				if err := decodeUrParams(call, params); err != nil || params.Review != nil {
					return nil, sidecar.ErrEnclaveIndexerGrant
				}
				grant, err := host.mailIndexerGrant(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return grant.Plan(ctx, params.Revoke, false)
			},
		},
		{
			Name: urMailIndexerConfirmMethod, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailIndexerParams{}
				if err := decodeUrParams(call, params); err != nil || !call.Confirmed || params.Review == nil || params.Review.Revoke != params.Revoke {
					return nil, sidecar.ErrHarnessConfigRefused
				}
				grant, err := host.mailIndexerGrant(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				actor := &sidecar.MemberHarnessConfigUpdateArgs{Origin: sidecar.SidecarActConfirmed}
				if err := grant.Confirm(ctx, *params.Review, actor); err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
	}
}

// Tell the person which other computer the access can follow. At Cathedral
// nothing verifies the one that replaces it, so no text says so. Withdrawal
// cannot promise to erase existing copies or to stop delivery of new mail.
func urMailIndexerQuestion(plan *sidecar.EnclaveMailboxPlan) string {
	if plan.Revoke && plan.Consent.Provider == "" {
		return fmt.Sprintf("Retry the pending withdrawal for indexer %s on network %s, mailbox %s? Access may remain until the mailbox changes generation. Existing copies may remain.", plan.Consent.EnclaveId, plan.NetworkId, plan.MailboxId)
	}
	reader := fmt.Sprintf("indexer %s on %s", plan.Consent.EnclaveId, sidecar.HarnessSanitizeLine(plan.Consent.Provider))
	if plan.Revoke {
		return fmt.Sprintf("Withdraw your saved grant for %s on network %s? New grants stop immediately. Existing access may remain until the mailbox changes generation. Existing copies may remain.", reader, plan.NetworkId)
	}
	protection := "Trust label " + sidecar.HarnessSanitizeLine(plan.Consent.Label) + " · " + sidecar.EnclaveHolderNotice(plan.Consent.Provider, "", "indexer")
	replacement := "A verified replacement on the same provider with the same label"
	if plan.Consent.Provider == sidecar.EnclaveProviderCathedral {
		protection = sidecar.EnclaveCathedralBadge + ". URnetwork and Cathedral can read stored mail, including password reset messages."
		replacement = "A computer that replaces it there"
	}
	return fmt.Sprintf("Network %s, member %s, mailbox %s\n%s, device %s\n%s\n%s may also read this mailbox.\nAllow this indexer to read and search your stored mail?",
		plan.NetworkId, plan.MemberId, plan.MailboxId, reader, plan.SidecarId, protection, replacement)
}

// An acknowledgment for one version cannot authorize a different version.
// The disclosure never needs to be available to withdraw a saved grant.
func runUrMailIndexer(ctx context.Context, cli *urCli, network string, revoke bool) error {
	params := &urMailIndexerParams{Network: network, Revoke: revoke}
	plan := &sidecar.EnclaveMailboxPlan{}
	if err := cli.callDaemon(ctx, urMailIndexerPlanMethod, params, false, plan); err != nil {
		return err
	}
	if plan.Revoke != revoke || plan.NetworkId == (sidecar.Id{}) || plan.MemberId == (sidecar.Id{}) ||
		plan.Consent.EnclaveId == (sidecar.Id{}) || plan.Consent.Provider == "" && (!revoke || plan.MailboxId == (sidecar.Id{})) {
		return sidecar.ErrEnclaveIndexerGrant
	}
	if !revoke {
		if plan.SidecarId == (sidecar.Id{}) || plan.MailboxId == (sidecar.Id{}) || plan.DisclosureVersion == 0 {
			return sidecar.ErrEnclaveIndexerGrant
		}
		if err := urEnclaveAskDisclosure(ctx, cli, network, plan.Consent.Provider, plan.DisclosureVersion, plan.NeedsDisclosure); err != nil {
			return err
		}
	}
	confirmed, err := confirmOnTty(cli, urMailIndexerQuestion(plan))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("mailbox access unchanged\n")
		return nil
	}
	params.Review = plan
	if err := cli.callDaemon(ctx, urMailIndexerConfirmMethod, params, true, &struct{}{}); err != nil {
		return err
	}
	if revoke {
		cli.printf("mailbox grant withdrawn. Existing copies may remain.\n")
	} else {
		cli.printf("mailbox grant saved for indexer %s\n", plan.Consent.EnclaveId)
	}
	return nil
}
