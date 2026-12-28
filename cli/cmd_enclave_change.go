// ur enclave stop and rm (§11.7). Confirm the exact member-owned target.
// Removal also waits for the signed kind 22 decision on the member device.

package cli

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Two control calls keep a read separate from a person's act.
const (
	urEnclaveChangePlanMethod = "enclave.change_plan"
	urEnclaveChangeMethod     = "enclave.change"
)

// Both operations resolve names through the same selected network.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"stop"},
		usage: "  ur enclave stop <name> [--network=<net>]",
		run:   runUrEnclaveChange,
	})
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"rm"},
		usage: "  ur enclave rm <name> [--network=<net>]",
		run:   runUrEnclaveChange,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveChangeMethods)
}

// The review is required on the confirmed act only.
type urEnclaveChangeParams struct {
	Network   string                          `json:"network,omitempty"`
	EnclaveId sidecar.Id                      `json:"enclave_id"`
	Remove    bool                            `json:"remove"`
	Review    *sidecar.EnclaveLifecycleReview `json:"review,omitempty"`
}

// A device-side review and conditional effect.
type urEnclaveChanges interface {
	ReviewChange(context.Context, sidecar.Id, bool) (*sidecar.EnclaveLifecycleReview, error)
	ConfirmChange(context.Context, sidecar.EnclaveLifecycleReview, sidecar.SidecarActOrigin) error
}

// The daemon has one such device for the selected network.
type urEnclaveChangesTarget interface {
	enclaveChanges(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChanges, error)
}

// The CLI initiates only the person's act. A harness request follows the
// run's own attribution and approval path, never a CLI confirmation.
func (self *urDaemonNetwork) enclaveChanges(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChanges, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return nil, err
	}
	pid := urCallPid(call)
	if pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	lifecycle, err := running.EnclaveLifecycle()
	if err != nil {
		return nil, err
	}
	return &urEnclavePresenceChanges{EnclaveLifecycle: lifecycle, check: self.daemon.PresencePromptWithin(ctx, running)}, nil
}

// The device's own lifecycle, with this computer's presence prompt for the revocation that a removal or a stop signs.
type urEnclavePresenceChanges struct {
	*sidecar.EnclaveLifecycle
	check sidecar.SidecarPresenceCheck
}

// Confirms as EnclaveLifecycle's, with the prompt at hand.
func (self *urEnclavePresenceChanges) ConfirmChange(ctx context.Context, review sidecar.EnclaveLifecycleReview, origin sidecar.SidecarActOrigin) error {
	return self.EnclaveLifecycle.ConfirmChange(sidecar.WithEnclavePresence(ctx, self.check), review, origin)
}

// A changed operation or target cannot borrow another terminal's review.
func urEnclaveChangeMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveChangesTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urEnclaveChangePlanMethod,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnclaveChangeParams{}
				if err := decodeUrParams(call, params); err != nil || params.Review != nil || params.EnclaveId == (sidecar.Id{}) {
					return nil, sidecar.ErrEnclaveSettingsInvalid
				}
				lifecycle, err := host.enclaveChanges(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return lifecycle.ReviewChange(ctx, params.EnclaveId, params.Remove)
			},
		},
		{
			// a removal waits for the person's own approval, which takes as long as they take, and one approved runs on
			// whatever its caller does
			Name: urEnclaveChangeMethod, Confirm: true, Finishes: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnclaveChangeParams{}
				if err := decodeUrParams(call, params); err != nil || !call.Confirmed || params.Review == nil ||
					params.Review.Target.EnclaveId != params.EnclaveId || params.Review.Remove != params.Remove {
					return nil, sidecar.ErrEnclaveSettingsConflict
				}
				lifecycle, err := host.enclaveChanges(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				if err := lifecycle.ConfirmChange(ctx, *params.Review, sidecar.SidecarActConfirmed); err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
	}
}

// A stop retains settings. A removal requires the separate signed approval
// to revoke the subject and destroy the machine, settings and cards.
func runUrEnclaveChange(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<name>")
	id, err := urResolveEnclaveId(ctx, cli, network, name)
	if err != nil {
		return err
	}
	remove, _ := options["rm"].(bool)
	params := &urEnclaveChangeParams{Network: network, EnclaveId: id, Remove: remove}
	review := &sidecar.EnclaveLifecycleReview{}
	if err := cli.callDaemon(ctx, urEnclaveChangePlanMethod, params, false, review); err != nil {
		return err
	}
	// an enclave no machine of which was ever let in has no device to name, and only a removal is offered for it
	unplaced := review.Target.SidecarId == (sidecar.Id{})
	if review.Target.EnclaveId != id || unplaced && !remove || review.Target.Incarnation == 0 ||
		review.Name != name || review.Remove != remove {
		return sidecar.ErrEnclaveSettingsConflict
	}
	description := fmt.Sprintf("%s (%s, incarnation %d), %s on %s",
		sidecar.HarnessSanitizeLine(name), id, review.Target.Incarnation, sidecar.HarnessSanitizeLine(review.Role),
		sidecar.HarnessSanitizeLine(review.Provider))
	question := fmt.Sprintf("Stop %s and retain its settings for a later start?", description)
	if remove {
		question = fmt.Sprintf("Request approval to remove %s? This revokes its device, destroys its machine, erases its settings and retires its cards.", description)
	}
	if unplaced {
		question = fmt.Sprintf("Remove %s? It never started. This erases its settings.", description)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("enclave unchanged\n")
		return nil
	}
	params.Review = review
	if err := cli.awaitDaemon(ctx, urEnclaveChangeMethod, params, true, &struct{}{}); err != nil {
		return err
	}
	if remove {
		cli.printf("removed enclave %s\n", id)
	} else {
		cli.printf("stop requested for enclave %s\n", id)
	}
	return nil
}
