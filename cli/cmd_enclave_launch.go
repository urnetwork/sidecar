// ur enclave create and start (§11.7, §15.1). The local daemon quotes the
// current terms and checks the member. An acknowledgment and confirmation on
// the terminal precede the request for a separate signed approval.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// A read and a distinct Confirm method.
const (
	urEnclaveLaunchPlanMethod   = "enclave.launch_plan"
	urEnclaveLaunchMethod       = "enclave.launch"
	urEnclaveIndexerShapeMethod = "enclave.indexer_shape"
	urEnclaveMachinesMethod     = "enclave.machines"
)

// Install both commands in the shared family.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"create"},
		usage: "  ur enclave create --machines [--network=<net>]\n  ur enclave create <name> [--shape=<s>] [--provider=<provider>] [--egress=<mode>] [--role=<role>] [--store] [--reserve-month | --no-reserve-month] [--device] [--network=<net>]",
		run:   runUrEnclaveLaunch,
	})
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"start"},
		usage: "  ur enclave start <name> [--reserve-month | --no-reserve-month] [--device] [--network=<net>]",
		run:   runUrEnclaveLaunch,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveLaunchMethods)
}

// The daemon resolves the network separately for each call. Review is present
// only on the second one and must match the daemon's latest terms.
type urEnclaveLaunchParams struct {
	Network string                       `json:"network,omitempty"`
	Spec    sidecar.EnclaveLaunchSpec    `json:"spec"`
	Review  *sidecar.EnclaveLaunchReview `json:"review,omitempty"`
}

// The launcher's local methods, shared across the daemon and app paths.
type urEnclaveLauncher interface {
	Machines(context.Context) ([]*sidecar.EnclaveShape, error)
	IndexerShape(context.Context) (string, error)
	Plan(context.Context, sidecar.EnclaveLaunchSpec) (*sidecar.EnclaveLaunchReview, error)
	Launch(context.Context, sidecar.EnclaveLaunchSpec, sidecar.EnclaveLaunchReview, sidecar.SidecarActOrigin) error
}

// The selected network supplies the caller's own launcher.
type urEnclaveLaunchTarget interface {
	enclaveLauncher(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveLauncher, error)
}

// Refuse a harness ancestor before reading settings, prompting or filing a decision.
func (self *urDaemonNetwork) enclaveLauncher(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveLauncher, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return nil, err
	}
	pid := urCallPid(call)
	if pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	launcher, err := running.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	return &urEnclavePresenceLauncher{EnclaveLauncher: launcher, check: self.daemon.PresencePromptWithin(ctx, running)}, nil
}

// The device's own launcher, with this computer's presence prompt for the revocation a next start may have to sign.
type urEnclavePresenceLauncher struct {
	*sidecar.EnclaveLauncher
	check sidecar.SidecarPresenceCheck
}

// Launches as EnclaveLauncher's, with the prompt at hand.
func (self *urEnclavePresenceLauncher) Launch(ctx context.Context, spec sidecar.EnclaveLaunchSpec, review sidecar.EnclaveLaunchReview, origin sidecar.SidecarActOrigin) error {
	return self.EnclaveLauncher.Launch(sidecar.WithEnclavePresence(ctx, self.check), spec, review, origin)
}

// The preview has no effects. A Confirm call never chooses a different id
// or accepts a response with no review.
func urEnclaveLaunchMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveLaunchTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urEnclaveMachinesMethod,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if call.Confirmed {
					return nil, sidecar.ErrEnclaveSettingsInvalid
				}
				params := &urEnclaveOfferParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				launcher, err := host.enclaveLauncher(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return launcher.Machines(ctx)
			},
		},
		{
			Name: urEnclaveIndexerShapeMethod,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnclaveOfferParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				launcher, err := host.enclaveLauncher(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				shape, err := launcher.IndexerShape(ctx)
				if err != nil {
					return nil, err
				}
				return &urEnclaveIndexerShape{Shape: shape}, nil
			},
		},
		{
			Name: urEnclaveLaunchPlanMethod,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnclaveLaunchParams{}
				if err := decodeUrParams(call, params); err != nil || params.Review != nil {
					return nil, sidecar.ErrEnclaveSettingsInvalid
				}
				launcher, err := host.enclaveLauncher(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return launcher.Plan(ctx, params.Spec)
			},
		},
		{
			// a machine may take minutes to boot and prove itself, and one that was asked for is seen through
			Name:     urEnclaveLaunchMethod,
			Confirm:  true,
			Finishes: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnclaveLaunchParams{}
				if err := decodeUrParams(call, params); err != nil || !call.Confirmed || params.Review == nil {
					return nil, sidecar.ErrHarnessPersonOnly
				}
				launcher, err := host.enclaveLauncher(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				if err := urEnclaveAwaitKeyStand(ctx, target, call, params); err != nil {
					return nil, err
				}
				if err := launcher.Launch(ctx, params.Spec, *params.Review, sidecar.SidecarActConfirmed); err != nil {
					return nil, err
				}
				return &urEnclaveResolveReply{EnclaveId: params.Review.EnclaveId.String()}, nil
			},
		},
	}
}

// A new launch or mailbox grant needs the current personal acknowledgment, including during
// any grace period for the version that preceded it.
func urEnclaveAskDisclosure(ctx context.Context, cli *urCli, network string, provider string, version uint32, needsDisclosure bool) error {
	if !needsDisclosure {
		return nil
	}
	list, err := urDisclosureList(ctx, cli, network)
	if err != nil {
		return err
	}
	view := urDisclosureView(list, "enclave:"+provider)
	if view != nil && view.OnPage {
		if view.Version != version {
			return sidecar.ErrDisclosureChanged
		}
		return urAcceptModelTiers(ctx, cli, network)
	}
	if view == nil || !view.Asks || view.Version != version || view.Scope != sidecar.ComputeDisclosureScopePerson {
		return sidecar.ErrDisclosureChanged
	}
	if err := urDisclosureAckOnTty(ctx, cli, network, view); err != nil {
		if errors.Is(err, errUrNoTty) {
			return fmt.Errorf("%w: acknowledge %s version %d on a terminal", sidecar.ErrDisclosureRequired, sidecar.HarnessSanitizeLine(view.Id), view.Version)
		}
		return err
	}
	return nil
}

// The price and the reserve are on the confirming terminal even when standard
// output goes to a file. Never interpolate raw names or provider text.
func urEnclaveLaunchQuestion(act string, review *sidecar.EnclaveLaunchReview) string {
	label := "Trust label " + sidecar.HarnessSanitizeLine(review.Label) + " · " + sidecar.EnclaveHolderNotice(review.Provider, review.RegionClaim, review.Role)
	if review.Provider == sidecar.EnclaveProviderCathedral {
		label = sidecar.EnclaveCathedralBadge
	}
	parts := []string{
		fmt.Sprintf("%s %s (%s, incarnation %d) on network %s", act, sidecar.HarnessSanitizeLine(review.Name),
			review.EnclaveId, review.Incarnation, review.NetworkId),
		fmt.Sprintf("Provider %s, shape %s, role %s, egress %s", sidecar.HarnessSanitizeLine(review.Provider),
			sidecar.HarnessSanitizeLine(review.Shape), sidecar.HarnessSanitizeLine(review.Role), sidecar.HarnessSanitizeLine(review.Egress)),
		label,
		fmt.Sprintf("%s an hour", sidecar.EnclavePriceText(uint64(review.HourNanoUsd))),
	}
	if review.ReserveMonth {
		parts = append(parts, fmt.Sprintf("Reserve %s for 30 days. Stopping returns the unused balance.", sidecar.EnclavePriceText(review.ReserveNanoUsd)))
	} else {
		parts = append(parts, "No month reserved. Charges draw from the available balance.")
	}
	if review.Role == "indexer" {
		parts = append(parts, "The indexer reads new mail as it arrives. Stored mail requires each member's grant.")
		if review.Provider == sidecar.EnclaveProviderCathedral {
			parts = append(parts, "URnetwork and Cathedral can read incoming mail, including password reset messages.")
		}
	}
	if review.Store {
		parts = append(parts, "This enclave will hold the network store.")
	}
	parts = append(parts, "Request approval for this launch?")
	return strings.Join(parts, "\n")
}

// Verify the quote before displaying or acknowledging it. An incorrect
// reserve must not be presented to the person even for an opt-out.
func urEnclaveLaunchTerms(spec sidecar.EnclaveLaunchSpec, review *sidecar.EnclaveLaunchReview) error {
	if review.Name != spec.Name || review.EnclaveId == (sidecar.Id{}) || review.NetworkId == (sidecar.Id{}) ||
		review.HourNanoUsd <= 0 || review.Provider == "" || review.DisclosureVersion == 0 ||
		(review.Provider == sidecar.EnclaveProviderCathedral) != (review.Label == "") {
		return sidecar.ErrEnclaveLaunchChanged
	}
	if spec.StartId != (sidecar.Id{}) {
		if review.EnclaveId != spec.StartId || review.Incarnation == 0 {
			return sidecar.ErrEnclaveLaunchChanged
		}
	} else if review.Shape != spec.Shape || review.Store != spec.Store || review.Incarnation != 1 ||
		(spec.Provider == "" || review.Provider != spec.Provider) || (spec.Role != "" && review.Role != spec.Role) || (spec.Egress != "" && review.Egress != spec.Egress) {
		return sidecar.ErrEnclaveLaunchChanged
	}
	month := sidecar.ComputeEnclaveReserveOn(spec.ReserveMonth, review.Role == "indexer", review.Keeper)
	if review.ReserveMonth != month {
		return sidecar.ErrEnclaveLaunchChanged
	}
	var amount int64
	if month {
		var err error
		amount, err = sidecar.DefaultComputeEnclaveMonthSettings().Quote(review.HourNanoUsd)
		if err != nil {
			return err
		}
	}
	if review.ReserveNanoUsd != uint64(amount) {
		return sidecar.ErrEnclaveLaunchChanged
	}
	return nil
}

// Read-only machine and indexer offers share the selected network.
type urEnclaveOfferParams struct {
	Network string `json:"network,omitempty"`
}

// Only the device's verified room can fill in an omitted indexer shape.
type urEnclaveIndexerShape struct {
	Shape string `json:"indexer_shape"`
}

// List the catalog without acknowledging a disclosure or asking to launch.
func urEnclaveMachines(ctx context.Context, cli *urCli, network, shape, role string) error {
	var machines []*sidecar.EnclaveShape
	if err := cli.callDaemon(ctx, urEnclaveMachinesMethod, &urEnclaveOfferParams{Network: network}, false, &machines); err != nil {
		return err
	}
	var ordered []*sidecar.EnclaveShape
	var err error
	if shape == "" {
		ordered, err = sidecar.EnclaveMachinesInOrder(machines)
	} else {
		ordered, err = sidecar.EnclaveOffersForShape(machines, shape)
	}
	if err != nil {
		return err
	}
	for _, machine := range ordered {
		cpu := machine.Cpu
		switch cpu {
		case sidecar.ComputePolicyCpuSnp:
			cpu = "AMD SEV-SNP"
		case sidecar.ComputePolicyCpuTdx:
			cpu = "Intel TDX"
		case "":
			cpu = "CPU unspecified"
		}
		label := machine.Label
		if label == "" {
			label = "unattested"
		}
		rate := "price unavailable"
		if machine.HourNanoUsd > 0 {
			rate = sidecar.EnclavePriceText(uint64(machine.HourNanoUsd)) + " an hour"
		}
		cli.printf("%s  %s  %s  %s  %s  %s\n", sidecar.HarnessSanitizeLine(machine.Provider), sidecar.HarnessSanitizeLine(machine.ShapeId),
			sidecar.HarnessSanitizeLine(cpu), sidecar.HarnessSanitizeLine(label), rate, sidecar.EnclaveHolderNotice(machine.Provider, machine.RegionClaim, role))
	}
	return nil
}

// Use the saved id for a start and the fresh id from the plan for a create.
func runUrEnclaveLaunch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	choice, err := urEnclaveMonthChoice(options)
	if err != nil {
		return err
	}
	params := &urEnclaveLaunchParams{Network: urOptionString(options, "--network")}
	if list, _ := options["--machines"].(bool); list {
		return urEnclaveMachines(ctx, cli, params.Network, "", "")
	}
	spec := &params.Spec
	spec.Name, spec.ReserveMonth = urOptionString(options, "<name>"), choice
	act := "Create"
	if start, _ := options["start"].(bool); start {
		act = "Start"
		spec.StartId, err = urResolveEnclaveId(ctx, cli, params.Network, spec.Name)
		if err != nil {
			return err
		}
	} else {
		spec.Shape, spec.Role = urOptionString(options, "--shape"), urOptionString(options, "--role")
		if spec.Shape == "" {
			if spec.Role != "indexer" {
				return errors.New("choose a shape with --shape or list machines with ur enclave create --machines")
			}
			room := &urEnclaveIndexerShape{}
			if err := cli.callDaemon(ctx, urEnclaveIndexerShapeMethod, &urEnclaveOfferParams{Network: params.Network}, false, room); err != nil {
				return err
			}
			if room.Shape != "cpu-1" && room.Shape != "cpu-2s" {
				return sidecar.ErrEnclaveShapeUnoffered
			}
			spec.Shape = room.Shape
		}
		spec.Provider = urOptionString(options, "--provider")
		if spec.Provider == "" {
			if err := urEnclaveMachines(ctx, cli, params.Network, spec.Shape, spec.Role); err != nil {
				return err
			}
			return errors.New("choose a provider with --provider")
		}
		spec.Egress = urOptionString(options, "--egress")
		spec.Store, _ = options["--store"].(bool)
	}
	review := &sidecar.EnclaveLaunchReview{}
	if err := cli.callDaemon(ctx, urEnclaveLaunchPlanMethod, params, false, review); err != nil {
		return err
	}
	if err := urEnclaveLaunchTerms(*spec, review); err != nil {
		return err
	}
	if err := urEnclaveAskDisclosure(ctx, cli, params.Network, review.Provider, review.DisclosureVersion, review.NeedsDisclosure); err != nil {
		return err
	}
	if err := urEnclavePrintMonth(cli, spec.ReserveMonth, review.Role == "indexer", review.Keeper, review.HourNanoUsd); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, urEnclaveLaunchQuestion(act, review))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was started\n")
		return nil
	}
	params.Review = review
	reply := &urEnclaveResolveReply{}
	launch := func(ctx context.Context) error {
		return cli.awaitDaemon(ctx, urEnclaveLaunchMethod, params, true, reply)
	}
	if review.NeedsKey {
		err = urEnclaveLaunchWithKey(ctx, cli, options, params.Network, review.NetworkId, review.EnclaveId, launch)
	} else {
		err = launch(ctx)
	}
	if err != nil {
		return err
	}
	if reply.EnclaveId != review.EnclaveId.String() {
		return sidecar.ErrEnclaveLaunchChanged
	}
	cli.printf("enclave %s (%s), incarnation %d started\n", sidecar.HarnessSanitizeLine(review.Name), review.EnclaveId, review.Incarnation)
	return nil
}
