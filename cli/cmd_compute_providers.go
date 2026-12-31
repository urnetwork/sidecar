// The same filtered provider questions appear in ur status and ur compute.
// A decision goes to a confirmed daemon method after a personal terminal act.
package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// The list and the three direct-provider choices.
func init() {
	registerUrComputeSubcommand(&urComputeSubcommand{
		words: []string{"providers"},
		usage: "  ur compute providers [--json] [--network=<net>]\n  ur compute providers (keep | stop | resume) <provider> [--network=<net>]",
		run:   runUrComputeProviders,
	})
	urStatusSections = append(urStatusSections, printUrStatusProviders)
}

// Show the limit in effect when the call started. Earlier charges omit it.
func printUrComputeBindingBudget(cli *urCli, binding string, agent *sidecar.ComputeDisplayName, overrun int64) {
	name, period, ok := strings.Cut(binding, "_")
	if !ok {
		return
	}
	label := ""
	switch name {
	case "agent":
		label = "agent budget"
		if agent != nil {
			label = urComputeName(agent) + "'s budget"
		}
	case "tagged":
		label = "tagged device budget"
	case "device":
		label = "device budget"
	case "ceiling":
		label = "device ceiling"
	case "policy":
		label = "policy budget"
	default:
		return
	}
	switch period {
	case "day":
		period = "daily"
	case "month":
		period = "monthly"
	default:
		return
	}
	cli.printf("  %s past %s (%s)\n", sidecar.ComputeMoneyText(overrun), label, period)
}

// The approved display names. A caller-supplied provider is never printed.
func urComputeProviderName(slug string) string {
	switch slug {
	case "engy":
		return "Engy"
	case "saygm":
		return "SayGM"
	}
	return "Provider"
}

// List open decisions only on a device that can answer. An older daemon
// without this optional method keeps the rest of status available.
func printUrStatusProviders(ctx context.Context, cli *urCli) {
	view := &sidecar.ComputeOverrunsView{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeOverruns, &sidecar.DaemonComputeChargesParams{}, false, view); err != nil || !view.CanAnswer {
		return
	}
	for _, p := range view.Providers {
		if p.Open {
			cli.printf("%s charged past a budget: ur compute providers\n", urComputeProviderName(p.Provider))
		}
	}
}

// Read first so the confirmation and write name exactly the same revision.
func runUrComputeProviders(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	view := &sidecar.ComputeOverrunsView{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeOverruns, &sidecar.DaemonComputeChargesParams{Network: network}, false, view); err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, view)
	}
	provider := urOptionString(options, "<provider>")
	if provider == "" {
		for _, p := range view.Providers {
			cli.printf("%s (%s)  %s  %s in 30 days, %s past budget\n", urComputeProviderName(p.Provider), p.Provider, strings.ReplaceAll(p.State, "_", " "), urCountText(int(p.Count), "overrun"), sidecar.ComputeMoneyText(p.OverrunNanoUsd))
			if p.Open {
				for _, item := range view.Overruns {
					if item.ProviderSlug != p.Provider {
						continue
					}
					cli.printf("  %s charged for %s, %s past the reservation\n", sidecar.ComputeMoneyText(item.AmountNanoUsd), urComputeName(item.AgentName), sidecar.ComputeMoneyText(item.OverrunNanoUsd))
					printUrComputeBindingBudget(cli, item.BindingBudget, item.AgentName, item.OverrunNanoUsd)
					if item.DeclaredId != "" {
						cli.printf("  served %s, declared %s\n", item.CatalogId, item.DeclaredId)
					}
					break
				}
				if view.CanAnswer {
					cli.printf("  Keep using %s? Choose keep or stop.\n", urComputeProviderName(p.Provider))
				} else {
					cli.printf("  Your network's admins were asked whether to keep using %s.\n", urComputeProviderName(p.Provider))
				}
			}
			if p.AnsweredBy != nil {
				cli.printf("  answered by %s at %s, %s since\n", urComputeName(p.AnsweredByName), time.UnixMilli(p.AnswerTimeMs).UTC().Format(time.RFC3339), urCountText(int(p.SinceAnswer), "overrun"))
			}
		}
		for _, name := range view.VerifiedHardware {
			cli.printf("%s  verified hardware, never charged past a budget\n", sidecar.HarnessSanitizeLine(name))
		}
		return nil
	}
	if !view.CanAnswer {
		return sidecar.ErrComputeProviderChoice
	}
	for _, p := range view.Providers {
		if p.Provider != provider {
			continue
		}
		name := urComputeProviderName(provider)
		answer := ""
		prompt := ""
		policyRevision := ""
		if keep, _ := options["keep"].(bool); keep && p.Open {
			answer = "keep"
			prompt = fmt.Sprintf("Keep using %s for this network and allow direct calls?", name)
		}
		if stop, _ := options["stop"].(bool); stop && p.State != "stopped" {
			if !p.StopPreview.Complete(provider) {
				return errors.New("refresh model providers to see what will move or stop before confirming")
			}
			answer = "stop"
			policyRevision = p.StopPreview.PolicyRevision
			var impact strings.Builder
			for _, move := range p.StopPreview.Moves {
				if move.Destination == nil {
					fmt.Fprintf(&impact, "%s stops\n", move.Model)
				} else {
					fmt.Fprintf(&impact, "%s moves to %s\n", move.Model, *move.Destination)
				}
			}
			prompt = impact.String() + fmt.Sprintf("Stop using %s for direct calls on this network?", name)
		}
		if resume, _ := options["resume"].(bool); resume && p.State == "stopped" {
			answer = "resume"
			prompt = fmt.Sprintf("Use %s for direct calls again on this network?", name)
		}
		if answer == "" {
			return sidecar.ErrComputeProviderChoice
		}
		confirmed, err := confirmOnTty(cli, prompt)
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New("provider choice cancelled")
		}
		params := &sidecar.DaemonComputeOverrunParams{Network: network, ComputeProviderDecision: sidecar.ComputeProviderDecision{Provider: provider, Answer: answer, Revision: p.Revision, PolicyRevision: policyRevision}}
		return callUrCompute(ctx, cli, sidecar.DaemonMethodComputeAnswerOverrun, params, true, &struct{}{})
	}
	return errors.New("choose a direct provider, engy or saygm")
}
