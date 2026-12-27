// The person reviews the proposed route and the observed warning (§11.8).
// This confirmation never substitutes for a signed decision at the gate.
package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One device-side preview followed by one requested action, and the read of how it stands.
const (
	urEnclaveEgressStatusMethod = "enclave.egress_status"
	urEnclaveEgressPlanMethod   = "enclave.egress_plan"
	urEnclaveEgressMethod       = "enclave.egress"
)

// The short form uses the only saved card. Without a mode it changes nothing and says how that enclave's egress stands.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"egress"},
		usage: "  ur enclave egress [<name>] [<mode>] [--network=<net>]",
		run:   runUrEnclaveEgress,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveEgressMethods)
}

// The paired daemon supplies the verified device for this network.
type urEnclaveEgressTarget interface {
	enclaveEgress(context.Context, *sidecar.DaemonCall, string) (urEnclaveEgressChoice, error)
}

// The choice of an enclave's egress, and how it stands.
type urEnclaveEgressChoice interface {
	urEnclaveChoice[sidecar.EnclaveEgressReview]
	Status(context.Context, sidecar.Id) (*sidecar.EnclaveEgressStatus, error)
}

// The device's choices, whose confirmation waits for the person's answer to the request that it files.
type urEnclaveEgressChange struct{ *sidecar.EnclaveEgressChoices }

// See sidecar.EnclaveEgressChoices.Change. The person is asked on the devices that approve for them, not here.
func (self urEnclaveEgressChange) Confirm(ctx context.Context, review sidecar.EnclaveEgressReview, origin sidecar.SidecarActOrigin) error {
	return self.Change(ctx, review, origin, nil)
}

// Which enclave's egress to read.
type urEnclaveEgressStatusParams struct {
	Network   string     `json:"network,omitempty"`
	EnclaveId sidecar.Id `json:"enclave_id"`
}

// No unconfirmed harness call can change the enclave's connectivity here.
func (self *urDaemonNetwork) enclaveEgress(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveEgressChoice, error) {
	running, err := self.enclaveChoiceDevice(ctx, call, network)
	if err != nil {
		return nil, err
	}
	choices, err := running.EnclaveEgressChoices()
	if err != nil {
		return nil, err
	}
	return urEnclaveEgressChange{choices}, nil
}

// Keep the exact target and proposed route on the confirmed request.
func urEnclaveEgressMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveEgressTarget)
	if !ok {
		return nil
	}
	device := func(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveChoice[sidecar.EnclaveEgressReview], error) {
		return host.enclaveEgress(ctx, call, network)
	}
	methods := urEnclaveChoiceMethods(urEnclaveEgressPlanMethod, urEnclaveEgressMethod, device,
		func(review *sidecar.EnclaveEgressReview, id sidecar.Id, choice string) bool {
			return review.Target.EnclaveId == id && review.Choice == choice
		})
	for _, method := range methods {
		// the change waits for the person's own approval, which takes as long as they take, and one approved runs on
		// whatever its caller does
		method.Finishes = method.Name == urEnclaveEgressMethod
	}
	return append(methods, &sidecar.DaemonMethod{Name: urEnclaveEgressStatusMethod, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		params := &urEnclaveEgressStatusParams{}
		if err := decodeUrParams(call, params); err != nil || params.EnclaveId == (sidecar.Id{}) {
			return nil, sidecar.ErrEnclaveSettingsConflict
		}
		choices, err := host.enclaveEgress(ctx, call, params.Network)
		if err != nil {
			return nil, err
		}
		return choices.Status(ctx, params.EnclaveId)
	}})
}

// Whether the one word given is an enclave's name, or no word at all, and not what to change the only enclave to. A mode
// and a tag are never a name here.
func urEnclaveEgressNamed(ctx context.Context, cli *urCli, network string, word string) (bool, error) {
	if word == "" {
		return true, nil
	}
	if slices.Contains(sidecar.EnclaveEgressModes, sidecar.EnclaveEgressMode(word)) || strings.HasPrefix(word, "tag:") {
		return false, nil
	}
	reply := &urEnclaveSummaryReply{}
	if err := cli.callDaemon(ctx, urEnclaveSummaryMethod, &urEnclaveSummaryParams{Network: network}, false, reply); err != nil {
		return false, err
	}
	return slices.ContainsFunc(reply.Cards, func(card *sidecar.EnclaveSummary) bool { return card != nil && card.Name == word }), nil
}

// How the enclave's egress stands, in lines.
func urEnclaveEgressLines(status *sidecar.EnclaveEgressStatus) []string {
	route := func(mode sidecar.EnclaveEgressMode, exitName string) string {
		if exitName != "" {
			return sidecar.HarnessSanitizeLine(string(mode) + " (" + exitName + ")")
		}
		return sidecar.HarnessSanitizeLine(string(mode))
	}
	now := "unavailable, the enclave didn't answer"
	if status.Role == "indexer" {
		// no member sponsors it, and it tells a sponsor's device alone
		now = "unavailable, the network's indexer enclave doesn't say"
	}
	if held := status.Held; held != nil {
		switch {
		case held.Mode == "":
			now = "changing"
		case held.Reason == sidecar.EnclaveEgressReasonUnread:
			now = "none, it couldn't read its settings and tries again"
		case held.Reason == sidecar.EnclaveEgressReasonNotApplied:
			now = "none, it couldn't apply the chosen egress and tries again"
		default:
			now = route(held.Mode, status.HeldExitName)
		}
	}
	lines := []string{
		fmt.Sprintf("%s (%s), incarnation %d", sidecar.HarnessSanitizeLine(status.Name), status.EnclaveId, status.Incarnation),
		"  Egress now " + now,
		"  Chosen " + route(status.Chosen, status.ChosenExitName),
	}
	for _, option := range status.Options {
		if option == nil || option.Chosen {
			continue
		}
		// an exit is chosen by its device's name too, the choice itself is the form that never means another
		line := "  Can change to " + sidecar.HarnessSanitizeLine(option.Choice)
		if option.ExitName != "" && option.ExitName != option.Choice {
			line += " (" + sidecar.HarnessSanitizeLine(option.ExitName) + ")"
		}
		switch option.Bar {
		case "":
		case sidecar.EnclaveEgressBarAfterInput:
			line += ", not yet: it took untrusted input while it had no internet access, so choose another egress first"
		case sidecar.EnclaveEgressBarUnasked:
			line += ", not now: the enclave hasn't said what it took while it had no internet access"
		default:
			line = strings.Replace(line, "Can change", "Can't change", 1) + ", a rule of the network or of this kind of enclave keeps it from that"
		}
		lines = append(lines, line)
	}
	return lines
}

// Reads one enclave's egress and prints it.
func showUrEnclaveEgress(ctx context.Context, cli *urCli, network string, name string) error {
	if name == "" {
		single, err := urEnclaveSingleName(ctx, cli, network)
		if err != nil {
			return err
		}
		name = single
	}
	id, err := urResolveEnclaveId(ctx, cli, network, name)
	if err != nil {
		return err
	}
	status := &sidecar.EnclaveEgressStatus{}
	if err := cli.callDaemon(ctx, urEnclaveEgressStatusMethod, &urEnclaveEgressStatusParams{Network: network, EnclaveId: id}, false, status); err != nil {
		return err
	}
	if status.EnclaveId != id || status.Name != name {
		return sidecar.ErrEnclaveSettingsConflict
	}
	for _, line := range urEnclaveEgressLines(status) {
		cli.printf("%s\n", line)
	}
	return nil
}

// The approval card will also carry the warning on a move out of none.
func runUrEnclaveEgress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionString(options, "<mode>") == "" {
		network, word := urOptionString(options, "--network"), urOptionString(options, "<name>")
		named, err := urEnclaveEgressNamed(ctx, cli, network, word)
		if err != nil {
			return err
		}
		if named {
			return showUrEnclaveEgress(ctx, cli, network, word)
		}
		// the one word is the mode of the only enclave
		options = maps.Clone(options)
		options["<name>"], options["<mode>"] = nil, word
	}
	params, name, err := urEnclaveChoicePlan[sidecar.EnclaveEgressReview](ctx, cli, options, urEnclaveEgressPlanMethod, "<mode>")
	if err != nil {
		return err
	}
	review := params.Review
	if !review.Matches(name, params.EnclaveId, params.Choice) {
		return sidecar.ErrEnclaveSettingsConflict
	}
	route := sidecar.HarnessSanitizeLine(review.Choice)
	if review.ExitTagId != (sidecar.Id{}) {
		route += fmt.Sprintf(" (tag %s)", review.ExitTagId)
	}
	if review.ExitSidecarId != (sidecar.Id{}) {
		route += fmt.Sprintf(" (device %s)", review.ExitSidecarId)
	}
	question := fmt.Sprintf("%s (%s, incarnation %d, device %s). Change egress from %s to %s?",
		sidecar.HarnessSanitizeLine(name), params.EnclaveId, review.Target.Incarnation, review.Target.SidecarId,
		sidecar.HarnessSanitizeLine(string(review.Current)), route)
	if review.Warning != "" {
		question = sidecar.HarnessSanitizeLine(review.Warning) + " " + question
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("egress unchanged\n")
		return nil
	}
	if err := cli.awaitDaemon(ctx, urEnclaveEgressMethod, params, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("egress change filed for enclave %s\n", params.EnclaveId)
	return nil
}
