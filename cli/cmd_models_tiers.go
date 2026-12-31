// ur models tiers (DESIGN-COMPUTE §59): the page "Who can read your work" in the terminal, its three switches and its
// acceptance, which is the person's one permission for every model, provider, enclave, connected harness and web search
// off this device:
//
//	ur models tiers [--json] [--network=<net>]
//	    the page as the daemon has it from the signed policy: each tier's words, whether it is on, who turned it off
//	    for the network, its companies by name, and whether the page is accepted. It asks nothing and accepts nothing
//	ur models tiers accept [--network=<net>]
//	    the same page on /dev/tty, where 1, 2 or 3 turns that tier on or off and y goes on, which accepts exactly the
//	    text that was printed (compute.disclosure.ack_shown). Refused without a terminal, and by the daemon under a
//	    harness process
//	ur models tiers (on | off) <tier> [--network=<net>]
//	    one switch, on a yes at /dev/tty (models.set); at least one stays on
//
// Every command whose use waits for the page meets it here (urAcceptModelTiers): at a terminal the page prints and takes
// the yes, and the command goes on; without one it answers disclosure_required once, naming this command. A daemon
// whose policy has no page yet keeps its earlier questions, one for each company, so there is always one or the other.
//
// A tier is written out in words on every line that names a model, a provider or an enclave, as the daemon says it.
// Where it says none, the line says none: ur works no tier out.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The page's forms, among ur models's.
const urModelTiersUsage = "  ur models tiers [--json] [--network=<net>]\n" +
	"  ur models tiers accept [--network=<net>]\n" +
	"  ur models tiers (on | off) <tier> [--network=<net>]"

var (
	// The daemon has no page: it is older, or its policy is.
	errUrModelTiersNone = errors.New("the daemon has no page of the privacy tiers yet: ur disclosures lists what each company can see")
	// The person answered Not now at the page: nothing was accepted, and nothing is sent.
	errUrModelTiersNotNow = errors.New("not now: the page was not accepted, so nothing was sent")
	errUrModelTiersName   = errors.New("a tier is enterprise, light or not_private")
	errUrModelTiersLast   = errors.New("at least one tier stays on")
	errUrModelTiersTeam   = errors.New("this tier is off for your team, which only an Owner or Admin changes")
)

type urModelTiersPageParams struct {
	Network string `json:"network,omitempty"`
	Locale  string `json:"locale,omitempty"`
}

// The page on network in the terminal's locale; errUrModelTiersNone where the daemon has none to give, whole.
func urModelTiersPage(ctx context.Context, cli *urCli, network string) (*sidecar.ModelTiersPage, error) {
	page := &sidecar.ModelTiersPage{}
	params := &urModelTiersPageParams{Network: network, Locale: urDisclosureLocale(cli)}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelTiersPage, params, false, page); err != nil {
		if refused := (*sidecar.DaemonRpcError)(nil); !errors.As(err, &refused) || refused.Code == sidecar.DaemonRpcTimeout {
			// nothing was said of the page
			return nil, err
		}
		return nil, fmt.Errorf("%w (%w)", errUrModelTiersNone, err)
	}
	tiers := sidecar.ModelTiersAll()
	if page.Text == nil || page.Text.Id != sidecar.ComputeDisclosureIdModelTiers || page.Text.Version == 0 || page.Title == "" || page.Note == "" ||
		len(page.Tiers) != len(tiers) {
		return nil, errUrModelTiersNone
	}
	for i, tier := range page.Tiers {
		if tier == nil || tier.Tier != tiers[i] || tier.Text == "" {
			return nil, errUrModelTiersNone
		}
	}
	return page, nil
}

// A tier in words, empty where the daemon said none that this ur knows.
func urModelTierWords(tier sidecar.ModelTier) string {
	if !tier.Valid() {
		return ""
	}
	return tier.Words()
}

// Whether a tier may be used: the person has it on, and the network too.
func urModelTierOn(tier *sidecar.ModelTierState) bool {
	return tier.On && !tier.NetworkOff
}

// The tier that the page has a company in, by the id of its disclosure: the less private one of two. Empty where the page
// doesn't have it.
func urModelTierOfCompany(page *sidecar.ModelTiersPage, disclosureId string) sidecar.ModelTier {
	found := sidecar.ModelTier("")
	for _, tier := range page.Tiers {
		if slices.ContainsFunc(tier.Companies, func(company *sidecar.ModelTierCompany) bool {
			return company != nil && company.DisclosureId == disclosureId
		}) {
			// the page is in the order of the tiers, the most private first
			found = tier.Tier
		}
	}
	return found
}

// A company as the page lists it.
func urModelTierCompany(company *sidecar.ModelTierCompany) string {
	name := sidecar.HarnessSanitizeLine(company.Name)
	switch company.Kind {
	case "own_device":
		name = "Local models"
	case "own_cloud":
		name = "Your own " + name
	case "key":
		name = "Your own provider keys"
	case "plan":
		name = "Your " + name + " plan"
	case "harness":
		name = "Your connected " + name
	case "search":
		name = "Web search by " + name
	}
	if company.New {
		name += " (new)"
	}
	return name
}

// The page's lines: numbered where the person can answer with a tier's number.
func urModelTiersLines(page *sidecar.ModelTiersPage, isNumbered bool) []string {
	lines := []string{sidecar.HarnessSanitizeLine(page.Title), ""}
	for i, tier := range page.Tiers {
		state := "on"
		switch {
		case tier.NetworkOff && tier.NetworkOffBy != "":
			state = "off: " + sidecar.HarnessSanitizeLine(tier.NetworkOffBy) + " turned this off for your team"
		case tier.NetworkOff:
			state = "off: an admin turned this off for your team"
		case !tier.On:
			state = "off"
		}
		if tier.NetworkOff && 0 < tier.NetworkOffAtMs {
			state += " at " + time.UnixMilli(tier.NetworkOffAtMs).UTC().Format(time.RFC3339)
		}
		number := ""
		if isNumbered {
			number = fmt.Sprintf("%d  ", i+1)
		}
		lines = append(lines, fmt.Sprintf("%s%s  [%s]", number, urModelTierWords(tier.Tier), state), "    "+sidecar.HarnessSanitizeLine(tier.Text))
		companies, outside := []string{}, []string{}
		for _, company := range tier.Companies {
			if company == nil {
				continue
			}
			companies = append(companies, urModelTierCompany(company))
			if company.OffRule != "" {
				outside = append(outside, "    "+sidecar.HarnessSanitizeLine(company.Name)+
					" isn't available for your network, because we don't know who owns its machines. Your network's owner can allow it.")
			}
		}
		if 0 < len(companies) {
			lines = append(lines, "    "+strings.Join(companies, " · "))
		}
		lines = append(append(lines, outside...), "")
	}
	return append(lines, sidecar.HarnessSanitizeLine(page.Note))
}

// What stands under the page for a person who only reads it.
func urModelTiersStateLines(page *sidecar.ModelTiersPage) []string {
	lines := []string{""}
	switch {
	case page.Accepted && 0 < page.AcceptedMs:
		lines = append(lines, "accepted at "+time.UnixMilli(page.AcceptedMs).UTC().Format(time.RFC3339))
	case page.Accepted:
		lines = append(lines, "accepted")
	default:
		lines = append(lines, "not accepted yet, so nothing is sent off this device to a model: "+urModelTiersFix(page))
	}
	return append(lines, "ur models tiers on and off change a tier, and ur disclosures has each company's own text")
}

// How the page is accepted where it isn't.
func urModelTiersFix(page *sidecar.ModelTiersPage) string {
	if page.Text.Scope == sidecar.ComputeDisclosureScopeNetwork {
		return "an Owner or Admin accepts it for the network with ur disclosures ack " + sidecar.ComputeDisclosureIdModelTiers + " --network"
	}
	return "the person accepts it with ur models tiers accept at a terminal, or in the app"
}

// disclosure_required for the page, naming how it is accepted.
func urModelTiersRequired(page *sidecar.ModelTiersPage) error {
	return fmt.Errorf("%s: the page on who can read your work is not accepted yet; %s", sidecar.ComputeDisclosureCodeRequired, urModelTiersFix(page))
}

// Before a use that waits for the page: nil where it is accepted; else the page on /dev/tty and the person's answer
// there, nil once accepted, errUrModelTiersNotNow at Not now, and disclosure_required without a terminal.
// errUrModelTiersNone where there is no page, which leaves the caller its earlier question.
func urAcceptModelTiers(ctx context.Context, cli *urCli, network string) error {
	page, err := urModelTiersPage(ctx, cli, network)
	if err != nil {
		return err
	}
	if page.Accepted {
		return nil
	}
	if page.Text.Scope == sidecar.ComputeDisclosureScopeNetwork || !page.CanAccept {
		return urModelTiersRequired(page)
	}
	tty, err := cli.openTty()
	if err != nil {
		return urModelTiersRequired(page)
	}
	defer tty.Close()
	for {
		for _, line := range urModelTiersLines(page, true) {
			fmt.Fprintln(tty, line)
		}
		shown := &sidecar.DaemonComputeDisclosureShownParams{Network: network, Id: page.Text.Id, Version: page.Text.Version, Locale: page.Text.Locale, Revision: &page.Text.Revision}
		// the person has the page before them, which ends its marks of what is new; one not ended only shows again
		cli.callDaemon(ctx, sidecar.DaemonMethodComputeDisclosureOpenShown, shown, true, &sidecar.DaemonComputeDisclosureActReply{})
		fmt.Fprint(tty, "\ny to continue, 1, 2 or 3 to turn that tier on or off, or anything else for Not now: ")
		answer, err := tty.readLine()
		if err != nil {
			return err
		}
		switch answer = strings.ToLower(strings.TrimSpace(answer)); answer {
		case "y", "yes":
			reply := &sidecar.DaemonComputeDisclosureActReply{}
			if err := cli.callDaemon(ctx, sidecar.DaemonMethodComputeDisclosureAckShown, shown, true, reply); err != nil {
				return err
			}
			if reply.Refusal != sidecar.ComputeDisclosureCodeChanged {
				return urDisclosureActRefusal(page.Text.Id, reply, "")
			}
			fmt.Fprint(tty, "\nThis page changed. Please read it again.\n\n")
		case "1", "2", "3":
			tier := page.Tiers[int(answer[0]-'1')]
			if err := urSetModelTier(ctx, cli, network, page, tier.Tier, !tier.On); err != nil {
				fmt.Fprintf(tty, "\nnot changed: %s\n", sidecar.HarnessSanitizeLine(urErrorText(err)))
			}
			fmt.Fprintln(tty)
		default:
			return errUrModelTiersNotNow
		}
		if page, err = urModelTiersPage(ctx, cli, network); err != nil {
			return err
		}
	}
}

// Saves one switch of page, the others as the person has them: what the network turned off keeps their own choice under
// it.
func urSetModelTier(ctx context.Context, cli *urCli, network string, page *sidecar.ModelTiersPage, tier sidecar.ModelTier, on bool) error {
	tiers := []sidecar.ModelTier{}
	inUse := false
	for _, state := range page.Tiers {
		if state.Tier == tier {
			if state.NetworkOff && on {
				return errUrModelTiersTeam
			}
			state = &sidecar.ModelTierState{Tier: tier, On: on, NetworkOff: state.NetworkOff}
		}
		if state.On {
			tiers = append(tiers, state.Tier)
		}
		inUse = inUse || urModelTierOn(state)
	}
	if !inUse || len(tiers) == 0 {
		return errUrModelTiersLast
	}
	params := &sidecar.DaemonModelsSetParams{Network: network}
	params.Tiers = &tiers
	written := &sidecar.InferModelsSettings{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSet, params, true, written); err != nil {
		return err
	}
	if !slices.Equal(written.Tiers, tiers) {
		return errors.New("the daemon did not confirm the change")
	}
	return nil
}

// A tier as a person types it.
func urParseModelTier(name string) (sidecar.ModelTier, error) {
	tier := sidecar.ModelTier(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_"))
	if !tier.Valid() {
		return "", errUrModelTiersName
	}
	return tier, nil
}

// ur models tiers.
func runUrModelTiers(ctx context.Context, cli *urCli, network string, options docopt.Opts, jsonOut bool) error {
	isOn, isOff := urOptionBool(options, "on"), urOptionBool(options, "off")
	switch {
	case urOptionBool(options, "accept"):
		if err := urAcceptModelTiers(ctx, cli, network); err != nil {
			return err
		}
		cli.printf("accepted: who can read your work\n")
		return nil
	case isOn || isOff:
		tier, err := urParseModelTier(urOptionString(options, "<tier>"))
		if err != nil {
			return err
		}
		page, err := urModelTiersPage(ctx, cli, network)
		if err != nil {
			return err
		}
		state := page.Tiers[slices.Index(sidecar.ModelTiersAll(), tier)]
		if state.NetworkOff && isOn {
			return errUrModelTiersTeam
		}
		if state.On == isOn {
			cli.printf("%s is %s already\n", urModelTierWords(tier), urModelTierOnOff(isOn))
			return nil
		}
		question := fmt.Sprintf("%s\n    %s\nTurn it %s, on all your devices?", urModelTierWords(tier), sidecar.HarnessSanitizeLine(state.Text), urModelTierOnOff(isOn))
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := urSetModelTier(ctx, cli, network, page, tier, isOn); err != nil {
			return err
		}
		cli.printf("%s is %s\n", urModelTierWords(tier), urModelTierOnOff(isOn))
		return nil
	}
	page, err := urModelTiersPage(ctx, cli, network)
	if err != nil {
		return err
	}
	if jsonOut {
		encoded, err := json.Marshal(page)
		if err != nil {
			return err
		}
		cli.stdout.Write(sidecar.HarnessJsonTerminalSafe(append(encoded, '\n')))
		return nil
	}
	for _, line := range append(urModelTiersLines(page, false), urModelTiersStateLines(page)...) {
		cli.printf("%s\n", line)
	}
	return nil
}

func urModelTierOnOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// The line that stands for the models no list has, their tier being off; empty where none is.
func urModelTiersOffLine(off []sidecar.ModelTier) string {
	words := []string{}
	for _, tier := range off {
		if text := urModelTierWords(tier); text != "" {
			words = append(words, text)
		}
	}
	switch len(words) {
	case 0:
		return ""
	case 1:
		return "1 tier is off (" + words[0] + "), so its models are not listed: ur models tiers"
	}
	return fmt.Sprintf("%d tiers are off (%s), so their models are not listed: ur models tiers", len(words), strings.Join(words, ", "))
}
