// ur web-search (DESIGN-COMPUTE §15.1, §21.6, §21.7, §21.9; R-SRCH-1, R-SRCH-6, R-SRCH-9, D-SRCH-1, D-SRCH-8, I-9;
// SRCH-M13-11): one web search with Brave or Parallel, paid from the compute balance, through the daemon's web_search method
// (the root's websearch_daemon.go, registered here), on the call's network:
//
//	ur web-search <query>... [--engine=<engine>] [--objective=<text>] [--mode=<mode>] [--json] [--network=<network>]
//
// §15.1 and §21.6 write it `ur search "<query>"…`, which DESIGN §16.10's index search already is (cmd_search.go, owner
// decision 166): a web search is charged and leaves the device while the index search is free and stays in the
// network, so they share neither a verb nor a file, and the web search is `ur web-search` (compute-plan-ur-search-
// collision, QD-1382). The MCP tool keeps its name, web_search. --network names the network as ur search's does.
//
//	engine      brave or parallel asks that one alone; without it the person's own choice counts (ur models set
//	            --search-engine), and without one Brave, then Parallel where Brave can't take the search. --engine
//	            never goes past the network's rule or a choice of one engine. The objective and the mode are
//	            Parallel's: Brave reads the queries alone
//	page        where the policy has the page of the privacy tiers, a first search shows that page instead and takes its
//	            one yes, which is for every model and provider (cmd_models_tiers.go); Brave's search is
//	            of the tier Privacy light and Parallel's Not private, and an engine whose tier is off gets nothing
//	disclosure  before that page, at a terminal no run binds, a first search shows its engine's whole text, search:brave or search:parallel, on /dev/tty and takes the
//	            person's acknowledgment by CTRUST's flow (urAskDisclosureOnTty), then asks again; without a terminal
//	            it answers disclosure_required naming `ur disclosures ack` and that id; with a harness process
//	            among its ancestors the daemon never asks, so nothing is shown, and its refusal names ur disclosures
//	terms       at a terminal no run binds, a search of a network that hasn't accepted the terms published now shows
//	            them to an Owner or an Admin as ur compute terms accept does, and goes only once they said yes; for
//	            anybody else, without a terminal or under a harness it answers terms_required, naming who accepts them
//	personal    at a terminal no run binds, a search holding an email address or a phone number shows the search on
//	            /dev/tty and leaves only on yes, sent confirmed, which the daemon honors only from a caller no harness
//	            runs; otherwise it is refused
//	taint       the daemon taints each run whose harness process is ur's ancestor before the results return, a
//	            terminal outside every harness tainting none, as the index search's ur search does
//	charge      to the session's agent where a harness runs ur, else to the device, naming no agent
//	output      which engine answered and which were passed over and why, then the whitelist the model reads, or with --json the details: the UI's whitelist of the results, with the
//	            engine, the price, the transaction as text and the disclosure's line; the daemon makes the exact bytes, whose hash
//	            the record's served set holds where a harness runs ur, and ur prints them as they are
//
// A query is never logged (I-13).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur web-search's form.
const urWebSearchUsage = "  ur web-search <query>... [--engine=<engine>] [--objective=<text>] [--mode=<mode>] [--json] [--network=<network>]"

var (
	// The person answered other than yes to the search's personal data: nothing was sent.
	errUrWebSearchPersonalDeclined = errors.New(sidecar.WebSearchCodeQueryRefused + ": not sent: the search holds personal data and was not confirmed")
	// The daemon asked again what the person had answered.
	errUrWebSearchAskedAgain = errors.New("the daemon asked again what was answered: nothing was sent")
)

// Registers ur web-search and the daemon's web_search method.
func init() {
	registerUrCommand(&urCommand{
		name:    "web-search",
		usage:   urWebSearchUsage,
		summary: "search the web with Brave or Parallel, paid from the compute balance",
		run:     runUrWebSearch,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urWebSearchMethods)
}

// The daemon's web_search method, on a target that hosts Sidecars.
func urWebSearchMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonWebSearchMethods(nil)
}

// ur web-search: the search, each ask the daemon answers with put to the person on /dev/tty once, then the output.
func runUrWebSearch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	params := &sidecar.DaemonWebSearchParams{
		Network:   network,
		Objective: urOptionString(options, "--objective"),
		Queries:   urOptionStrings(options, "<query>"),
		Mode:      urOptionString(options, "--mode"),
		Engine:    urOptionString(options, "--engine"),
	}
	if urOptionBool(options, "--json") {
		params.Format = sidecar.DaemonWebSearchFormatJson
	}
	confirmed := false
	answered := map[string]bool{}
	for {
		reply := &sidecar.DaemonWebSearchReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodWebSearch, params, confirmed, reply); err != nil {
			return err
		}
		if reply.Ask == nil {
			cli.printf("%s", reply.Output)
			return nil
		}
		if answered[reply.Ask.Code] {
			return errUrWebSearchAskedAgain
		}
		answered[reply.Ask.Code] = true
		switch reply.Ask.Code {
		case sidecar.DaemonWebSearchAskDisclosure:
			if err := urAskDisclosureOnTty(ctx, cli, network, reply.Ask.DisclosureId); err != nil {
				return err
			}
		case sidecar.DaemonWebSearchAskTerms:
			if _, _, err := acceptUrComputeTermsOnTty(ctx, cli, docopt.Opts{"--network": network}); errors.Is(err, errUrNoTty) || errors.Is(err, errUrComputeTermsRole) {
				return fmt.Errorf("%s: this network hasn't accepted version %d of the terms for web search; an Owner or an Admin reads and "+
					"accepts it in the app's compute settings or at a terminal with ur compute terms accept; nothing was sent",
					sidecar.WebSearchCodeTermsRequired, reply.Ask.TermsVersion)
			} else if err != nil {
				return err
			}
		case sidecar.DaemonWebSearchAskPersonalData:
			if err := urWebSearchConfirmPersonal(cli, params, reply.Ask.Kinds, reply.Ask.Engines); err != nil {
				return err
			}
			params.PersonalConfirmed, confirmed = true, true
		default:
			return fmt.Errorf("the daemon asked %q, which this ur does not answer: nothing was sent", sidecar.HarnessSanitizeLine(reply.Ask.Code))
		}
	}
}

// The search, what it holds and the question on /dev/tty: nil on yes, errUrWebSearchPersonalDeclined on anything else,
// and query_refused naming the reason without a terminal.
func urWebSearchConfirmPersonal(cli *urCli, params *sidecar.DaemonWebSearchParams, kinds []string, engines []string) error {
	reader := "the search engine"
	if 0 < len(engines) {
		reader = sidecar.HarnessSanitizeLine(strings.Join(engines, " or "))
	}
	held := "personal data"
	if 0 < len(kinds) {
		cleaned := []string{}
		for _, kind := range kinds {
			cleaned = append(cleaned, sidecar.HarnessSanitizeLine(kind))
		}
		held = strings.Join(cleaned, " and ")
	}
	shown := []string{}
	if params.Objective != "" {
		shown = append(shown, sidecar.HarnessSanitizeLine(params.Objective))
	}
	for _, query := range params.Queries {
		shown = append(shown, sidecar.HarnessSanitizeLine(query))
	}
	question := fmt.Sprintf("This web search holds %s, and leaves for %s in plaintext:\n  %s\nSend it?", held, reader, strings.Join(shown, "\n  "))
	ok, err := confirmOnTty(cli, question)
	if errors.Is(err, errUrNoTty) {
		return fmt.Errorf("%s: the search holds %s, which only a person at a terminal can confirm; nothing was sent", sidecar.WebSearchCodeQueryRefused, held)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errUrWebSearchPersonalDeclined
	}
	return nil
}
