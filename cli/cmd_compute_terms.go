// ur compute terms (DESIGN-COMPUTE §15.1, §21.9; BAL-M13-03): the compute terms from the terminal, over the daemon's
// compute.terms methods (the root's compute_daemon_terms.go), which this file registers with ur daemon:
//
//	ur compute terms [--json]   the compute terms' version, every clause the network accepted, by whom and when, and
//	                            the web search clause published now, whether the network accepted it, and whether
//	                            this person may
//	ur compute terms accept     the web search clause's whole text on /dev/tty, then the person's answer there; a yes
//	                            accepts that version through the Confirm method compute.terms.accept. The server takes
//	                            it only from an Owner or an Admin; the daemon refuses it to a caller with a harness
//	                            process among its ancestors, as compute.redeem; without a terminal nothing is asked or
//	                            accepted
//
// A refusal prints its code and its fix. The clause's text reaches the terminal line by line through
// HarnessSanitizeLine, so no byte of it acts on the terminal.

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

// What compute.terms.accept answers a caller under a harness.
var errUrComputeTermsUnderHarness = errors.New("the web search clause is accepted by a person, never under a harness process (§21.9)")

func init() {
	registerUrComputeSubcommand(&urComputeSubcommand{words: []string{"terms"}, usage: "  ur compute terms [--json] [--network=<net>]", run: runUrComputeTerms})
	registerUrComputeSubcommand(&urComputeSubcommand{words: []string{"terms", "accept"}, usage: "  ur compute terms accept [--network=<net>]", run: runUrComputeTermsAccept})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urComputeTermsMethods)
}

// The terms methods over target, the root's, guarded, where it hosts Sidecars; none for a target that hosts none.
func urComputeTermsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return urComputeTermsGuardMethods(sidecar.DaemonComputeTermsMethods(nil))
}

// methods with compute.terms.accept refused under a harness before its handler runs; the rest as they are.
func urComputeTermsGuardMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		if method.Name != sidecar.DaemonMethodComputeTermsAccept {
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urComputeUnderHarness(ctx, call) {
				return nil, errUrComputeTermsUnderHarness
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}

// What a person does about the terms routes' refusals, before ur compute's own table: role_required here asks for an
// Owner or an Admin, where the refund route's asks for an Owner or a Billing admin.
func urComputeTermsRefusalFix(code string) string {
	switch code {
	case sidecar.ComputeRefusalRoleRequired:
		return "an Owner or an Admin accepts the web search clause for the network (§21.9)"
	case sidecar.ComputeRefusalTermsChanged:
		return "the clause changed since it was shown: run ur compute terms accept again to read the new text"
	case sidecar.ComputeRefusalTermsUnpublished:
		return "no web search clause is published yet, so there is nothing to accept and no search runs"
	}
	return urComputeRefusalFix(code)
}

// err as the terms commands print it: a refusal's code with the terms' own fix.
func urComputeTermsError(err error) error {
	var refusal *urComputeRefusalError
	if !errors.As(err, &refusal) {
		return err
	}
	text := "refused: " + refusal.code
	if fix := urComputeTermsRefusalFix(refusal.code); fix != "" {
		text += ": " + fix
	}
	if 0 < refusal.retryAfterMs {
		text += fmt.Sprintf(" (ask again in %d ms)", refusal.retryAfterMs)
	}
	return errors.New(text)
}

// The terms, read through the daemon.
func urComputeTermsOf(ctx context.Context, cli *urCli, network string) (*sidecar.ComputeTerms, error) {
	terms := &sidecar.ComputeTerms{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTerms, &sidecar.DaemonComputeParams{Network: network}, false, terms); err != nil {
		return nil, urComputeTermsError(err)
	}
	return terms, nil
}

// Prints terms: the compute terms' version, each acceptance, and the web search clause's state.
func printUrComputeTerms(cli *urCli, terms *sidecar.ComputeTerms) {
	cli.printf("terms       version %d\n", terms.TermsVersion)
	for _, acceptance := range terms.Accepted {
		cli.printf("accepted    %s version %d, by member %s, %s\n", acceptance.Clause, acceptance.Version, acceptance.MemberId,
			acceptance.AcceptTime.UTC().Format(time.RFC3339))
	}
	switch clause := terms.WebSearchClause; {
	case clause == nil:
		cli.printf("web search  no clause published yet, so no search runs\n")
	case terms.SearchCurrent && terms.SearchOpen:
		cli.printf("web search  clause version %d accepted, and searches are open\n", clause.Version)
	case terms.SearchCurrent:
		cli.printf("web search  clause version %d accepted; searches aren't open now\n", clause.Version)
	case terms.SearchAccepted:
		cli.printf("web search  an earlier clause accepted; version %d is published, and no search runs before it is accepted: ur compute terms accept reads it\n", clause.Version)
	default:
		cli.printf("web search  clause version %d not accepted, so no search runs: ur compute terms accept reads it\n", clause.Version)
	}
	if terms.WebSearchClause != nil && !terms.SearchCurrent {
		if terms.MayAccept {
			cli.printf("accept      open to this person, an Owner or an Admin\n")
		} else {
			cli.printf("accept      not this person: %s\n", urComputeTermsRefusalFix(sidecar.ComputeRefusalRoleRequired))
		}
	}
}

// The compute terms and the web search clause's state.
func runUrComputeTerms(ctx context.Context, cli *urCli, options docopt.Opts) error {
	terms, err := urComputeTermsOf(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, terms)
	}
	printUrComputeTerms(cli, terms)
	return nil
}

// Accepts the web search clause: see the file header.
func runUrComputeTermsAccept(ctx context.Context, cli *urCli, options docopt.Opts) error {
	terms, now, err := acceptUrComputeTermsOnTty(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	if !now {
		cli.printf("the web search clause's version %d stands accepted for this network\n", terms.WebSearchClause.Version)
		return nil
	}
	if acceptance := terms.AcceptedClause(sidecar.ComputeTermsClauseWebSearch); acceptance != nil {
		cli.printf("accepted    web_search version %d, by member %s, %s\n", acceptance.Version, acceptance.MemberId,
			acceptance.AcceptTime.UTC().Format(time.RFC3339))
	}
	return nil
}

// The web search clause's whole text and the person's answer on /dev/tty, then the Confirm method for the version
// shown: network's terms as they then stand, and whether this accepted them, false where the clause published now stood
// accepted already. Prints nothing on stdout.
func acceptUrComputeTermsOnTty(ctx context.Context, cli *urCli, network string) (*sidecar.ComputeTerms, bool, error) {
	terms, err := urComputeTermsOf(ctx, cli, network)
	if err != nil {
		return nil, false, err
	}
	clause := terms.WebSearchClause
	if clause == nil {
		return nil, false, fmt.Errorf("nothing to accept: %s", urComputeTermsRefusalFix(sidecar.ComputeRefusalTermsUnpublished))
	}
	if terms.SearchCurrent {
		return terms, false, nil
	}
	if !terms.MayAccept {
		return nil, false, fmt.Errorf("not accepted: %s", urComputeTermsRefusalFix(sidecar.ComputeRefusalRoleRequired))
	}
	tty, err := cli.openTty()
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "The compute terms' web search clause, version %d:\n\n", clause.Version)
	for _, line := range strings.Split(strings.TrimRight(clause.Text, "\n"), "\n") {
		fmt.Fprintln(tty, sidecar.HarnessSanitizeLine(line))
	}
	fmt.Fprintf(tty, "\nAccept this clause for the network, so its searches run under it? [y/N] ")
	answer, err := tty.readLine()
	if err != nil {
		return nil, false, err
	}
	if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
		return nil, false, errors.New("not accepted: nothing was recorded")
	}
	accepted := &sidecar.ComputeTerms{}
	params := &sidecar.DaemonComputeTermsAcceptParams{Network: network, Version: clause.Version}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTermsAccept, params, true, accepted); err != nil {
		return nil, false, urComputeTermsError(err)
	}
	return accepted, true, nil
}
