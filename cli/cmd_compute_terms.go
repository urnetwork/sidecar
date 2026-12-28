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
// On Community, and on a Pro network whose log is on its own devices, api cannot tell the device for its owner's: it reads
// the terms to each of them, and takes the acceptance with the owner's own sign-in, allowed for that one command in the
// browser, or with --device on another one (cmd_compute_sign_in.go), once the question on /dev/tty was answered yes. A
// device that api refuses the terms too, as a tagged one, reads them with such a sign-in first.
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
var errUrComputeTermsUnderHarness = errors.New("only a person accepts the terms of web search, not a program that an agent started")

func init() {
	registerUrComputeSubcommand(&urComputeSubcommand{words: []string{"terms"}, usage: "  ur compute terms [--json] [--device] [--network=<net>]", run: runUrComputeTerms})
	registerUrComputeSubcommand(&urComputeSubcommand{words: []string{"terms", "accept"}, usage: "  ur compute terms accept [--device] [--network=<net>]", run: runUrComputeTermsAccept})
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
		return "an Owner or an Admin accepts the terms of web search for the network"
	case sidecar.ComputeRefusalTermsChanged:
		return "the clause changed since it was shown: run ur compute terms accept again to read the new text"
	case sidecar.ComputeRefusalTermsUnpublished:
		return "no web search clause is published yet, so there is nothing to accept and no search runs"
	}
	return urComputeRefusalFix(code)
}

// err as the terms commands print it: a refusal's code with the terms' own fix. A refusal that comes with more beside it
// stays as it is.
func urComputeTermsError(err error) error {
	refusal, ok := err.(*urComputeRefusalError)
	if !ok {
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

// No terminal of this person's accepts the terms.
var errUrComputeTermsRole = errors.New("not accepted: " + urComputeTermsRefusalFix(sidecar.ComputeRefusalRoleRequired))

// The terms as this terminal's person has them.
type urComputeTermsRead struct {
	terms *sidecar.ComputeTerms
	// The network whose acceptance takes the person's own sign-in; nil where the device's word does.
	signInNetworkId *sidecar.Id
	// Whether the person may accept, as far as is known before they sign in.
	mayAccept bool
}

// The terms, read through the daemon, or with the person's own sign-in where api refuses the device them.
func urComputeTermsOf(ctx context.Context, cli *urCli, options docopt.Opts) (*urComputeTermsRead, error) {
	terms := &sidecar.ComputeTerms{}
	params := &sidecar.DaemonComputeParams{Network: urOptionString(options, "--network")}
	refused := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTerms, params, false, terms)
	if refused == nil {
		read := &urComputeTermsRead{terms: terms, mayAccept: terms.MayAccept}
		if terms.MayAccept || terms.WebSearchClause == nil || terms.SearchCurrent {
			return read, nil
		}
		// the device may not: on a network that keeps its own storage since api knows nobody by it, where its person may
		role := &urComputeRefusalError{code: sidecar.ComputeRefusalRoleRequired}
		networkId, err := urComputeSignInNetwork(ctx, cli, options, role)
		if err != nil && err != error(role) {
			return nil, urComputeTermsError(err)
		}
		read.signInNetworkId, read.mayAccept = networkId, networkId != nil
		return read, nil
	}
	networkId, err := urComputeSignInNetwork(ctx, cli, options, refused)
	if err != nil {
		return nil, urComputeTermsError(err)
	}
	command, err := sidecar.ComputeTermsCommand(*networkId)
	if err != nil {
		return nil, err
	}
	body, err := urComputeReadSignedIn(ctx, cli, options, *networkId, command)
	if err != nil {
		return nil, err
	}
	if terms, err = sidecar.ReadComputeTerms(body); err != nil {
		return nil, err
	}
	return &urComputeTermsRead{terms: terms, signInNetworkId: networkId, mayAccept: terms.MayAccept}, nil
}

// Prints terms: the compute terms' version, each acceptance, and the web search clause's state.
func printUrComputeTerms(cli *urCli, read *urComputeTermsRead) {
	terms := read.terms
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
		switch {
		case terms.MayAccept:
			cli.printf("accept      open to this person, an Owner or an Admin\n")
		case read.mayAccept:
			cli.printf("accept      open to this network's owner, with their own sign-in\n")
		default:
			cli.printf("accept      not this person: %s\n", urComputeTermsRefusalFix(sidecar.ComputeRefusalRoleRequired))
		}
	}
}

// The compute terms and the web search clause's state.
func runUrComputeTerms(ctx context.Context, cli *urCli, options docopt.Opts) error {
	read, err := urComputeTermsOf(ctx, cli, options)
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, read.terms)
	}
	printUrComputeTerms(cli, read)
	return nil
}

// Accepts the web search clause: see the file header.
func runUrComputeTermsAccept(ctx context.Context, cli *urCli, options docopt.Opts) error {
	terms, now, err := acceptUrComputeTermsOnTty(ctx, cli, options)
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
// shown: the network's terms as they then stand, and whether this accepted them, false where the clause published now stood
// accepted already. Prints nothing on stdout.
func acceptUrComputeTermsOnTty(ctx context.Context, cli *urCli, options docopt.Opts) (*sidecar.ComputeTerms, bool, error) {
	read, err := urComputeTermsOf(ctx, cli, options)
	if err != nil {
		return nil, false, err
	}
	terms := read.terms
	clause := terms.WebSearchClause
	if clause == nil {
		return nil, false, fmt.Errorf("nothing to accept: %s", urComputeTermsRefusalFix(sidecar.ComputeRefusalTermsUnpublished))
	}
	if terms.SearchCurrent {
		return terms, false, nil
	}
	if !read.mayAccept {
		return nil, false, errUrComputeTermsRole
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
	if read.signInNetworkId == nil {
		params := &sidecar.DaemonComputeTermsAcceptParams{Network: urOptionString(options, "--network"), Version: clause.Version}
		err = callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTermsAccept, params, true, accepted)
	} else {
		accepted, err = urComputeAcceptTermsSignedIn(ctx, cli, options, *read.signInNetworkId, clause.Version)
	}
	if err != nil {
		return nil, false, urComputeTermsError(err)
	}
	return accepted, true, nil
}

// The web search clause accepted at version for networkId with the person's own sign-in, and the terms after it.
func urComputeAcceptTermsSignedIn(ctx context.Context, cli *urCli, options docopt.Opts, networkId sidecar.Id, version int64) (*sidecar.ComputeTerms, error) {
	command, err := sidecar.ComputeAcceptTermsCommand(networkId, version)
	if err != nil {
		return nil, err
	}
	body, err := urComputeActSignedIn(ctx, cli, options, networkId, command, nil)
	if err != nil {
		return nil, err
	}
	return sidecar.ReadComputeAcceptedTerms(body, version)
}
