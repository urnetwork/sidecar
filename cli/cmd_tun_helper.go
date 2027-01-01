// ur tun helper (§17.11.1): the small root program that opens the tunnel for an ur that runs as the person. It is shown,
// installed and removed here, and ur tun offers it where the daemon has no right of its own. What is done is the
// platform's (tun_helper_install_darwin.go); how it is asked is this file's.
//
//	ur tun helper                                   what is installed, and whether it answers
//	ur tun helper install [--for=<account>] [--yes] [--dry-run]
//	ur tun helper remove  [--for=<account>] [--yes] [--dry-run]
//
// The one yes covers all the helper can do, all internet traffic of the computer among it, so the question says that
// (the owner, 2026-12-29: "No, one yes covers all"). Whether the tunnel carries it stays the network's egress mode and
// the person's own --default-egress and --route-local (tun_default.go), never an agent's.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar/tunhelper"
)

// The helper on this computer, for one account.
type urTunHelperPlace interface {
	Installed() bool
	// Whether what is installed is set up as this ur sets it up, for the same callers.
	Fits(ctx context.Context) bool
	// Whether URnetwork didn't sign this ur: the helper then has to answer any program of the account.
	OwnBuild(ctx context.Context) bool
	// Nil where only root can change what is installed, and else what others can.
	RootsAlone() error
	// Whether the account asking may administer this computer.
	Administers() bool
	// The number of the helper that answers.
	Build() (int, error)
	// Why one that is installed does not answer, as the person reads it.
	Silent(err error) string
	InstallSteps(ctx context.Context) ([]*urTunHelperStep, error)
	RemoveSteps(ctx context.Context) ([]*urTunHelperStep, error)
	// Runs a step. silent has sudo fail where it would ask.
	Run(ctx context.Context, silent bool, step *urTunHelperStep) error
}

// One step: a system command, run as root with input, or a check of ur's own.
type urTunHelperStep struct {
	// sudo's full path, but where ur is root, and the command's (system_tools.go)
	argv  []string
	input []byte
	// what a command of ours does, where its name doesn't say it
	does  []string
	own   string
	check func(ctx context.Context) error
}

// The platform's helper for account, the caller's own where it is empty. Nil where this system has none yet.
var urTunHelperPlatform func(account string) (urTunHelperPlace, error)

// What a daemon with no right and no helper says, wherever a platform has one, so that ur tun knows when to offer it.
const urTunHelperRefusal = "ur tun helper install puts it in place"

// What the person reads of the helper, where the systems differ. macOS' and Linux' here; Windows has its own
// (tun_helper_install_windows.go).
type urTunHelperWords struct {
	// Before the one question.
	ask string
	// How the system asks for the right, "sudo asks for your password", and the row of ur install's checklist has it.
	asks    string
	rowAsks string
	// What stands before a command shown by --dry-run that doesn't say itself that it runs as root.
	runs string
	// Behind the news that it is installed.
	installed string
}

var urTunHelperSays = urTunHelperWords{
	ask: "ur tun needs a small helper that runs as root, since only root may open a tunnel on this system. " +
		"It opens ur's tunnel and sets its addresses, routes and names, nothing else. Where your network or you turn that on, " +
		"the tunnel carries all internet traffic of this computer, other accounts' too.\n",
	asks:      "sudo asks for your password",
	rowAsks:   "asks for your password",
	installed: " The system may say that a background item was added: that is this helper.",
}

// What one who built ur reads after it.
const urTunHelperAskOwnBuild = "URnetwork didn't sign this ur, so the helper will answer any program of your account, not ur alone.\n"

var (
	errUrTunHelperNone    = errors.New("ur tun has no helper on this system yet: ur tun says what it needs here")
	errUrTunHelperHarness = errors.New("ur tun's helper is the person's alone to install or remove: run this yourself at a terminal")
	errUrTunHelperNoTty   = errors.New("there is no terminal to ask at, so nothing changed. At a terminal on this computer, run: ur tun helper install")
)

func runUrTunHelper(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urTunHelperPlatform == nil {
		return errUrTunHelperNone
	}
	account, _ := options.String("--for")
	place, err := urTunHelperPlatform(account)
	if err != nil {
		return err
	}
	yes, dryRun := urOptionBool(options, "--yes"), urOptionBool(options, "--dry-run")
	switch {
	case options["install"] == true:
		_, err := installUrTunHelper(ctx, cli, place, account, yes, dryRun)
		return err
	case options["remove"] == true:
		return removeUrTunHelper(ctx, cli, place, yes, dryRun)
	}
	build, err := place.Build()
	switch {
	case !place.Installed():
		cli.printf("ur tun's helper isn't installed: ur tun helper install\n")
	case err != nil:
		cli.printf("ur tun's helper is installed and doesn't answer. %s\n", place.Silent(err))
	case build < tunhelper.Build:
		cli.printf("ur tun's helper is installed and works. This ur has a newer one: ur tun helper install\n")
	case !place.Fits(ctx):
		cli.printf("ur tun's helper is installed and works, set up by another build of ur. For this one: ur tun helper install\n")
	default:
		cli.printf("ur tun's helper is installed and works\n")
	}
	return nil
}

// Platforms with a signature policy decide it once for the whole plan, including the prompt.
func prepareUrTunHelper(ctx context.Context, place urTunHelperPlace) (urTunHelperPlace, error) {
	if planner, ok := place.(interface {
		prepareInstall(context.Context) (urTunHelperPlace, error)
	}); ok {
		return planner.prepareInstall(ctx)
	}
	return place, nil
}

// Installs the helper after the person's yes, and answers whether it is there now.
func installUrTunHelper(ctx context.Context, cli *urCli, place urTunHelperPlace, account string, yes bool, dryRun bool) (bool, error) {
	place, err := prepareUrTunHelper(ctx, place)
	if err != nil {
		return false, err
	}
	if place.Installed() && place.Fits(ctx) {
		if build, err := place.Build(); err == nil && tunhelper.Build <= build {
			cli.printf("ur tun's helper is installed already, and works\n")
			return true, nil
		}
	}
	steps, err := place.InstallSteps(ctx)
	if err != nil {
		return false, err
	}
	if dryRun {
		printUrTunHelperSteps(cli, steps)
		return false, nil
	}
	if !place.Administers() {
		name := account
		if name == "" {
			name = "<your account>"
		}
		return false, fmt.Errorf("this account can't administer this computer. Somebody who can may run, in their own account: "+
			"ur tun helper install --for=%s", name)
	}
	question := urTunHelperSays.ask
	if place.OwnBuild(ctx) {
		question += urTunHelperAskOwnBuild
	}
	asked, err := runUrTunHelperSteps(ctx, cli, place, steps, question+"Install it? "+urTunHelperSays.asks+" next.", yes)
	if err != nil {
		return false, fmt.Errorf("the helper wasn't installed: %w", err)
	}
	if !asked {
		cli.printf("Not installed. ur bridge reaches the network without a tunnel.\n")
		return false, nil
	}
	if err := checkUrTunHelperInstall(ctx, place); err != nil {
		if account != "" {
			return false, fmt.Errorf("the files are in place for %s but the helper could not be verified. Run ur tun helper as that account. %w", account, err)
		}
		return false, err
	}
	cli.printf("The helper is installed. ur tun helper remove takes it away.%s\n", urTunHelperSays.installed)
	return true, nil
}

// A stale service can answer even when installing a new program succeeded.
func checkUrTunHelperInstall(ctx context.Context, place urTunHelperPlace) error {
	if !place.Fits(ctx) {
		return errors.New("the active tunnel helper configuration differs from this installation")
	}
	build, err := place.Build()
	if err != nil {
		return fmt.Errorf("the helper is in place and doesn't answer. %s", place.Silent(err))
	}
	if build < tunhelper.Build {
		return fmt.Errorf("tunnel helper build %d is still running. This ur needs build %d or later", build, tunhelper.Build)
	}
	return nil
}

func removeUrTunHelper(ctx context.Context, cli *urCli, place urTunHelperPlace, yes bool, dryRun bool) error {
	if !place.Installed() {
		cli.printf("ur tun's helper isn't installed\n")
		return nil
	}
	steps, err := place.RemoveSteps(ctx)
	if err != nil {
		return err
	}
	if dryRun {
		printUrTunHelperSteps(cli, steps)
		return nil
	}
	asked, err := runUrTunHelperSteps(ctx, cli, place, steps, "Remove ur tun's helper? A tunnel that is up ends. "+urTunHelperSays.asks+" next.", yes)
	if err != nil {
		return fmt.Errorf("the helper wasn't removed: %w", err)
	}
	if asked {
		cli.printf("The helper is removed\n")
	} else {
		cli.printf("nothing changed\n")
	}
	return nil
}

// Asks question and then runs steps, the ones --dry-run shows, stopping at the first that fails. With no terminal, yes
// goes on only where sudo needs no password. Answers whether the person said yes.
func runUrTunHelperSteps(ctx context.Context, cli *urCli, place urTunHelperPlace, steps []*urTunHelperStep, question string, yes bool) (bool, error) {
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return false, errUrTunHelperHarness
	}
	tty, ttyErr := cli.openTty()
	if ttyErr != nil {
		if !yes {
			return false, errUrTunHelperNoTty
		}
	} else {
		tty.Close()
		if !yes {
			if confirmed, err := confirmOnTty(cli, question); err != nil || !confirmed {
				return false, err
			}
		}
	}
	if err := runUrTunHelperStepsAs(ctx, place, ttyErr != nil, steps); err != nil {
		return false, err
	}
	return true, nil
}

func runUrTunHelperStepsAs(ctx context.Context, place urTunHelperPlace, silent bool, steps []*urTunHelperStep) error {
	for _, step := range steps {
		if err := place.Run(ctx, silent, step); err != nil {
			return err
		}
	}
	return nil
}

// Gives each command its full path, and sudo's before it, but where ur is root and needs none: a server may have none.
func urTunHelperFullSteps(tools *urSystemTools, steps []*urTunHelperStep) ([]*urTunHelperStep, error) {
	for _, step := range steps {
		if step.check != nil {
			continue
		}
		if err := tools.full(step.argv); err != nil {
			return nil, err
		}
		if os.Geteuid() != 0 {
			sudo := []string{"sudo"}
			if err := tools.full(sudo); err != nil {
				return nil, err
			}
			step.argv = append(sudo, step.argv...)
		}
	}
	return steps, nil
}

// A step's command as it runs.
func urTunHelperArgv(silent bool, step *urTunHelperStep) []string {
	if silent && filepath.Base(step.argv[0]) == "sudo" {
		return slices.Insert(slices.Clone(step.argv), 1, "-n")
	}
	return step.argv
}

func printUrTunHelperSteps(cli *urCli, steps []*urTunHelperStep) {
	for _, step := range steps {
		switch {
		case step.check != nil:
			cli.printf("ur %s\n", step.own)
		case 0 < len(step.input):
			cli.printf("%s%s   (%d bytes from ur)\n", urTunHelperSays.runs, urUpdateQuote(step.argv), len(step.input))
		default:
			cli.printf("%s%s\n", urTunHelperSays.runs, urUpdateQuote(step.argv))
		}
		for _, does := range step.does {
			cli.printf("  it %s\n", does)
		}
	}
}

// Offers the helper where the daemon refused the tunnel for want of a right, and answers whether to ask it again.
func offerUrTunHelper(ctx context.Context, cli *urCli, refusal error) (bool, error) {
	if urTunHelperPlatform == nil || !strings.Contains(refusal.Error(), urTunHelperRefusal) {
		return false, refusal
	}
	place, err := urTunHelperPlatform("")
	if err != nil {
		return false, refusal
	}
	installed, err := installUrTunHelper(ctx, cli, place, "", false, false)
	if err != nil {
		return false, err
	}
	if !installed {
		return false, &urExitError{code: urExitFailed, err: errors.New("ur tun stays down")}
	}
	return true, nil
}
