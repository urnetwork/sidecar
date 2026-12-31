// ur tun's helper where a person sets ur up and looks after it (the owner, 2026-12-29: "`ur setup` can just preinstall
// the helper also"): the last row of ur install's checklist, which ur setup shows, its part of the one preview and the one
// question, a line of ur uninstall's, and ur doctor's check. ur tun helper (cmd_tun_helper.go) does the installing.
//
//	row    for a person at a terminal, where this system takes the helper and has none. Checked, but not where the
//	       URnetwork app is, which carries the network itself, nor for one who can't administer the computer
//	last   everything else is written first, then the system asks. Without its yes the rest stands, and nothing failed
//	never  by --all, --yes, --dry-run or --project, nor for an agent

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/tunhelper"
)

// The row's name, which no harness has.
const urInstallTunHelperRow = "ur-tun-helper"

const urInstallTunHelperLabel = "ur tun's helper · lets this computer join the network's private addresses, and carry its " +
	"traffic where that is turned on · "

// Whether the URnetwork app is on this computer, for a person whose home is home.
var urInstallTunHelperApp = func(cli *urCli, home string) bool {
	return slices.ContainsFunc(append(slices.Clone(cli.installSettings.appDirs), filepath.Join(home, "Applications")), func(dir string) bool {
		_, err := os.Stat(filepath.Join(dir, "URnetwork.app"))
		return err == nil
	})
}

// The helper as ur install offers it.
type urInstallTunHelper struct {
	// nil where there is no row
	place  urTunHelperPlace
	steps  []*urTunHelperStep
	picked bool
}

// Reads whether there is a row to show, before the checklist is.
func (self *urInstallTunHelper) find(ctx context.Context, cli *urCli) {
	if urTunHelperPlatform == nil {
		return
	}
	place, err := urTunHelperPlatform("")
	if err != nil || place.Installed() {
		return
	}
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return
	}
	place, err = prepareUrTunHelper(ctx, place)
	if err != nil {
		return
	}
	// an ur that came without its helper has none to offer
	if self.steps, err = place.InstallSteps(ctx); err == nil {
		self.place = place
	}
}

func (self *urInstallTunHelper) addRow(cli *urCli, home string, list *urInstallChecklist) {
	if self.place == nil {
		return
	}
	list.rows = append(list.rows, urHarnessChoice{
		binary: urInstallTunHelperRow, label: urInstallTunHelperLabel + urTunHelperSays.rowAsks, section: "This computer",
		checked: !urInstallTunHelperApp(cli, home) && self.place.Administers(),
	})
}

// Takes the row out of the names picked: the others are harnesses.
func (self *urInstallTunHelper) selections(names []string) []string {
	self.picked = slices.Contains(names, urInstallTunHelperRow)
	return slices.DeleteFunc(names, func(name string) bool { return name == urInstallTunHelperRow })
}

func (self *urInstallTunHelper) preview(ctx context.Context, cli *urCli) {
	if !self.picked {
		return
	}
	cli.printf("\n%s", urTunHelperSays.ask)
	if self.place.OwnBuild(ctx) {
		cli.printf("%s", urTunHelperAskOwnBuild)
	}
	cli.printf("It is installed last. %s then, and runs:\n", urTunHelperSays.asks)
	printUrTunHelperSteps(cli, self.steps)
}

// The one question, with the helper among what it is about. question is empty where nothing else is.
func (self *urInstallTunHelper) question(question string) string {
	const install = "nstall ur tun's helper?"
	if !self.picked {
		return question
	}
	if question == "" {
		return "I" + install
	}
	question = strings.TrimSuffix(question, "?")
	if at := strings.LastIndex(question, " and "); 0 <= at {
		question = question[:at] + ", " + question[at+len(" and "):]
	}
	return question + " and i" + install
}

// Installs it, after the one yes. That it isn't is no failure of ur install: ur tun asks again.
func (self *urInstallTunHelper) install(ctx context.Context, cli *urCli) {
	if !self.picked {
		return
	}
	if err := runUrTunHelperStepsAs(ctx, self.place, []string{"sudo"}, self.steps); err != nil {
		cli.printf("ur tun's helper: not installed; ur tun asks again\n")
		return
	}
	if _, err := self.place.Build(); err != nil {
		cli.printf("ur tun's helper: in place, and it doesn't answer. %s\n", self.place.Silent(err))
		return
	}
	cli.printf("ur tun's helper: installed. ur tun helper remove takes it away.%s\n", strings.TrimSuffix(urTunHelperSays.installed, "."))
}

// What ur uninstall says of a helper that stays, "" where there is none.
func urUninstallTunHelperNote() string {
	if urTunHelperPlatform != nil {
		if place, err := urTunHelperPlatform(""); err == nil && place.Installed() {
			return "ur tun's helper stays: ur tun helper remove takes it away\n"
		}
	}
	return ""
}

// ur doctor's check. It installs nothing, since that takes sudo (Q-INST-19).
func (self *urDoctor) tunHelper(ctx context.Context) []urDoctorFinding {
	place, err := urTunHelperPlatform("")
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("ur tun's helper: " + err.Error())}
	}
	if !place.Installed() {
		return []urDoctorFinding{urDoctorNote("ur tun's helper isn't installed. Run ur tun helper install.")}
	}
	if err := place.RootsAlone(); err != nil {
		return []urDoctorFinding{urDoctorFailure("ur tun's helper: " + err.Error() + ". Run ur tun helper remove.")}
	}
	build, err := place.Build()
	switch {
	case err != nil:
		return []urDoctorFinding{urDoctorFailure("ur tun's helper doesn't answer. " + place.Silent(err) + ".")}
	case build < tunhelper.Build:
		return []urDoctorFinding{urDoctorNote("ur tun's helper works, and this ur has a newer one. Run ur tun helper install.")}
	case !place.Fits(ctx):
		return []urDoctorFinding{urDoctorNote("ur tun's helper works, set up by another build of ur. Run ur tun helper install.")}
	}
	return []urDoctorFinding{{message: "ur tun's helper is installed: it opens the tunnel, all internet traffic with it where that is turned on"}}
}
