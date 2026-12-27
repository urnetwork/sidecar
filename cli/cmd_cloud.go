// ur cloud: the servers sidecar runs in the person's own cloud (DESIGN-COMPUTE §11.3), those among them whose only record
// a removed device wrote:
//
//	ur cloud                  your servers, those that were never finished, and the ones nobody has checked since their
//	                          device was removed
//	ur cloud new              makes one (cmd_cloud_new.go), and resume goes on with one that was cut off
//	ur cloud start <stack>    starts, stops or resizes one
//	ur cloud delete <stack>   asks the cloud what the server is, signing in where that is needed, shows its answer on
//	                          /dev/tty and deletes the server and its disk on a yes there. --cloud names another cloud
//	                          to look in than a removed device's record does. Of a server that was never finished it
//	                          deletes what was made, by its names
//	ur cloud forget <stack>   takes a server nobody has checked off the list. It touches no cloud
//
// The yes is never read from stdin, argv or MCP. What is shown before it is the cloud's word, not the record's, and the
// daemon deletes only the server it was shown.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "cloud",
		usage: strings.Join([]string{
			"  ur cloud [--json] [--network=<net>]",
			"  ur cloud new [--cloud=<cloud>] [--kind=<kind>] [--region=<region>] [--size=<shape>] [--disk=<gib>] [--services=<services>] [--store] [--network=<net>]",
			"  ur cloud resume <stack> [--network=<net>]",
			"  ur cloud start <stack> [--network=<net>]",
			"  ur cloud stop <stack> [--network=<net>]",
			"  ur cloud resize <stack> [--size=<shape>] [--disk=<gib>] [--network=<net>]",
			"  ur cloud delete <stack> [--cloud=<cloud>] [--network=<net>]",
			"  ur cloud forget <stack> [--network=<net>]",
		}, "\n"),
		summary: "make a server in your own cloud, list, start, stop, resize or delete yours, or take one off the list",
		run:     runUrCloud,
	})
}

// How long a cloud may take over a delete, and how much of a sign-in's life is left out of waiting for it.
const (
	urCloudDeleteTimeout  = 15 * time.Minute
	urCloudSignInLeftOver = 5 * time.Second
)

// Opens the sign-in's page; ur prints it either way.
var urCloudOpenBrowser = openUrcliBrowser

// The clouds' names for the person.
var urCloudNames = map[string]string{sidecar.CloudGcp: "Google Cloud", sidecar.CloudAws: "AWS"}

func urCloudName(cloud string) string {
	if name := urCloudNames[cloud]; name != "" {
		return name
	}
	return sidecar.HarnessSanitizeLine(cloud)
}

func runUrCloud(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "new") {
		return (&urCloudAct{cli: cli, network: network}).make(ctx, options)
	}
	statuses := []*sidecar.CloudStackStatus{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodCloudStacks, &sidecar.DaemonCloudStackParams{Network: network}, false, &statuses); err != nil {
		return err
	}
	statuses = slices.DeleteFunc(statuses, func(status *sidecar.CloudStackStatus) bool { return status == nil })
	named := urOptionString(options, "<stack>")
	if named == "" {
		if urOptionBool(options, "--json") {
			return json.NewEncoder(cli.stdout).Encode(statuses)
		}
		if len(statuses) == 0 {
			cli.printf("No server of yours in a cloud.\n")
		}
		for _, status := range statuses {
			cli.printf("%s\n", strings.Join(urCloudLines(status), "\n"))
		}
		return nil
	}
	stackId, err := sidecar.ParseId(named)
	if err != nil {
		return fmt.Errorf("a server is named by its id, as ur cloud lists it: %w", err)
	}
	index := slices.IndexFunc(statuses, func(status *sidecar.CloudStackStatus) bool { return status.StackId == stackId })
	if index < 0 {
		return errors.New("ur cloud lists no such server")
	}
	act := &urCloudAct{cli: cli, network: network, status: statuses[index], cloud: urOptionString(options, "--cloud")}
	if urOptionBool(options, "forget") {
		return act.forget(ctx)
	}
	if urOptionBool(options, "delete") {
		return act.delete(ctx)
	}
	if err := act.show(""); err != nil {
		return err
	}
	if urOptionBool(options, "resume") {
		return act.follow(ctx, stackId, &sidecar.CloudCreateParams{StackId: &stackId})
	}
	return act.run(ctx, options)
}

// A server's row, and for one nobody has checked what the person can do.
func urCloudLines(status *sidecar.CloudStackStatus) []string {
	line := status.StackId.String()
	record := status.Record
	if record == nil && status.Claim != nil {
		record = status.Claim.Record
	}
	if record != nil {
		line = strings.Join([]string{line, urCloudName(record.Cloud), sidecar.HarnessSanitizeLine(record.Region), sidecar.HarnessSanitizeLine(record.Kind)}, "  ")
	}
	if claim := status.Claim; claim != nil {
		lines := []string{line + "  not checked", "    " + urCloudClaimText(claim)}
		if claim.ConsoleUrl != "" {
			lines = append(lines, "    Look at it and delete it in the "+urCloudName(record.Cloud)+" console: "+sidecar.HarnessSanitizeLine(claim.ConsoleUrl))
		} else {
			lines = append(lines, "    See what the cloud says of it, and delete it: ur cloud delete "+status.StackId.String())
		}
		return append(lines, "    Take it off this list: ur cloud forget "+status.StackId.String())
	}
	switch {
	case status.Unfinished:
		lines := append([]string{line + "  not finished", "    " + sidecar.HarnessSanitizeLine(status.Message)}, urCloudLeftLines(status.Left)...)
		if record != nil && record.Kind == sidecar.CloudKindIndexer {
			// an enclave's making ends with the process that checked it
			lines = append(lines, "    Go on with it: ur cloud resume "+status.StackId.String())
		}
		return append(lines, "    Delete it: ur cloud delete "+status.StackId.String())
	case status.Emptied:
		return []string{line + "  its server and disk are deleted and cost nothing any more", "    Delete the rest: ur cloud delete " + status.StackId.String()}
	case status.Deleted:
		return []string{line + "  deleted"}
	case status.Code != "":
		lines := []string{line + "  " + sidecar.HarnessSanitizeLine(status.Message)}
		if left := status.Left; left != nil {
			lines = append(append(lines, urCloudLeftLines(left)...), "    Delete it: ur cloud delete "+status.StackId.String())
		}
		return lines
	case status.Vm != nil && record != nil && record.Step != "" && record.Step != sidecar.CloudStepDesignate && !status.Running && status.Pending == "":
		return []string{line + "  " + sidecar.HarnessSanitizeLine(status.Vm.State) + ", not finished", "    Go on with it: ur cloud resume " + status.StackId.String(), "    Delete it: ur cloud delete " + status.StackId.String()}
	case status.Vm != nil:
		return []string{line + "  " + sidecar.HarnessSanitizeLine(status.Vm.State)}
	}
	return []string{line}
}

// Where in the person's cloud what is left stands, none for nil: a refusal's own words never name the project or account.
func urCloudLeftLines(left *sidecar.CloudStackLeft) []string {
	if left == nil {
		return nil
	}
	place := []string{urCloudName(left.Cloud)}
	for _, part := range []string{left.Account, left.Region} {
		if part != "" {
			place = append(place, sidecar.HarnessSanitizeLine(part))
		}
	}
	names := slices.DeleteFunc([]string{left.Stack, left.Vm, left.Disk}, func(name string) bool { return name == "" })
	return []string{"    Left in " + strings.Join(place, ", ") + ": " + sidecar.HarnessSanitizeLine(strings.Join(names, " "))}
}

// Where a claimed server comes from, in one sentence.
func urCloudClaimText(claim *sidecar.CloudStackClaim) string {
	text := "Set up on " + claim.SidecarId.String() + ", which was removed. Nobody has checked it since, and it may still run and cost money."
	if claim.Removed {
		text = "Set up on " + claim.SidecarId.String() + ", which was removed, and taken off the list there. Nobody has checked it since, and it may still run and cost money."
	}
	return text
}

// One act of the person on one server.
type urCloudAct struct {
	cli     *urCli
	network string
	status  *sidecar.CloudStackStatus
	cloud   string
}

func (self *urCloudAct) forget(ctx context.Context) error {
	if self.status.Claim == nil {
		return errors.New("only a server that nobody has checked is taken off the list: ur cloud delete deletes the others")
	}
	if err := self.show(urCloudClaimText(self.status.Claim)); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(self.cli, "take it off the list? If it still runs, it goes on costing money")
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	params := &sidecar.DaemonCloudStackParams{Network: self.network, StackId: self.status.StackId}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudForget, params, true, nil); err != nil {
		return err
	}
	self.cli.printf("off the list\n")
	return nil
}

func (self *urCloudAct) delete(ctx context.Context) error {
	if claim := self.status.Claim; claim != nil && claim.ConsoleUrl != "" && self.cloud == "" {
		return fmt.Errorf("the cloud answers only the device that made this server: look at it and delete it in the console, %s", sidecar.HarnessSanitizeLine(claim.ConsoleUrl))
	}
	// without a terminal nothing starts, also no sign-in
	if err := self.show(""); err != nil {
		return err
	}
	if self.status.Unfinished && self.status.Record != nil && self.status.Record.Resources == nil {
		return self.deleteUnfinished(ctx)
	}
	facts, err := self.facts(ctx)
	if urCloudAsksSignIn(err) {
		if err := self.signIn(ctx); err != nil {
			return err
		}
		facts, err = self.facts(ctx)
	}
	if urCloudErrorCode(err) == sidecar.CloudCodeNotThere {
		return fmt.Errorf("%w. Look in another project or account of yours if you have one. If the server is gone, take it off the list: ur cloud forget %s", err, self.status.StackId)
	}
	if err != nil {
		return err
	}
	if err := self.show(strings.Join(urCloudFactLines(facts, self.status.Claim), "\n")); err != nil {
		return err
	}
	if facts.Label == "" {
		return errors.New("the server doesn't carry sidecar's label for this stack, so it isn't deleted from here: delete it in the cloud's console if it is yours")
	}
	confirmed, err := confirmOnTty(self.cli, "delete this server and its disk?")
	if err != nil {
		return err
	}
	params := &sidecar.DaemonCloudDeleteParams{Network: self.network, StackId: self.status.StackId, Cloud: self.cloud, FactsSha256: facts.Sha256}
	if confirmed && facts.StoreHolderId != nil {
		confirmed, err = self.confirmStore()
		params.DeleteStore = confirmed
	}
	if err != nil {
		return err
	}
	for confirmed {
		done, err := self.erase(ctx, params)
		if done || err == nil {
			return err
		}
		if params.DeleteStore || urCloudErrorCode(err) != sidecar.CloudCodeHoldsStore {
			return err
		}
		if confirmed, err = self.confirmStore(); err != nil {
			return err
		}
		params.DeleteStore = confirmed
	}
	self.cli.printf("nothing changed\n")
	return nil
}

// Deletes whatever a making that was cut off left behind: there may be no server for the cloud to name, and still a disk
// or a network. The person signs in where the cloud asks for it. Where it can't be looked at, only their word that
// nothing is left there takes it off the list.
func (self *urCloudAct) deleteUnfinished(ctx context.Context) error {
	lines := append([]string{sidecar.HarnessSanitizeLine(self.status.Message)}, urCloudLeftLines(self.status.Left)...)
	if err := self.show(strings.Join(lines, "\n")); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(self.cli, "delete what was made of this server?")
	params := &sidecar.DaemonCloudDeleteParams{Network: self.network, StackId: self.status.StackId}
	for asks := 0; confirmed && err == nil; asks += 1 {
		var done bool
		if done, err = self.erase(ctx, params); done || err == nil {
			return err
		}
		if !urCloudAsksSignIn(err) && urCloudErrorCode(err) != sidecar.CloudCodeAccessRemoved || params.Removed {
			return err
		}
		if asks == 0 {
			signInErr := self.signIn(ctx)
			if signInErr == nil {
				err = nil
				continue
			}
			if urCloudErrorCode(signInErr) == sidecar.CloudCodeOtherAccount {
				return signInErr
			}
			err = signInErr
		}
		if showErr := self.show(sidecar.HarnessSanitizeLine(err.Error())); showErr != nil {
			return showErr
		}
		if confirmed, err = confirmOnTty(self.cli, "is nothing of it left in your cloud's own console? If something is, it goes on costing money"); confirmed {
			params.Removed = true
		}
	}
	if err != nil {
		return err
	}
	self.cli.printf("nothing changed\n")
	return nil
}

func (self *urCloudAct) confirmStore() (bool, error) {
	return confirmOnTty(self.cli, "delete the network's store with it, if it is on this server?")
}

func (self *urCloudAct) facts(ctx context.Context) (*sidecar.CloudStackFacts, error) {
	facts := &sidecar.CloudStackFacts{}
	params := &sidecar.DaemonCloudFactsParams{Network: self.network, CloudFactsArgs: sidecar.CloudFactsArgs{StackId: self.status.StackId, Cloud: self.cloud}}
	err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudFacts, params, false, facts)
	return facts, err
}

// The person's own sign-in to the server's cloud: the page in their browser, then what comes back. Google's comes to the
// daemon, and the person picks the project; AWS's is the link behind Return to the app, which they paste.
func (self *urCloudAct) signIn(ctx context.Context) error {
	start := &sidecar.CloudSignInStart{}
	begin := &sidecar.DaemonCloudSignInBeginParams{Network: self.network, CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{StackId: self.status.StackId, Cloud: self.cloud}}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudSignInBegin, begin, false, start); err != nil {
		return err
	}
	if err := self.show("Sign in to " + urCloudName(start.Cloud) + ":\n\n  " + start.Url + "\n"); err != nil {
		return err
	}
	// best effort, the page is printed already
	_ = urCloudOpenBrowser(start.Url)
	end := &sidecar.DaemonCloudSignInEndParams{Network: self.network, SignInId: start.SignInId}
	var err error
	if start.Cloud == sidecar.CloudAws {
		end.Answer, err = self.ask("The link behind Return to the app: ")
	} else {
		end.Answer, err = self.project(ctx, start)
	}
	if err != nil {
		return err
	}
	return self.cli.callDaemonWithin(ctx, self.signInWait(start), sidecar.DaemonMethodCloudSignInEnd, end, false, nil)
}

// How long a call may wait for what comes back from the page: until shortly before the sign-in lapses.
func (self *urCloudAct) signInWait(start *sidecar.CloudSignInStart) time.Duration {
	return max(time.Until(time.UnixMilli(start.ExpiresMs))-urCloudSignInLeftOver, self.cli.settings.CallTimeout)
}

// The project the person picks among those the sign-in reaches, as the sign-in's answer.
func (self *urCloudAct) project(ctx context.Context, start *sidecar.CloudSignInStart) (string, error) {
	var recorded string
	if claim := self.status.Claim; claim != nil && claim.Record != nil && claim.Record.Resources != nil {
		recorded = claim.Record.Resources.Account
	} else if record := self.status.Record; record != nil && (record.Resources != nil || record.Planned != nil) {
		// a checked stack names its project, and the sign-in takes no other
		return "{}", nil
	}
	projects := []*sidecar.CloudProject{}
	params := &sidecar.DaemonCloudProjectsParams{Network: self.network, SignInId: start.SignInId}
	if err := self.cli.callDaemonWithin(ctx, self.signInWait(start), sidecar.DaemonMethodCloudProjects, params, false, &projects); err != nil {
		return "", err
	}
	projects = slices.DeleteFunc(projects, func(project *sidecar.CloudProject) bool { return project == nil })
	if len(projects) == 0 {
		return "", errors.New("the Google account has no project")
	}
	picked := projects[0].Id
	if 1 < len(projects) {
		lines := []string{"Projects:"}
		for i, project := range projects {
			line := fmt.Sprintf("  %d  %s  %s", i+1, sidecar.HarnessSanitizeLine(project.Id), sidecar.HarnessSanitizeLine(project.Name))
			if project.Id == recorded {
				line += "  (named in the server's record)"
			}
			lines = append(lines, strings.TrimRight(line, " "))
		}
		if err := self.show(strings.Join(lines, "\n")); err != nil {
			return "", err
		}
		answer, err := self.ask("Which project is the server in? ")
		if err != nil {
			return "", err
		}
		number, err := strconv.Atoi(answer)
		if err != nil || number < 1 || len(projects) < number {
			return "", errors.New("no such project")
		}
		picked = projects[number-1].Id
	}
	answer, err := json.Marshal(map[string]string{"project": picked})
	return string(answer), err
}

// Shows text on the person's terminal, or finds that there is one for "".
func (self *urCloudAct) show(text string) error {
	tty, err := self.cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	if text != "" {
		_, err = fmt.Fprintln(tty, text)
	}
	return err
}

func (self *urCloudAct) ask(question string) (string, error) {
	tty, err := self.cli.openTty()
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprint(tty, question)
	answer, err := tty.readLine()
	return strings.TrimSpace(answer), err
}

// The cloud's answer for the person to read before a delete, and apart from it what only the record and the network say.
func urCloudFactLines(facts *sidecar.CloudStackFacts, claim *sidecar.CloudStackClaim) []string {
	place := "account"
	if facts.Cloud == sidecar.CloudGcp {
		place = "project"
	}
	label := "none of sidecar's"
	if facts.Label != "" {
		label = sidecar.HarnessSanitizeLine(facts.Label) + ", sidecar's own for this server"
	}
	made := "the cloud doesn't say"
	if facts.CreatedMillis != 0 {
		made = time.UnixMilli(facts.CreatedMillis).UTC().Format("2006-01-02 15:04 UTC")
	}
	state := []string{sidecar.HarnessSanitizeLine(facts.State)}
	if facts.MachineType != "" {
		state = append(state, sidecar.HarnessSanitizeLine(facts.MachineType))
	}
	if facts.DataDiskGiB != 0 {
		state = append(state, fmt.Sprintf("%d GiB disk", facts.DataDiskGiB))
	}
	zone := facts.Zone
	if zone == "" {
		zone = facts.Region
	}
	lines := []string{"What " + urCloudName(facts.Cloud) + " says of this server:"}
	for _, row := range [][2]string{
		{"name", sidecar.HarnessSanitizeLine(facts.Name)}, {place, sidecar.HarnessSanitizeLine(facts.Account)},
		{"zone", sidecar.HarnessSanitizeLine(zone)}, {"made", made}, {"label", label}, {"state", strings.Join(state, ", ")},
	} {
		lines = append(lines, fmt.Sprintf("  %-9s%s", row[0], row[1]))
	}
	if claim != nil {
		lines = append(lines, urCloudClaimText(claim))
	}
	if facts.AdmittedSidecarId != nil {
		lines = append(lines, "Its record says that "+facts.AdmittedSidecarId.String()+" runs on it, a device still in your network. If that is so, remove that device first: ur devices.")
	}
	if facts.StoreHolderId != nil {
		lines = append(lines, "The network's store is on "+facts.StoreHolderId.String()+". If that device is this server, the store goes with it unless you move it first.")
	}
	return lines
}

// Whether err is that the person has to sign in to the cloud: nobody is signed in here, or the cloud ended the sign-in.
func urCloudAsksSignIn(err error) bool {
	code := urCloudErrorCode(err)
	return code == sidecar.CloudCodeSignIn || code == sidecar.CloudCodeSignInEnded
}

// The code a refusal of the daemon's cloud methods starts with, "" for any other error.
func urCloudErrorCode(err error) string {
	var rpcErr *sidecar.DaemonRpcError
	if !errors.As(err, &rpcErr) {
		return ""
	}
	code, _, _ := strings.Cut(rpcErr.Message, ":")
	if !strings.HasPrefix(code, "CLOUD_") {
		return ""
	}
	return code
}
