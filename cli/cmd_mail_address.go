// A person's own mail addresses in a terminal (§15.8, R-MAIL-3), over ur id's methods:
//
//	ur mail address add <name> [--json] [--network=<net>]
//	    <name>@<net>.<root>, with the network's mail turned on first where it is off, so that a new network has an
//	    address after one command. This computer then asks to receive the network's mail, once, and add asks its person
//	    for that too
//	ur mail address ls [--json] [--network=<net>]
//	    every address of the network
//	ur mail address rm <name> [--network=<net>]
//	    removes one, asked on /dev/tty, since mail to it is refused from then on
//
// Making and removing an address are outward actions (I-8), which wait for a person's approval as ur id's do. add says
// on stderr what else mail from outside waits for, so that nobody hands out an address that takes none yet; the address
// alone goes to stdout.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMailAddressUsage = "  ur mail address add <name> [--json] [--network=<net>]\n" +
	"  ur mail address ls [--json] [--network=<net>]\n" +
	"  ur mail address rm <name> [--network=<net>]"

// What mail from outside does while no ur runs to take it.
const urMailAwayWords = "Mail arrives only while ur runs on this computer. When it doesn't, senders try again later."

// Said beside it where nothing starts ur with the computer: after a restart mail waits for the next ur command.
const urMailRestartWords = "To have ur start with this computer, so that mail arrives after a restart too: ur install-daemon."

// ur mail address add's --json.
type urMailAddressReply struct {
	// "" while the address waits for ApprovalId
	Address    string      `json:"address,omitempty"`
	ApprovalId *sidecar.Id `json:"approval_id,omitempty"`
	// Whether this computer takes mail from outside now, the approval that waits for, and why not where it is known.
	Receiving           bool        `json:"receiving"`
	ReceivingApprovalId *sidecar.Id `json:"receiving_approval_id,omitempty"`
	ReceivingProblem    string      `json:"receiving_problem,omitempty"`
}

func runUrMailAddress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case options["add"] == true:
		return addUrMailAddress(ctx, cli, options)
	case options["ls"] == true:
		return listUrMailAddresses(ctx, cli, options)
	case options["rm"] == true:
		return removeUrMailAddress(ctx, cli, options)
	}
	return errors.New("ur mail address takes add, ls or rm")
}

// Turns the network's mail on where it is off, asking the person what turnOnUrMail asks with ask, and refuses where the
// network's rules give the person no address. turnedOn is whether it was off.
func enableUrMail(ctx context.Context, cli *urCli, network string, ask bool) (turnedOn bool, err error) {
	status := &urMailStatusReply{}
	if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, status); err != nil {
		return false, err
	}
	if words := urMailRulesWords(status.Rules); words != "" {
		// the address would be refused after the person's yes and unlock
		return false, fmt.Errorf("no address was made: %s", words)
	}
	if status.Enabled {
		return false, nil
	}
	if err := turnOnUrMail(ctx, cli, network, ask); err != nil {
		return false, err
	}
	fmt.Fprintf(cli.stderr, "mail is on for the network\n")
	return true, nil
}

// The network's mail status, read again for up to wait until this computer receives, asked its person whether it may, or
// was told no: a computer whose mail was just turned on says none of these yet.
func awaitUrMailReceiver(ctx context.Context, cli *urCli, network string, wait time.Duration) (*urMailStatusReply, error) {
	end := time.Now().Add(wait)
	for {
		status := &urMailStatusReply{}
		if err := cli.callDaemon(ctx, urMethodMailStatus, &urNetworkParams{Network: network}, false, status); err != nil {
			return nil, err
		}
		if status.Serving || status.ApprovalId != nil || status.Refused || status.OffHere || !time.Now().Before(end) {
			return status, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(cli.settings.MailReceivingInterval):
		}
	}
}

func addUrMailAddress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	// a program reads --json, and asks nobody
	turnedOn, err := enableUrMail(ctx, cli, network, !urOptionBool(options, "--json"))
	if err != nil {
		return err
	}
	params := &urIdParams{Network: network, Name: urOptionString(options, "<name>")}
	created := &urIdReply{}
	if urOptionBool(options, "--json") {
		// a program reads the approval's id, and asks nobody
		err = cli.callDaemon(ctx, urMethodIdCreate, params, false, created)
	} else {
		created, err = callUrIdApproved(ctx, cli, urMethodIdCreate, params, false)
	}
	if err != nil {
		return err
	}
	reply := &urMailAddressReply{ApprovalId: created.ApprovalId}
	if created.Address != nil {
		reply.Address = created.Address.Address
	}
	if urOptionBool(options, "--json") {
		reply.setReceiving(awaitUrMailReceiver(ctx, cli, network, 0))
		if err := printUrMailJson(cli, reply); err != nil {
			return err
		}
		if reply.ApprovalId != nil {
			return &urExitError{code: urExitFailed, err: errors.New("the address waits for an approval")}
		}
		return nil
	}
	if err := urIdWaiting(ctx, cli, created); err != nil {
		return err
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(reply.Address))
	wait := time.Duration(0)
	if turnedOn {
		wait = cli.settings.MailReceivingWait
	}
	reply.setReceiving(awaitUrMailReceiver(ctx, cli, network, wait))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	where := ""
	if reply.ReceivingApprovalId != nil {
		if where, err = askUrMailReceiving(ctx, cli, *reply.ReceivingApprovalId); err != nil {
			return err
		}
		if where == "" {
			reply.ReceivingApprovalId, reply.ReceivingProblem = nil, ""
		}
	}
	for _, line := range urMailReceivingNotes(reply, where) {
		fmt.Fprintf(cli.stderr, "%s\n", sidecar.HarnessSanitizeLine(line))
	}
	if !urStartsWithComputer(cli) {
		fmt.Fprintf(cli.stderr, "%s\n", urMailRestartWords)
	}
	return nil
}

// Whether the instance's daemon starts by itself, as its unit's file tells. False on Windows, whose task has no file, and
// where it can't be told.
func urStartsWithComputer(cli *urCli) bool {
	env, err := cli.unitEnv()
	if err != nil {
		return false
	}
	// any path will do: only where the unit's file is matters
	plan, err := unitPlanFor(env, cli.instance, "/ur", 0)
	if err != nil || plan.path == "" {
		return false
	}
	path := plan.path
	if env.goos == "linux" {
		path = systemdEnabledPath(path)
	}
	_, err = os.Lstat(path)
	return err == nil
}

// Takes this computer's receiver from status. A failed read leaves the address standing.
func (self *urMailAddressReply) setReceiving(status *urMailStatusReply, err error) {
	if err != nil {
		self.ReceivingProblem = err.Error()
		return
	}
	self.Receiving, self.ReceivingApprovalId, self.ReceivingProblem = status.Serving, status.ApprovalId, status.Problem
}

// Asks this computer's person whether it may receive the network's mail, as ur approve <approvalId> does. where is "" once
// they said yes, and else the command that asks again. Their no leaves the address, and the request waiting.
func askUrMailReceiving(ctx context.Context, cli *urCli, approvalId sidecar.Id) (where string, err error) {
	where, err = urApproveInPlace(ctx, cli, approvalId, nil)
	if err != nil && ctx.Err() == nil && urPersonSaidNo(err) {
		return urApproveCommand(approvalId, urApproveOnThisComputer), nil
	}
	return where, err
}

// What a person who just made an address has to know about mail from outside. approveWhere is urApproveWhere's, for the
// approval that receiving waits for.
func urMailReceivingNotes(reply *urMailAddressReply, approveWhere string) []string {
	switch {
	case reply.Receiving:
		return []string{urMailAwayWords}
	case reply.ReceivingApprovalId != nil:
		return []string{
			"Mail from outside the network can't arrive yet: receiving it waits for an approval. Run " + approveWhere + ".",
			urMailAwayWords,
		}
	case reply.ReceivingProblem != "":
		return []string{"Mail from outside the network can't arrive yet: " + reply.ReceivingProblem, "ur mail status says when it can."}
	}
	return []string{"Mail from outside the network can't arrive yet: this computer is getting ready to receive it. ur mail status says when it can.", urMailAwayWords}
}

func listUrMailAddresses(ctx context.Context, cli *urCli, options docopt.Opts) error {
	reply := &urIdListReply{}
	if err := cli.callDaemon(ctx, urMethodIdList, &urIdParams{Network: urOptionString(options, "--network")}, false, reply); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, reply)
	}
	if len(reply.Addresses) == 0 {
		cli.printf("no addresses: ur mail address add makes one\n")
	}
	for _, address := range reply.Addresses {
		note := ""
		if !address.Known {
			note = "  (no receiver takes its mail)"
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%-6s  %s%s", address.Kind, address.Address, note)))
	}
	return nil
}

func removeUrMailAddress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	list := &urIdListReply{}
	if err := cli.callDaemon(ctx, urMethodIdList, &urIdParams{Network: network}, false, list); err != nil {
		return err
	}
	// the name alone, or the whole address as ls shows it
	name := strings.ToLower(urOptionString(options, "<name>"))
	found := []*urIdAddress{}
	for _, address := range list.Addresses {
		localPart, _, _ := strings.Cut(address.Address, "@")
		if address.Address == name || localPart == name {
			found = append(found, address)
		}
	}
	if len(found) != 1 {
		return errors.New("the network has no such address: ur mail address ls names each")
	}
	address := found[0]
	kind := "address"
	if address.Kind == "group" {
		kind = "group's address"
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Remove the %s %s? New mail to it will be refused. Mail that already arrived stays.", kind, sidecar.HarnessSanitizeLine(address.Address)))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	localPart, _, _ := strings.Cut(address.Address, "@")
	// the person said yes above
	reply, err := callUrIdApproved(ctx, cli, urMethodIdRemove, &urIdParams{Network: network, Name: localPart}, true)
	if err != nil {
		return err
	}
	if err := urIdWaiting(ctx, cli, reply); err != nil {
		return err
	}
	cli.printf("%s is removed\n", sidecar.HarnessSanitizeLine(address.Address))
	return nil
}
