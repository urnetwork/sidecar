// ur acl unlock (owner decisions 1151, 1209; sidecar's acl_unlock_switch.go): whether a person may approve what an agent on
// their own computer asks for with that computer's unlock. It is a switch of the access policy, on where the policy says
// nothing of it:
//
//	ur acl unlock        what the policy says
//	ur acl unlock off    from the save on no unlock approves anything, a request that is open then either: another device
//	                     of the person approves it
//	ur acl unlock on     it approves one request at a time again
//
// A change is planned by the daemon, asked on /dev/tty alone and saved by the plan's digest, as ur acl rule is
// (acl_change.go). Whoever may save the access policy may turn it.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var _ = registerUrAclPart(&urAclPart{word: "unlock", usage: []string{"  ur acl unlock [on|off] [--network=<network>]"}, run: runUrAclUnlock})

// What the switch says, in a line.
func urAclUnlockLine(reply *sidecar.DaemonApprovalsUnlockPolicyReply) string {
	switch {
	case reply.NoPolicy:
		return "on: this network has no access rules of its own, so each person decides when their computer asks"
	case reply.State == sidecar.AclUnlockOn && len(reply.Rules) != 0:
		return fmt.Sprintf("on, but not for what %d rules let people ask for: they name proofs of their own", len(reply.Rules))
	case reply.State == sidecar.AclUnlockOn:
		return "on: a person may approve a request of an agent on their own computer with that computer's unlock"
	case reply.State == sidecar.AclUnlockSome:
		return fmt.Sprintf("off, but for what %d rules let people ask for: they name proofs of their own", len(reply.Rules))
	case reply.State == sidecar.AclUnlockOff:
		return "off: a computer's unlock approves nothing, and another device of the person has to"
	}
	return "unknown: " + sidecar.ApprovalPrintable(string(reply.State))
}

// ur acl unlock: the switch, or a change of it confirmed on the terminal.
func runUrAclUnlock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	on, _ := options.Bool("on")
	off, _ := options.Bool("off")
	params := &sidecar.DaemonApprovalsUnlockPolicyParams{Network: urOptionString(options, "--network")}
	reply := &sidecar.DaemonApprovalsUnlockPolicyReply{}
	if !on && !off {
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsUnlockPolicy, params, false, reply); err != nil {
			return err
		}
		cli.printf("%s\n", urAclUnlockLine(reply))
		return nil
	}

	// a caller with no terminal is refused before anything is planned, as ur acl push is
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: a change of the access rules needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()

	params.On = &on
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsUnlockPolicy, params, false, reply); err != nil {
		return urAclUnlockError(err)
	}
	change := reply.Change
	if change == nil || change.On != on || change.Digest == "" {
		return errors.New("the daemon returned no complete plan of the change")
	}
	if change.Unchanged {
		cli.printf("The rules say this already. Nothing changed.\n")
		return nil
	}
	cli.printConfigLeftOut(change.LeftOut)
	for _, record := range change.Pending {
		if record != nil {
			cli.printf("Saved with it: %s of config version %d, pushed by %s and not in force yet\n", record.Record, record.ConfigVersion, urConfigRecordSigner(record))
		}
	}
	switch {
	case change.FailedTests != 0:
		return fmt.Errorf("nothing saved: %d tests of the policy fail. Change them in a file, and save it by ur acl push", change.FailedTests)
	case change.PreviewOnly:
		return errors.New("nothing saved: this computer can show the change and can't save it. Save it on a computer whose storage takes the team's settings")
	}

	question := "let people approve a request of an agent on their own computer with that computer's unlock?"
	if off {
		question = "let no computer's unlock approve anything, requests that are open now among it?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params.Digest = change.Digest
	saved := &sidecar.DaemonApprovalsUnlockPolicyReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsUnlockSet, params, true, saved); err != nil {
		return urAclUnlockError(err)
	}
	cli.printConfigLeftOut(saved.LeftOut)
	cli.printf("Saved. Approving with a computer's unlock is %s.\n", saved.State)
	return nil
}

// What a refused change says, for the person.
func urAclUnlockError(err error) error {
	if err != nil && strings.Contains(err.Error(), sidecar.ErrAclUnlockNoPolicy.Error()) {
		return errors.New("this network has no access rules of its own, so there is nothing to turn. To begin with a team's first rules: ur acl start")
	}
	return err
}
