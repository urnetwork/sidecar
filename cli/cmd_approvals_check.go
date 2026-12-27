//go:build !js && !ios && !android

// ur approvals check and ur approvals mark (DESIGN-COMPUTE §27.5, §27.9): where the check stands on this device, its
// files brought or that stopped, and the person's word that an act it approved should have been asked. A mark is asked
// for on /dev/tty, as the switch is.

package cli

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Why the check isn't here, by the core's reasons.
var urSafetyCheckReasons = map[sidecar.SafetyCheckReason]string{
	sidecar.SafetyCheckReasonMemory:      "it has too little memory",
	sidecar.SafetyCheckReasonDevice:      "there is no build of the check for it",
	sidecar.SafetyCheckReasonBrowser:     "a browser can't run it",
	sidecar.SafetyCheckReasonNoApprovals: "this device may not approve for you",
	sidecar.SafetyCheckReasonOff:         "this version of Sidecar leaves it off",
	sidecar.SafetyCheckReasonOffline:     "the network can't be reached",
	sidecar.SafetyCheckReasonSpace:       "the disk is full",
	sidecar.SafetyCheckReasonChanged:     "what came is not this version's file",
	sidecar.SafetyCheckReasonAbsent:      "it is not there to download",
	sidecar.SafetyCheckReasonEngine:      "it doesn't start",
}

// ur approvals check [get | cancel]: where the check stands on this device, its files brought before that or their
// download stopped.
func runUrApprovalsCheck(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	method := sidecar.DaemonMethodApprovalsCheck
	switch {
	case urOptionBool(options, "get"):
		method = sidecar.DaemonMethodApprovalsCheckGet
	case urOptionBool(options, "cancel"):
		method = sidecar.DaemonMethodApprovalsCheckCancel
	}
	check := &sidecar.SafetyCheck{}
	if err := cli.callDaemon(ctx, method, &sidecar.DaemonApprovalsCheckParams{Network: network}, false, check); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return json.NewEncoder(cli.stdout).Encode(check)
	}
	cli.printf("%s\n", urSafetyCheckLine(check))
	if check.Model != "" {
		cli.printf("%s by %s, %s\n", sidecar.ApprovalPrintable(check.Model), sidecar.ApprovalPrintable(check.Publisher),
			sidecar.ApprovalPrintable(check.License))
	}
	return nil
}

// Where check stands, in one line.
func urSafetyCheckLine(check *sidecar.SafetyCheck) string {
	reason, ok := urSafetyCheckReasons[check.Reason]
	if !ok {
		reason = sidecar.ApprovalPrintable(string(check.Reason))
	}
	switch check.State {
	case sidecar.SafetyCheckReady:
		return "The check is on this device."
	case sidecar.SafetyCheckNeeded:
		return fmt.Sprintf("The check is not on this device: %s to download, with ur approvals check get, or by itself when it is first needed.",
			urModelsSize(check.ByteCount))
	case sidecar.SafetyCheckGetting:
		return fmt.Sprintf("The check is coming: %s of %s.", urModelsSize(check.DoneByteCount), urModelsSize(check.ByteCount))
	case sidecar.SafetyCheckFailed:
		return fmt.Sprintf("The check is not on this device: %s. Until it is, every request comes to you.", reason)
	}
	return fmt.Sprintf("The check can't run on this device: %s. Every request comes to you.", reason)
}

// ur approvals mark <id>: the act shown on /dev/tty with what follows, a yes taken there, then the Confirm method.
func runUrApprovalsMark(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	approvalId, err := sidecar.ParseId(urOptionString(options, "<id>"))
	if err != nil {
		return fmt.Errorf("an approval's id, as ur approvals --auto shows it: %w", err)
	}
	history := &sidecar.SafetyHistory{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsHistory, &sidecar.DaemonApprovalsHistoryParams{Network: network}, false, history); err != nil {
		return err
	}
	var item *sidecar.SafetyHistoryItem
	for _, held := range history.Items {
		if held.ApprovalId == approvalId && !held.Asked {
			item = held
		}
	}
	if item == nil || item.Kind == "" {
		return sidecar.ErrSafetyMarkUnknown
	}
	if item.MarkedMillis != 0 {
		cli.printf("you said that already\n")
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "%s  approval %s\n", urSafetyHistoryTitle(item), approvalId)
	fmt.Fprintf(tty, "the check approves nothing more in that run, and nothing like it until you approve one yourself\n")
	tty.Close()
	confirmed, err := confirmOnTty(cli, "should this have been asked?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params := &sidecar.DaemonApprovalsMarkParams{Network: network, ApprovalId: &approvalId}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsMark, params, true, &sidecar.DaemonApprovalsMarkReply{}); err != nil {
		return err
	}
	cli.printf("requests like this one come to you\n")
	return nil
}

// What item was and where it went, its request's kind where the vault holds it.
func urSafetyHistoryTitle(item *sidecar.SafetyHistoryItem) string {
	title := item.Kind
	if title == "" {
		title = "(request not held)"
	}
	if item.Place != "" {
		title += " to " + item.Place
	}
	return sidecar.ApprovalPrintable(title)
}
