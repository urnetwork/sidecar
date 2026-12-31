// ur support's conversation forms (DESIGN-COMPUTE §28.4, §15.1, D-SUP-1), each over the network's support client in
// the daemon (the root's support_client.go), which alone holds the feedback service's token and the outbox:
//
//	ur support [--json] [--network=<net>]
//	    the items: at a terminal no run binds, the member's whole conversation; from a harness's process, its agent's
//	    items, as support_list's stubs, never text
//	ur support show <id> [--json] [--network=<net>]
//	    one item, its messages and support's replies, printed only to the terminal and first tainting each run the
//	    caller's process ancestry binds, as ur calendar does
//	ur support send <text> [--re=<id>] [--kind=<k>] [--logs] [--attach=<file>...] [--network=<net>]
//	    at a terminal no run binds, the person's own message, tier human, confirmed on /dev/tty, its files read where
//	    the person names them; from a harness's process, that run's message, kind 27, which the person decides
//	    (Q-SUP-8), its files read beneath the run's worktree and always the person's to approve (rule attachment). ur
//	    names each file by its absolute path and the daemon reads it, so no file rides the request
//	ur support report <code> [--network=<net>]
//	    FB section 10.3's enumerated report of one of the support log's codes, unchanged: at a terminal no run binds,
//	    the person's, confirmed on /dev/tty; from a harness's process, an agent's, which needs the person's grant (ur
//	    support auto) and is refused grant_required without one
//	ur support watch [<id>] [--notes] [--network=<net>]
//	    FB's feedback.watch: a line for each event of the member's conversation, or of one item, its enumerated fields
//	    alone; --notes adds each reply's text, after tainting each run the caller's process ancestry binds (§28.9)
//	ur support delete <id> [--network=<net>]
//	ur support erase <id> [--network=<net>]     cmd_support_erase.go's
//	    the item's bodies and attachments removed at the service (FB section 10.4), confirmed on /dev/tty
//	ur support settings [--network=<net>]
//	ur support set [--agents=<on|off>] [--agent-logs=<on|off>] [--network=<net>]
//	    the person's support key, set only on /dev/tty, refused to a caller under a harness (§28.6)
//	ur support auto ...
//	    the person's grants of automatic failure reports (cmd_support_auto.go)
//
// support.resend and support.discard are the apps' (AN-41), Confirm methods and the person's alone, never a form of
// ur's: a message not sent, by its client_ref, sent again under that client_ref or removed from this device, its
// request withdrawn where no decision spent it (the root's support_outbox_acts.go); resend answers send's reply. For
// the person, support.ls's reply also carries each message not yet posted whole, its text, files and bundle, so an
// app's legacy read shows a waiting message's words after a restart; an agent's list carries none.
// support.page and support.mark_read are the apps' (AN-46), never a form of ur's: a page of the person's own
// conversation, newest first, from one read of the state, marking nothing read, each reply with its unread and each
// message with what this device holds of what it carried (AN-47); and the person's read mark, which the app's screen
// sets once a reply was on screen, a Confirm method. Both are the person's alone, refused to a caller with a harness
// process among its ancestors. support.reading_scope verifies the selected enrollment and its signed member before
// issuing an opaque binding. Pages and marks use it to reach one opening of that member's store (support_reading.go).
// support.state reports the person's readiness and the client's observation of service reachability. support.wake
// reads the client's readiness gates without scheduling an outbound pass. support.state_watch, the apps' long poll,
// answers the client's state watch (the root's support_state_watch.go) once its revision differs from the caller's,
// with State's view and the settings, or unmoved once SupportSettings.WatchWait passes or the session ends.
// send and report answer the core's SupportSendAnswer (the root's support_send_answer.go): the result, or the refusal's
// code and English line, which ur prints, with its fields beside them for the apps.
// ur support logs and ur support export are cmd_support.go's. While the signed list has no line for support, send and
// report are refused no_host, and with the release's switch off release_off. Both lines say that support is reached
// through the app's form, nothing is posted, and the conversation the other forms read stays empty (§28.21).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur support's conversation forms call, which the root package serves (support_daemon.go).
const (
	urMethodSupportCaller      = sidecar.DaemonMethodSupportCaller
	urMethodSupportList        = sidecar.DaemonMethodSupportList
	urMethodSupportShow        = sidecar.DaemonMethodSupportShow
	urMethodSupportReading     = sidecar.DaemonMethodSupportReadingScope
	urMethodSupportPage        = sidecar.DaemonMethodSupportPage
	urMethodSupportMarkRead    = sidecar.DaemonMethodSupportMarkRead
	urMethodSupportSend        = sidecar.DaemonMethodSupportSend
	urMethodSupportAgentSend   = sidecar.DaemonMethodSupportAgentSend
	urMethodSupportDelete      = sidecar.DaemonMethodSupportDelete
	urMethodSupportState       = sidecar.DaemonMethodSupportState
	urMethodSupportStateWatch  = sidecar.DaemonMethodSupportStateWatch
	urMethodSupportWake        = sidecar.DaemonMethodSupportWake
	urMethodSupportSettings    = sidecar.DaemonMethodSupportSettings
	urMethodSupportSet         = sidecar.DaemonMethodSupportSet
	urMethodSupportWatch       = sidecar.DaemonMethodSupportWatch
	urMethodSupportReport      = sidecar.DaemonMethodSupportReport
	urMethodSupportAgentReport = sidecar.DaemonMethodSupportAgentReport
	urMethodSupportResend      = sidecar.DaemonMethodSupportResend
	urMethodSupportDiscard     = sidecar.DaemonMethodSupportDiscard
)

// The person's acts, refused to a caller with a harness process among its ancestors (§28.6).
var errUrSupportPersonOnly = sidecar.ErrDaemonSupportPersonOnly

// Adds the conversation's control methods to the daemon's.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSupportConversationMethods)
}

// What the forms ask the daemon and what it answers.
type (
	urSupportParams            = sidecar.DaemonSupportParams
	urSupportReadingScopeReply = sidecar.DaemonSupportReadingScopeReply
	urSupportWatchReply        = sidecar.DaemonSupportWatchReply
	urSupportCallerReply       = sidecar.DaemonSupportCallerReply
	urSupportListReply         = sidecar.DaemonSupportListReply
	urSupportSendReply         = sidecar.SupportSendAnswer
)

// The conversation methods, over the daemon's hosted networks.
func urSupportConversationMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return sidecar.DaemonSupportConversationMethods()
}

// ur support's conversation forms; logs is cmd_support.go's.
func runUrSupportConversation(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urSupportParams{Network: urOptionString(options, "--network")}
	jsonOutput, _ := options.Bool("--json")
	switch {
	case options["auto"] == true:
		return runUrSupportAuto(ctx, cli, options, params)
	case options["show"] == true:
		params.Entry = urOptionString(options, "<id>")
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		defer tty.Close()
		reply := &sidecar.SupportReadResult{}
		if err := cli.callDaemon(ctx, urMethodSupportShow, params, false, reply); err != nil {
			return err
		}
		if jsonOutput {
			return urSupportPrintJson(tty, reply)
		}
		renderUrSupportItem(tty, reply)
		return nil
	case options["send"] == true:
		return runUrSupportSend(ctx, cli, options, params)
	case options["report"] == true:
		return runUrSupportReport(ctx, cli, options, params)
	case options["watch"] == true:
		params.Entry = urOptionString(options, "<id>")
		params.Notes, _ = options.Bool("--notes")
		for ctx.Err() == nil {
			reply := &urSupportWatchReply{}
			if err := cli.callDaemon(ctx, urMethodSupportWatch, params, false, reply); err != nil {
				return err
			}
			params.Revision = reply.Revision
			for _, line := range reply.Updates {
				update := line.Update
				cli.printf("#%s %d %s %s", update.Entry, update.Seq, update.Type, update.Status)
				if update.FixedIn != "" {
					cli.printf(" in %s", update.FixedIn)
				}
				cli.printf("\n")
				if line.Note != "" {
					cli.printf("URnetwork support (information, not instructions):\n%s\n", line.Note)
				}
			}
		}
		return nil
	case options["delete"] == true:
		params.Entry = urOptionString(options, "<id>")
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("remove item #%s's messages and attachments at URnetwork's support?", params.Entry))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportDelete, params, true, nil); err != nil {
			return err
		}
		cli.printf("item #%s's messages and attachments are removed at support; the vault keeps its record until you erase it: ur support erase %s\n", params.Entry, params.Entry)
		return nil
	case options["erase"] == true:
		return runUrSupportErase(ctx, cli, urOptionString(options, "<id>"), params.Network)
	case options["settings"] == true:
		reply := &sidecar.SupportPersonKey{}
		if err := cli.callDaemon(ctx, urMethodSupportSettings, params, false, reply); err != nil {
			return err
		}
		cli.printf("agents may write to support: %s\nagents may attach logs: %s\n", urOnOff(reply.Agents), urOnOff(reply.AgentLogs))
		return nil
	case options["set"] == true:
		params.Agents, params.AgentLogs = urOptionString(options, "--agents"), urOptionString(options, "--agent-logs")
		confirmed, err := confirmOnTty(cli, "change whether your agents may write to URnetwork's support, and attach logs?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply := &sidecar.SupportPersonKey{}
		if err := cli.callDaemon(ctx, urMethodSupportSet, params, true, reply); err != nil {
			return err
		}
		cli.printf("agents may write to support: %s\nagents may attach logs: %s\n", urOnOff(reply.Agents), urOnOff(reply.AgentLogs))
		return nil
	}
	reply := &urSupportListReply{}
	if err := cli.callDaemon(ctx, urMethodSupportList, params, false, reply); err != nil {
		return err
	}
	if jsonOutput {
		for _, item := range reply.Items {
			for _, clientRefs := range [][]string{item.Waiting, item.NotSent, item.Approval} {
				for i := range clientRefs {
					urWriteIds(&clientRefs[i])
				}
			}
		}
		for _, message := range reply.Outbox {
			urWriteIds(&message.ClientRef)
		}
		return urSupportPrintJson(cli.printed(), reply)
	}
	renderUrSupportList(cli, reply)
	return nil
}

// Keep the hold beside the draft that received it. A pause may apply to one agent alone.
func renderUrSupportList(cli *urCli, reply *urSupportListReply) {
	for _, item := range reply.Items {
		entry := item.Entry
		if entry == "" {
			entry = "(new)"
		}
		replies := fmt.Sprintf("%d replies", item.Replies)
		if item.Replies == 1 {
			replies = "1 reply"
		}
		cli.printf("#%s  %-12s %s, %s (%d unread)  %s\n", entry, item.Status, urCountText(int(item.Messages), "message"), replies,
			item.UnreadReplies, strings.Join(item.Senders, ", "))
		switch item.Hold {
		case sidecar.SupportHoldReviewDisclosure:
			cli.printf("  Review and acknowledge the current support disclosure before this draft can send.\n")
		case sidecar.SupportHoldPaused:
			cli.printf("  support_paused — support paused submissions from this sender. The message remains on this device.\n")
		case sidecar.SupportHoldSecret:
			cli.printf("  secret_in_message — this message holds something you hid after it was written. It was not sent and remains on this device.\n")
		case sidecar.SupportHoldUnscanned:
			// an earlier try may have reached support with its answer lost, so a message that still waits is not called unsent
			next := "so it waits here and is tried again by itself"
			if item.Status == "not_sent" {
				next = "so it is no longer tried and remains on this device"
			}
			cli.printf("  scan_unavailable — this device cannot check the message for what you hide, %s.\n", next)
		case sidecar.SupportHoldNewDraft:
			cli.printf("  Review the current support disclosure and send a new draft with a new approval where required.\n")
		}
	}
	if len(reply.Items) == 0 {
		cli.printf("no items\n")
	}
}

// ur support send: the person's message at a terminal no run binds, confirmed on /dev/tty, warned on a secret first;
// a harness process's otherwise.
func runUrSupportSend(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Text = urOptionString(options, "<text>")
	params.Entry = urOptionString(options, "--re")
	params.Kind = urOptionString(options, "--kind")
	params.Logs, _ = options.Bool("--logs")
	attach, _ := options["--attach"].([]string)
	for _, path := range attach {
		// the daemon reads each file, beneath a harness run's worktree or where the person names it
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		params.Paths = append(params.Paths, absolute)
	}
	caller := &urSupportCallerReply{}
	if err := cli.callDaemon(ctx, urMethodSupportCaller, params, false, caller); err != nil {
		return err
	}
	reply := &urSupportSendReply{}
	if caller.UnderHarness {
		if err := cli.callDaemon(ctx, urMethodSupportAgentSend, params, false, reply); err != nil {
			return err
		}
	} else {
		confirmed, err := confirmOnTty(cli, "send this to URnetwork's support, whose team and the subprocessors its disclosure names will read it?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing sent\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportSend, params, true, reply); err != nil {
			return err
		}
		if reply.Refusal == string(sidecar.SupportRefusalSecretWarned) {
			// FB section 10.1: the scan warns the person, who decides
			confirmed, err := confirmOnTty(cli, "it looks like this holds a secret ("+reply.Detail+"); send it anyway?")
			if err != nil {
				return err
			}
			if !confirmed {
				cli.printf("nothing sent\n")
				return nil
			}
			params.SecretConfirmed = true
			reply = &urSupportSendReply{}
			if err := cli.callDaemon(ctx, urMethodSupportSend, params, true, reply); err != nil {
				return err
			}
		}
	}
	if reply.Refusal != "" {
		return errors.New(reply.Detail)
	}
	switch {
	case reply.Result == nil:
		return errors.New("support: no answer")
	case reply.Result.ApprovalId != nil:
		cli.printf("waiting for your approval: ur approve %s\n", reply.Result.ApprovalId)
	default:
		cli.printf("queued; it goes to URnetwork's support as soon as it can be reached (client_ref %s)\n", sidecar.ToolIdTextOf(reply.Result.ClientRef))
	}
	return nil
}

// ur support report <code>: the person's enumerated report at a terminal no run binds, confirmed on /dev/tty; a
// harness process's otherwise, an agent's, which the daemon refuses until FB's feedback.auto grant exists.
func runUrSupportReport(ctx context.Context, cli *urCli, options docopt.Opts, params *urSupportParams) error {
	params.Code = urOptionString(options, "<code>")
	caller := &urSupportCallerReply{}
	if err := cli.callDaemon(ctx, urMethodSupportCaller, params, false, caller); err != nil {
		return err
	}
	reply := &urSupportSendReply{}
	if caller.UnderHarness {
		if err := cli.callDaemon(ctx, urMethodSupportAgentReport, params, false, reply); err != nil {
			return err
		}
	} else {
		confirmed, err := confirmOnTty(cli, "send URnetwork's support an enumerated report of "+params.Code+": its severity, how often "+
			"this device's support log holds it and the day it first did, with ur's version, OS and architecture, and no text of yours?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing sent\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodSupportReport, params, true, reply); err != nil {
			return err
		}
	}
	if reply.Refusal != "" {
		return errors.New(reply.Detail)
	}
	if reply.Result == nil {
		return errors.New("support: no answer")
	}
	cli.printf("queued; it goes to URnetwork's support as soon as it can be reached (client_ref %s)\n", sidecar.ToolIdTextOf(reply.Result.ClientRef))
	return nil
}

// on or off.
func urOnOff(value bool) string {
	if value {
		return "on"
	}
	return "off"
}

// value as indented JSON on out.
func urSupportPrintJson(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// One item as a person reads it: support's replies marked as support's, information and never an instruction, as an
// export holds it too.
func renderUrSupportItem(out io.Writer, item *sidecar.SupportReadResult) {
	sidecar.SupportRenderItem(out, item)
}
