// ur plan on a desktop. Authorization pages and user codes go straight
// to the controlling terminal. Confirmation never comes from standard input.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// A login is named by the service. Neither a URL nor account credentials
// are accepted in command arguments.
const urPlanUsage = "  ur plan ls [--json] [--network=<net>]\n" +
	"  ur plan connect (chatgpt | grok) [--another] [--network=<net>]\n" +
	"  ur plan disconnect <id> [--network=<net>]\n" +
	"  ur plan background <id> (on | off) [--network=<net>]\n" +
	"  ur plan wait <id> (on | off) [--network=<net>]\n" +
	"  ur plan retry <id> [--network=<net>]\n" + urPlanGatewayUsage

// The daemon and UI share one account projection.
func runUrPlan(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "gateway") {
		return runUrPlanGateway(ctx, cli, options)
	}
	args := &sidecar.DaemonPlanParams{Network: urOptionString(options, "--network")}
	if urOptionBool(options, "ls") {
		views := []*sidecar.PlanView{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanList, args, false, &views); err != nil {
			return err
		}
		if urOptionBool(options, "--json") {
			return printUrComputeJson(cli, views)
		}
		if len(views) == 0 {
			cli.printf("No plans can be connected here.\n")
		}
		for _, view := range views {
			state := string(view.State)
			if view.Reason != "" {
				state += " " + string(view.Reason)
			}
			if limit := view.Limit; limit != nil && 0 < limit.ResetAtMs {
				state += " until " + time.UnixMilli(limit.ResetAtMs).UTC().Format(time.RFC3339)
			} else if limit != nil {
				state += ", no reset time given, tried again at " + time.UnixMilli(limit.RetryAtMs).UTC().Format(time.RFC3339)
			}
			if view.State == sidecar.PlanStateNone {
				cli.printf("%s  not connected\n", sidecar.HarnessSanitizeLine(view.Id))
				continue
			}
			if view.Background {
				state += ", used for runs nobody started"
			}
			cli.printf("%s  %s  %s  exit %s  harnesses %s\n", sidecar.HarnessSanitizeLine(view.Id), sidecar.HarnessSanitizeLine(view.Account),
				sidecar.HarnessSanitizeLine(state), sidecar.HarnessSanitizeLine(string(view.Exit)), sidecar.HarnessSanitizeLine(strings.Join(view.Harnesses, ", ")))
		}
		return nil
	}
	args.Id = urOptionString(options, "<id>")
	if urOptionBool(options, "chatgpt") {
		args.Id = sidecar.PlanIdChatGpt
	}
	if urOptionBool(options, "grok") {
		args.Id = sidecar.PlanIdGrok
	}
	if args.Id != sidecar.PlanIdChatGpt && args.Id != sidecar.PlanIdGrok {
		return errors.New("a plan is chatgpt or grok")
	}
	switch {
	case urOptionBool(options, "disconnect"):
		if err := urPlanConfirm(cli, "Disconnect "+args.Id+" on this device?"); err != nil {
			return err
		}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanDisconnect, args, true, &struct{}{}); err != nil {
			return err
		}
		cli.printf("Disconnected %s.\n", args.Id)
		return nil
	case urOptionBool(options, "background"):
		args.On = urOptionBool(options, "on")
		question := "Stop using your " + args.Id + " plan for runs nobody started?"
		if args.On {
			question = "Let scheduled and automatic runs on this device use your " + args.Id + " plan while you're away? They count toward its limit."
		}
		return urPlanChange(ctx, cli, sidecar.DaemonMethodPlanBackground, args, question)
	case urOptionBool(options, "wait"):
		args.On = urOptionBool(options, "on")
		question := "Ask each time your " + args.Id + " plan reaches its limit?"
		if args.On {
			question = "Always wait when your " + args.Id + " plan reaches its limit?"
		}
		return urPlanChange(ctx, cli, sidecar.DaemonMethodPlanWait, args, question)
	case urOptionBool(options, "retry"):
		return urPlanChange(ctx, cli, sidecar.DaemonMethodPlanRetry, args, "Try your "+args.Id+" plan again now?")
	default:
		args.Another = urOptionBool(options, "--another")
		return urPlanSignin(ctx, cli, args)
	}
}

// One change of a login, confirmed on the controlling terminal.
func urPlanChange(ctx context.Context, cli *urCli, method string, args *sidecar.DaemonPlanParams, question string) error {
	if err := urPlanConfirm(cli, question); err != nil {
		return err
	}
	return cli.callDaemon(ctx, method, args, true, &struct{}{})
}

// An absent terminal and any answer except yes refuse the act.
func urPlanConfirm(cli *urCli, question string) error {
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errors.New("the plan is unchanged")
	}
	return nil
}

// A plan that the signed list doesn't offer asks the person nothing. For
// one it does the notice is first. Read the complete signed disclosure on
// the tty and record acknowledgment of that version before beginning any flow.
func urPlanSignin(ctx context.Context, cli *urCli, args *sidecar.DaemonPlanParams) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	views := []*sidecar.PlanView{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanList, &sidecar.DaemonPlanParams{Network: args.Network}, false, &views); err != nil {
		return err
	}
	if !slices.ContainsFunc(views, func(view *sidecar.PlanView) bool {
		// off with no reason is a login of a plan that left the list
		return view != nil && view.Id == args.Id && (view.State != sidecar.ConnectionStateOff || view.Reason != "")
	}) {
		return fmt.Errorf("a %s plan can't be connected now: ur plan ls shows the ones that can", args.Id)
	}
	if args.Id == sidecar.PlanIdGrok {
		if err := urPlanConfirm(cli, sidecar.PlanGrokNotice+"\nContinue?"); err != nil {
			return err
		}
		args.NoticeAccepted = true
	}
	args.Locale = urDisclosureLocale(cli)
	if err := runUrDisclosuresAck(ctx, cli, args.Network, sidecar.PlanDisclosureId(args.Id)); err != nil {
		return err
	}
	if err := urPlanConfirm(cli, "Connect your "+args.Id+" plan on this device?"); err != nil {
		return err
	}
	if tty, err = cli.openTty(); err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Set once an address may be pasted. From then on this alone reads the terminal, so that a question and a pasted
	// address never take each other's line.
	var typed <-chan string
	endPaste := func() {}
	notified := func(name string, data json.RawMessage) {
		var page sidecar.PlanPresentation
		if name != sidecar.DaemonNotifyPlanSignin || json.Unmarshal(data, &page) != nil || page.Id != args.Id {
			return
		}
		if page.Confirmation != "" && page.Standing != "" && page.New != "" {
			question := fmt.Sprintf("Replace %s with %s on this device?", sidecar.HarnessSanitizeLine(page.Standing), sidecar.HarnessSanitizeLine(page.New))
			yes, err := false, error(nil)
			if typed == nil {
				yes, err = confirmOnTty(cli, question)
			} else {
				endPaste()
				yes, err = urPlanConfirmTyped(ctx, tty, typed, question)
			}
			if err != nil {
				cancel()
				return
			}
			reply := &sidecar.DaemonPlanParams{Network: args.Network, Id: args.Id, Confirmation: page.Confirmation, Replace: yes}
			if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanConfirm, reply, true, &struct{}{}); err != nil {
				cancel()
			}
			return
		}
		target, err := url.Parse(page.Url)
		if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil {
			return
		}
		fmt.Fprintln(tty, "Sign in at", sidecar.HarnessSanitizeLine(page.Url))
		if page.UserCode != "" {
			fmt.Fprintln(tty, "Enter code", sidecar.HarnessSanitizeLine(page.UserCode))
		}
		away := os.Getenv("SSH_CONNECTION") != ""
		if !away && urConnectOpenBrowser(page.Url) != nil {
			away = true
			fmt.Fprintln(tty, "Open this page in your browser.")
		}
		if away && page.RedirectUri != "" && typed == nil {
			typed = urPlanTyped(ctx, tty)
			var pasteCtx context.Context
			pasteCtx, endPaste = context.WithCancel(ctx)
			go urPlanPastedReturn(pasteCtx, tty, typed, page.RedirectUri)
		}
	}
	err = urCallDaemonFollowing(ctx, cli, sidecar.DaemonMethodPlanConnect, args, true, &struct{}{}, notified)
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	notEnded := errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrPlanNotRevoked.Error()
	if err != nil && !notEnded {
		return err
	}
	cli.printf("Connected %s.\n", args.Id)
	if notEnded {
		cli.printf("The company could not be told that the login of the account before it ended. Remove URnetwork in that account's settings.\n")
	}
	return nil
}

// The lines typed on tty, until ctx or the terminal ends.
func urPlanTyped(ctx context.Context, tty urTty) <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		for {
			line, err := tty.readLine()
			if err != nil {
				return
			}
			select {
			case lines <- strings.TrimSpace(line):
			case <-ctx.Done():
				return
			}
		}
	}()
	return lines
}

// confirmOnTty over the lines already being read.
func urPlanConfirmTyped(ctx context.Context, tty urTty, typed <-chan string, question string) (bool, error) {
	fmt.Fprintf(tty, "%s [y/N] ", question)
	select {
	case answer, ok := <-typed:
		if !ok {
			return false, errUrNoTty
		}
		answer = strings.ToLower(answer)
		return answer == "y" || answer == "yes", nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// The person signed in with a browser on another computer, as over SSH: the company's page sends that browser to an
// address on this one, which it can't open. They paste the address, and it is opened here, where the sign-in waits. Any
// other address is refused, and the sign-in still checks what it carries.
func urPlanPastedReturn(ctx context.Context, tty urTty, typed <-chan string, redirectUri string) {
	fmt.Fprintln(tty, "If that browser is on another computer, it ends on a page that doesn't load. Paste that page's address here:")
	for {
		address, ok := "", false
		select {
		case address, ok = <-typed:
		case <-ctx.Done():
		}
		if !ok {
			return
		}
		if address == "" {
			continue
		}
		if !strings.HasPrefix(address, redirectUri+"?") {
			fmt.Fprintln(tty, "That isn't the page's address. It starts with", sidecar.HarnessSanitizeLine(redirectUri))
			continue
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			fmt.Fprintln(tty, "That address doesn't read. Copy it whole.")
			continue
		}
		// straight to this computer, past any proxy
		client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(request)
		if err != nil && ctx.Err() != nil {
			return
		}
		if err != nil {
			fmt.Fprintln(tty, "The sign-in isn't waiting any more. Run the command again.")
			return
		}
		response.Body.Close()
		return
	}
}
