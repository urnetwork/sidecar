// The managed Google plan's terminal-only sign-in relay (§46.6).
// No code is read from arguments, environment, standard input or a file.
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// Present the whole disclosure first. Use an echo-disabled terminal for
// the code and the same verified machine for both steps. Neither the URL
// nor the code goes to standard output, JSON or the command history.
func runUrPlanGoogle(ctx context.Context, cli *urCli, args *sidecar.DaemonPlanParams, disconnect bool) error {
	if err := urConnectNeedsTty(cli); err != nil {
		return err
	}
	if disconnect {
		if err := urPlanConfirm(cli, "Disconnect Antigravity on this machine?"); err != nil {
			return err
		}
		return cli.callDaemon(ctx, sidecar.DaemonMethodPlanDisconnect, args, true, &struct{}{})
	}
	if err := runUrDisclosuresAck(ctx, cli, args.Network, sidecar.GooglePlanSession); err != nil {
		return err
	}
	if err := urPlanConfirm(cli, "Connect your Google AI plan on this machine?"); err != nil {
		return err
	}
	challenge := &sidecar.GooglePlanChallenge{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPlanConnect, args, true, challenge); err != nil {
		return err
	}
	if challenge.Install != "" {
		cli.printf("Install or update Antigravity on %s with Google's command %s.\n", sidecar.HarnessSanitizeLine(challenge.Host), sidecar.HarnessSanitizeLine(challenge.Install))
		return sidecar.ErrGooglePlanVersion
	}
	if !challenge.NeedsCode {
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Open %s and paste Google's code here. ", sidecar.HarnessSanitizeLine(challenge.Url))
	code, err := tty.readSecretLine()
	defer clear(code)
	fmt.Fprint(tty, "\n")
	if err != nil || len(code) == 0 || challenge.Host == "" {
		return errors.New("Google sign-in was cancelled")
	}
	send := *args
	send.Host, send.Code = challenge.Host, string(code)
	return cli.callDaemon(ctx, sidecar.DaemonMethodPlanConnect, &send, true, &struct{}{})
}
