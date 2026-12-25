// The keychain's commands (§5.9's Pass, R-CORE-7, plan-CORE-cli-ui-missing #2): ur unlock opens U with the pass, or by
// the key store where no pass is set, ur lock drops U and every R_n from memory as auto-lock does, ur keychain pass
// rewraps U under a new pass, and ur keychain rotate rotates U and every R_n. Every pass is read from /dev/tty with echo
// off, never argv, the environment or stdin, and approves nothing. ur keychain recovery-rotate and recovery-bind are
// cmd_keychain_recovery.go's.

package main

import (
	"context"
	"errors"

	"github.com/docopt/docopt-go"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "unlock",
		usage:   "  ur unlock",
		summary: "open the keychain, with its pass read from the terminal where one is set",
		run:     runUrUnlock,
	})
	registerUrCommand(&urCommand{
		name:    "lock",
		usage:   "  ur lock",
		summary: "drop every key from the daemon's memory now",
		run:     runUrLock,
	})
	registerUrCommand(&urCommand{
		name:    "keychain",
		usage:   "  ur keychain pass\n  ur keychain rotate\n  ur keychain recovery-rotate [--compromise] [--network=<network>]\n  ur keychain recovery-bind [--network=<network>]",
		summary: "change the keychain's pass, rotate its keys, replace the recovery code, or bind an existing one",
		run:     runUrKeychain,
	})
}

func runUrUnlock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	// a keychain its key store opens has no pass until ur keychain pass sets one, and then Enter reads the key store
	pass, err := readPassOrNoneFromTty(cli, "Press Enter alone if no pass is set.\npass: ")
	if err != nil {
		return err
	}
	defer clear(pass)
	return cli.callDaemon(ctx, urMethodUnlock, &urPassParams{Pass: pass}, false, nil)
}

func runUrLock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return cli.callDaemon(ctx, urMethodLock, nil, false, nil)
}

func runUrKeychain(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if recoveryBind, _ := options.Bool("recovery-bind"); recoveryBind {
		return runUrKeychainRecoveryBind(ctx, cli, options)
	}
	if recoveryRotate, _ := options.Bool("recovery-rotate"); recoveryRotate {
		return runUrKeychainRecoveryRotate(ctx, cli, options)
	}
	if rotate, _ := options.Bool("rotate"); rotate {
		pass, err := readPassOrNoneFromTty(cli, "Press Enter alone if no pass is set.\npass: ")
		if err != nil {
			return err
		}
		defer clear(pass)
		return cli.callDaemon(ctx, urMethodKeychainRotate, &urPassParams{Pass: pass}, false, nil)
	}
	// a keychain its key store opened has no pass until this sets the first, and then there is none to type
	oldPass, err := readPassOrNoneFromTty(cli, "Press Enter alone if no pass is set yet.\ncurrent pass: ")
	if err != nil {
		return err
	}
	defer clear(oldPass)
	newPass, err := readPassFromTty(cli, "new pass: ")
	if err != nil {
		return err
	}
	defer clear(newPass)
	again, err := readPassFromTty(cli, "new pass again: ")
	if err != nil {
		return err
	}
	defer clear(again)
	if string(again) != string(newPass) {
		return errors.New("the new passes differ")
	}
	return cli.callDaemon(ctx, urMethodKeychainPass, &urPassChangeParams{OldPass: oldPass, NewPass: newPass}, false, nil)
}
