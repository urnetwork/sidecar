// The keychain's commands (§5.9's Pass, R-CORE-7, plan-CORE-cli-ui-missing #2): ur unlock opens U by the key store,
// or with the pass where that can't, ur lock drops U and every R_n from memory as auto-lock does, ur keychain pass
// rewraps U under a new pass, and ur keychain rotate rotates U and every R_n. Every pass is read from /dev/tty with
// echo off, never argv, the environment or stdin, and approves nothing. ur keychain recovery-rotate and recovery-bind
// are cmd_keychain_recovery.go's, open-vault cmd_keychain_vault.go's.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "unlock",
		usage:   "  ur unlock",
		summary: "open the keychain, with its pass where no key store holds the key",
		run:     runUrUnlock,
	})
	registerUrCommand(&urCommand{
		name:    "lock",
		usage:   "  ur lock",
		summary: "drop every key from the daemon's memory now",
		run:     runUrLock,
	})
	registerUrCommand(&urCommand{
		name: "keychain",
		usage: "  ur keychain pass\n  ur keychain rotate\n  ur keychain recovery-rotate [--compromise] [--network=<network>]\n  ur keychain recovery-bind [--network=<network>]\n  ur keychain open-vault [--network=<name>]\n" +
			"  ur keychain recover [--network=<name>]\n  ur keychain start-over [--undo] [--network=<name>]",
		summary: "change the keychain's pass, rotate its keys, replace the recovery code, bind an existing one, open your private storage here with it, or get back into a network whose keys were lost",
		run:     runUrKeychain,
	})
}

func runUrUnlock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	// a key store that holds the key opens it with no pass, asking the person itself where they sit at this screen
	params := &urPassParams{Dialog: cli.getenv("DISPLAY") != "" || cli.getenv("WAYLAND_DISPLAY") != ""}
	err = urCallDaemonFollowing(ctx, cli, urMethodUnlock, params, false, nil, func(method string, params json.RawMessage) {
		if method == urNotificationKeyStoreDialog {
			fmt.Fprintln(cli.stderr, "Your desktop's keyring asks you to open it, in a window of its own.")
		}
	})
	if err == nil {
		return unlockUrLostNetworks(ctx, cli, false)
	}
	if strings.Contains(err.Error(), sidecar.ErrDaemonUnlockRefused.Error()) {
		return err
	}
	status := &urStatusReply{}
	if statusErr := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); statusErr != nil {
		return statusErr
	}
	if !status.PassOpens && status.KeyStore != string(osKeyStorePass) {
		// no pass is set, so none would open it
		return err
	}
	if line := osKeyStoreWaitLine(osKeyStoreKind(status.KeyStore), osKeyStoreWait(status.KeyStoreWait), status.PassOpens); line != "" {
		fmt.Fprintln(cli.stderr, line)
	}
	if err := askUrUnlockPass(ctx, cli); err != nil {
		return err
	}
	return unlockUrLostNetworks(ctx, cli, true)
}

var errUrPassOpensNone = errors.New("that pass is right for another lost key, and opened none of these networks")

func askUrUnlockPass(ctx context.Context, cli *urCli) error {
	pass, err := readPassFromTty(cli, "pass: ")
	if err != nil {
		return err
	}
	defer clear(pass)
	return cli.callDaemon(ctx, urMethodUnlock, &urPassParams{Pass: pass}, false, nil)
}

// With the keychain open, a network that a lost key left can still wait for the pass set back then (§5.9), which may not
// be today's, so it is asked for by itself, and again where another lost key had another pass. They are named by id, as in
// ur status: a network's name is sealed with its keys. An older daemon names none. A pass that opens none of them, as that
// of another lost key which only a kept device still needs, ends it, though the daemon takes it. Its end says that ur is
// open, and to a person who was asked for no pass why.
func unlockUrLostNetworks(ctx context.Context, cli *urCli, passTyped bool) error {
	opened := func(status *urStatusReply) {
		if !passTyped && status.KeyStore != "" && status.KeyStore != string(osKeyStorePass) && status.KeyStoreWait == "" {
			fmt.Fprintln(cli.stderr, "ur is open. Its key is kept on this computer, so it asks for no pass.")
			return
		}
		fmt.Fprintln(cli.stderr, "ur is open.")
	}
	var asked []sidecar.Id
	for {
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			opened(&urStatusReply{})
			return nil
		}
		networkIds := status.lostPassNetworks()
		if len(networkIds) == 0 {
			opened(status)
			return nil
		}
		if slices.Equal(networkIds, asked) {
			return errUrPassOpensNone
		}
		asked = networkIds
		fmt.Fprintln(cli.stderr, "ur is open. The keys of these networks were lost, and the pass you had then opens them:")
		for _, networkId := range networkIds {
			fmt.Fprintf(cli.stderr, "  %s\n", networkId)
		}
		if err := askUrUnlockPass(ctx, cli); err != nil {
			return err
		}
		passTyped = true
	}
}

func runUrLock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return cli.callDaemon(ctx, urMethodLock, nil, false, nil)
}

func runUrKeychain(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if openVault, _ := options.Bool("open-vault"); openVault {
		return runUrKeychainOpenVault(ctx, cli, options)
	}
	if recovers, _ := options.Bool("recover"); recovers {
		return runUrKeychainRecover(ctx, cli, options)
	}
	if startOver, _ := options.Bool("start-over"); startOver {
		if urOptionBool(options, "--undo") {
			return runUrKeychainStartOverUndo(ctx, cli, options)
		}
		return runUrKeychainStartOver(ctx, cli, options)
	}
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
		return cli.callDaemon(ctx, urMethodKeychainRotate, &urPassParams{Pass: pass}, true, nil)
	}
	// a keychain its key store opened has no pass until this sets the first, and then there is none to type
	oldPass, err := readPassOrNoneFromTty(cli, "Press Enter alone if no pass is set yet.\ncurrent pass: ")
	if err != nil {
		return err
	}
	defer clear(oldPass)
	cli.printf("The new pass opens all of ur's keys on this device. Keep it to yourself.\n")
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
	reply := &urPassChangeReply{}
	if err := cli.callDaemonUnlocking(ctx, urMethodKeychainPass, &urPassChangeParams{OldPass: oldPass, NewPass: newPass}, reply); err != nil {
		return err
	}
	if reply.Refused != "" {
		return &urExitError{code: urExitFailed, err: errors.New("no pass was set: " + urKeyUnlockRefusalWords(reply.Refused))}
	}
	return nil
}

// Why an act on ur's keys was not done, for the person, where the words for a login (urUnlockReasonWords) do not fit.
func urKeyUnlockRefusalWords(reason sidecar.PersonUnlockReason) string {
	switch reason {
	case sidecar.PersonUnlockOtherAsked:
		return "another program asked for an unlock at the same moment, so ur took neither"
	case sidecar.PersonUnlockEnded:
		return "ur was locked or closed meanwhile"
	}
	if words, ok := urUnlockReasonWords[reason]; ok {
		return words
	}
	return string(reason)
}
