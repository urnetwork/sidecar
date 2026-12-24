// ur keychain open-vault: opens the person's vault on a device of theirs that is let in and was given no key of it, by
// their recovery code (Sidecar.OpenVaultWithCode; owner decision 1180). The 12 words come from /dev/tty alone, with echo
// off, never argv, the environment or stdin, and cross the control socket once, to a Confirm method.

package main

import (
	"context"
	"errors"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return sidecar.DaemonRecoveryVaultMethods()
	})
}

// What each refusal means, for the person.
var urVaultCodeRefusals = map[string]string{
	sidecar.VaultCodeWords:      "a recovery code is 12 words of its own list: one of these isn't, or one is missing",
	sidecar.VaultCodeChecksum:   "these words don't belong together: check each of them",
	sidecar.VaultCodeNotCurrent: "this isn't your recovery code in effect: it is another one, or it was replaced",
	sidecar.VaultCodeDevice:     "this device isn't one of your own that is let in: see ur status",
	sidecar.VaultCodeNotApproved: "approve this device on one of your other devices. If you have none left, sign out here (ur logout), " +
		"sign in again and enter your 12 words (ur login --recover)",
	sidecar.VaultCodeNoKey:    "no copy of your storage's key is kept for this code: open another of your devices, which gives this one the key",
	sidecar.VaultCodeNotReady: "this device isn't ready: sign it in, or finish ur login --recover, and try again",
}

func runUrKeychainOpenVault(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	words, err := readRecoveryCodeFromTty(cli)
	if err != nil {
		return err
	}
	defer clear(words)
	reply := &sidecar.DaemonRecoveryOpenVaultReply{}
	params := &sidecar.DaemonRecoveryOpenVaultParams{Network: network, Words: words}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodRecoveryOpenVault, params, true, reply); err != nil {
		return err
	}
	if reply.Refusal != "" {
		text, ok := urVaultCodeRefusals[reply.Refusal]
		if !ok {
			text = reply.Refusal
		}
		return errors.New(text)
	}
	cli.printf("your private storage is open on this device\n")
	return nil
}
