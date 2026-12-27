// ur login --recover (§5.6's genesis row, §7.9's Recovery, plan-CORE-cli-ui-missing #5, CORE-M2-06): a member's new
// device holding only the member's recovery code. When the daemon holds no client yet, ur logs in as ur login does, a
// device whose keys are lost starting over first (cmd_login_start_over.go), so the device holds an unadmitted client of
// the member; then it reads the 12 words from /dev/tty alone, with echo off as the pass is read, never argv, the
// environment or stdin, and hands them to the daemon's recovery.recover, a Confirm method, which derives the code's
// keys, uses them and erases them (Sidecar.RecoverWithCode). It prints where the recovery stands: filed and waiting on
// an admin's cosign or on the recovery window, admitted and waiting on the config group's key, recovered, or stopped at
// a failed anchor. A recovery that waits is run again once its admission lands, with the code typed again, since no
// device keeps it. The code goes to the network just signed in to, or with --network to that one of several the daemon
// hosts. Once recovered, ur offers ur keychain recovery-rotate on the terminal: the code was typed into this device.
// Where the member has no code in effect, as once a compromise revocation voided it (QD-1034), the refusal says what is
// left: a fresh code bound from a device the revocation does not cover, or an admin's admission, parked for owner-bound
// repos (owner decision 126).
//
// The words cross the control socket once, as the pass does, and the daemon's reply holds no secret (the reply walk).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// What is left to a member with no recovery code in effect (§7.9's cascade, QD-1034; owner decision 126), after the
// refusal's own text.
const urRecoveryNoBindingAdvice = "no code admits a device for this member now. On a device of the member's that the revocation does not cover, " +
	"ur keychain recovery-rotate binds a fresh code; or an admin admits this device, " +
	"which reads no owner-bound repo until a consented device of the repo's owner approves it"

// The 12 words from the terminal, echo off, never stdin. The caller zeroes them.
func readRecoveryCodeFromTty(cli *urCli) ([]byte, error) {
	tty, err := cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	words, err := tty.readSecretLine("recovery code (12 words): ")
	fmt.Fprint(tty, "\n")
	if err != nil {
		return nil, err
	}
	if len(words) == 0 {
		return nil, errors.New("no recovery code was typed")
	}
	return words, nil
}

// Logs in first where the daemon holds no client, reads the code from the terminal, recovers, and offers a new code
// once recovered.
func runUrLoginRecover(ctx context.Context, cli *urCli, options docopt.Opts) error {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return err
	}
	network, state := urOptionString(options, "--network"), status.State
	for _, hosted := range status.Networks {
		if network != "" && (network == hosted.Name || network == hosted.NetworkId.String()) {
			// the network's own: the state above is the first one's
			state = hosted.State
		}
	}
	if state == "" || state == string(sidecar.SidecarStateUnenrolled) {
		// the device holds an unadmitted client of the member first (§7.9's before row)
		if cli.login == nil {
			return errors.New("ur login --recover needs ur-cli to log in, which is not built yet: enroll with ur connect --token, then run ur login --recover")
		}
		// a device whose keys are lost starts over as a new one, as with ur login: without it the daemon refuses the
		// enrollment, and a person who holds only the code is left with no way in
		lost, err := confirmUrStartOver(ctx, cli, network)
		if err != nil {
			return err
		}
		if cli.loginNetwork, err = urLoginNetwork(ctx, cli, lost, network); err != nil {
			return err
		}
		authKey, drop, err := cli.login(ctx, cli, nil)
		// the OAuth token goes before anything else runs: only the single-use key outlives it
		if drop != nil {
			drop()
		}
		if err != nil {
			return err
		}
		if lost != nil {
			if err := startUrOver(ctx, cli, lost); err != nil {
				return err
			}
			network = lost.NetworkId.String()
		}
		if _, err := enrollThroughDaemon(ctx, cli, &urEnrollParams{AuthKey: authKey, Network: network}); err != nil {
			return err
		}
		// as ur login's offers: a daemon that hosts another network too refuses a code that names none
		enrolled := &urLoginAdmissionReply{}
		if err := cli.callDaemon(ctx, urMethodLoginAdmission, nil, false, enrolled); err == nil {
			network = enrolled.NetworkId.String()
		}
	}

	words, err := readRecoveryCodeFromTty(cli)
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonRecoverReply{}
	err = cli.callDaemon(ctx, sidecar.DaemonMethodRecoveryRecover, &sidecar.DaemonRecoverParams{DaemonRecoveryScope: sidecar.DaemonRecoveryScope{Network: network}, Words: words}, true, reply)
	clear(words)
	if err != nil {
		if strings.Contains(err.Error(), sidecar.ErrSidecarRecoveryNoBinding.Error()) {
			return fmt.Errorf("%w: %s", err, urRecoveryNoBindingAdvice)
		}
		return err
	}

	switch sidecar.SidecarRecoveryPhase(reply.Phase) {
	case sidecar.SidecarRecoveryPending:
		switch {
		case 0 < reply.ActivatesAfterMs:
			cli.printf("recovery filed as proposal %x: %s; it can activate from %s\n", reply.StatementId, reply.Waiting,
				time.UnixMilli(reply.ActivatesAfterMs).UTC().Format(time.RFC3339))
		case reply.Proposal:
			cli.printf("recovery filed as proposal %x: %s\n", reply.StatementId, reply.Waiting)
		default:
			cli.printf("recovery filed: %s\n", reply.Waiting)
		}
		cli.printf("once the admission lands, run ur login --recover again and type the code: no device keeps it\n")
	case sidecar.SidecarRecoveryAdmitted:
		if reply.Error != "" {
			cli.printf("admitted; the recovery check could not run: %s\n", reply.Error)
		} else {
			cli.printf("%s; run ur login --recover again once it arrives\n", reply.Waiting)
		}
	case sidecar.SidecarRecoveryStopped:
		return fmt.Errorf("recovery stopped: this network's config does not chain to the genesis your code signed, so this device does nothing more there: %s", reply.Error)
	case sidecar.SidecarRecoveryAnchored:
		cli.printf("recovered: this device is admitted and anchored to the network your code was bound in\n")
		for _, repo := range reply.Repos {
			if repo.Waiting != "" {
				cli.printf("  repo %s waits: %s\n", repo.RepoId, repo.Waiting)
			}
		}
		if reply.Waiting != "" {
			cli.printf("%s\n", reply.Waiting)
		}
		if reply.Error != "" {
			cli.printf("the recovery's pass stopped short and runs again with ur login --recover: %s\n", reply.Error)
		}
	default:
		return fmt.Errorf("the daemon answered a recovery phase %q", reply.Phase)
	}

	if !reply.OfferRotate {
		return nil
	}
	confirmed, err := confirmOnTty(cli, "this code was typed into this device: set a new recovery code now?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("run ur keychain recovery-rotate to replace the code\n")
		return nil
	}
	options["--network"] = network
	return runUrKeychainRecoveryRotate(ctx, cli, options)
}
