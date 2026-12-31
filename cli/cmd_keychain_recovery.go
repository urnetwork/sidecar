// ur keychain recovery-rotate [--compromise] (§5.9's Recovery code, D-CORE-10, D-CORE-13, CORE-M2-05): draws a new
// recovery code for this device's member, has the daemon sign its RecoveryBind or RecoveryRebind once the person
// confirms on /dev/tty, and shows the code's 12 words on the terminal, once. ur draws the code and derives its keys
// itself: the daemon is asked for what the genesis_sig signs (keychain.recovery_anchor) and handed only the two
// public keys and that signature (keychain.recovery_bind, a Confirm method, for which the person also unlocks this
// computer where the log asks for no presence key), so no word, code or private key
// crosses the control socket, reaches the daemon, stdout or a file. The words are written to the terminal only after
// the daemon signed the binding, since a code whose binding was refused binds nothing.
//
// Afterwards the old code admits nothing and gets no new wrap, and opens only what was wrapped to it before, which
// the command says with §5.9's backup rule. With --compromise the rebind's reason makes each repo's next rotation a
// remove rotation with a path epoch (§10.8), and the command lists the member's devices to review, this one, the
// rebind's signer, last (g0-recheck-2-compromise-rebind-backups #1): each is revoked with ur devices revoke
// --compromise, which is CORE-M3-04's.

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecoveryMethods)
}

// A daemon target whose person has a recovery code: ur's own, or a test's stand-in.
type urRecoveryTarget interface {
	recoveryMethods() []*sidecar.DaemonMethod
}

// The daemon's own.
func (self *urDaemonNetwork) recoveryMethods() []*sidecar.DaemonMethod {
	if self.daemon == nil {
		return sidecar.DaemonRecoveryMethods(nil)
	}
	return self.daemon.RecoveryMethods()
}

// The recovery methods over target, when it runs a Sidecar: ur keychain recovery-rotate's and recovery-bind's, and ur
// login --recover's.
func urRecoveryMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	recovery, ok := target.(urRecoveryTarget)
	if !ok {
		return nil
	}
	return recovery.recoveryMethods()
}

// Draws the code, has the daemon sign its binding on a yes, and shows the words on the terminal.
func runUrKeychainRecoveryRotate(ctx context.Context, cli *urCli, options docopt.Opts) error {
	compromise, _ := options.Bool("--compromise")
	network := urOptionString(options, "--network")
	anchor := &sidecar.DaemonRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	noCode, waits := urRecoveryCodeStanding(ctx, cli, network)
	if noCode {
		fmt.Fprintf(tty, "This makes your recovery code for this network: 12 words that let you back in when you have no device left.\n%s\n", sidecar.RecoveryBackupRule)
	} else {
		fmt.Fprintf(tty, "This replaces your recovery code for this network. The old code will admit no new device and open nothing new.\n"+
			"Where a compromise revocation voided your code, you have none in effect until this one lands.\n%s\n", sidecar.RecoveryBackupRule)
	}
	if waits {
		fmt.Fprintf(tty, "A code of yours already waits for an admin's approval. A new one takes its place: the words that wait now never work then.\n")
	}
	if compromise {
		fmt.Fprintf(tty, "As a compromise rotation, every repo you read re-keys at its next rotation, and you should then revoke each device the old code's holder may have reached.\n")
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, "rotate the recovery code?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	return drawUrRecoveryCode(ctx, cli, network, anchor, compromise)
}

// Whether network, the daemon's only one where none is named, says that its person has no recovery code, and that one waits
// to be approved. False where it doesn't say.
func urRecoveryCodeStanding(ctx context.Context, cli *urCli, network string) (none bool, waits bool) {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return false, false
	}
	networks := slices.DeleteFunc(status.Networks, func(one urNetworkStatus) bool {
		return network != "" && !sidecar.ToolIdNames(network, one.NetworkId) && one.Name != network
	})
	if len(networks) != 1 {
		return false, false
	}
	standing := networks[0].Standing
	return standing != nil && standing.NoCode, standing != nil && standing.CodeWaits
}

// Draws a code after its person's yes, has the daemon bind it, and shows its words once, on the terminal.
func drawUrRecoveryCode(ctx context.Context, cli *urCli, network string, anchor *sidecar.DaemonRecoveryAnchorReply, compromise bool) error {
	code, err := sidecar.NewRecoveryCode(rand.Reader)
	if err != nil {
		return err
	}
	words, err := code.Words()
	if err != nil {
		code.Erase()
		return err
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	params := &sidecar.DaemonRecoveryBindParams{
		DaemonRecoveryScope: sidecar.DaemonRecoveryScope{Network: network},
		SigningPublicKey:    keys.SigningPublicKey(),
		XwingPublicKey:      keys.XwingPublicKey(),
		GenesisSig:          genesisSig,
		Compromise:          compromise,
	}
	keys.Erase()
	if err != nil {
		return err
	}
	reply, err := bindUrRecoveryCode(ctx, cli, params)
	if err != nil {
		// nothing was signed: the code binds nothing and is not shown
		return err
	}

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Your new recovery code, shown this once. Write it down and keep it apart from this device:\n\n")
	for row := 0; row < len(words); row += 4 {
		fmt.Fprintf(tty, "  %s\n", strings.Join(words[row:min(row+4, len(words))], " "))
	}
	fmt.Fprintf(tty, "\n")
	// a first code and one bound after a void replace none (QD-1034): there is no old code to keep
	keep := " Keep the old code until"
	if len(reply.PreviousKeySha256) == 0 {
		keep = " It replaces no code: you have none in effect until"
	}
	switch {
	case len(reply.ProposalId) != 0:
		fmt.Fprintf(tty, "This code doesn't count yet. An Owner or Admin has to approve it, and nobody approves their own: ur admin changes sign %x on their device.%s they do.\n", reply.ProposalId, keep)
		proposalId := hex.EncodeToString(reply.ProposalId)
		if waits := urOwnProposal(ctx, cli, network, func(item *urApprovalItem) bool { return item.ProposalId == proposalId }); waits != nil {
			fmt.Fprintln(tty, sidecar.HarnessSanitizeLine(waits.Text))
		}
	case reply.Pending:
		fmt.Fprintf(tty, "The binding is signed and its post is still going.%s ur status shows it landed.\n", keep)
	default:
		fmt.Fprintf(tty, "The binding landed at position %d.\n", reply.Position)
	}
	if compromise {
		fmt.Fprintf(tty, "Review each device of yours and revoke any the old code's holder may have reached, this device last, from a replacement:\n")
		for _, device := range reply.Devices {
			if !device.This {
				fmt.Fprintf(tty, "  ur devices revoke %s --compromise    (%s)\n", device.SidecarId, device.State)
			}
		}
	}
	if reply.RewrapPending || reply.Pending || len(reply.ProposalId) != 0 {
		fmt.Fprintln(tty, "Existing repo keys are still being wrapped for this code.")
		if len(reply.PreviousKeySha256) != 0 {
			fmt.Fprintln(tty, "Keep your previous code until the wraps complete.")
		}
		cli.printf("recovery code change pending\n")
	} else {
		cli.printf("recovery code rotated\n")
	}
	return nil
}

// ur keychain recovery-bind (D-CORE-25, §5.9's Recovery code on Community): binds the member's existing recovery code
// of this network in this island's log. ur reads the 12 words from /dev/tty with echo off, as ur login --recover does,
// derives the same two keys, signs this island's genesis_sig itself, erases the code and keys, and hands the daemon
// only the public keys and that signature (keychain.recovery_bind, a Confirm method), which signs the island's
// RecoveryBind. No word is ever shown or sent, so one code serves every island of the network.
func runUrKeychainRecoveryBind(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	anchor := &sidecar.DaemonRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil {
		return err
	}
	return bindExistingRecoveryCode(ctx, cli, network, anchor)
}

// Reads the code, signs the anchor's genesis_sig with its keys and has the daemon sign the binding, in the network the
// anchor was read of.
func bindExistingRecoveryCode(ctx context.Context, cli *urCli, network string, anchor *sidecar.DaemonRecoveryAnchorReply) error {
	text, err := readRecoveryCodeFromTty(cli)
	if err != nil {
		return err
	}
	code, err := sidecar.ParseRecoveryCode(string(text))
	clear(text)
	if err != nil {
		return err
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	params := &sidecar.DaemonRecoveryBindParams{
		DaemonRecoveryScope: sidecar.DaemonRecoveryScope{Network: network},
		SigningPublicKey:    keys.SigningPublicKey(),
		XwingPublicKey:      keys.XwingPublicKey(),
		GenesisSig:          genesisSig,
	}
	keys.Erase()
	if err != nil {
		return err
	}
	reply, err := bindUrRecoveryCode(ctx, cli, params)
	if err != nil {
		return err
	}
	switch {
	case len(reply.ProposalId) != 0:
		cli.printf("this recovery code doesn't count yet: an Owner or Admin has to approve it, and nobody approves their own, with ur admin changes sign %x\n", reply.ProposalId)
		urPrintProposalWaits(ctx, cli, network, hex.EncodeToString(reply.ProposalId))
	case reply.Pending || reply.RewrapPending:
		cli.printf("recovery code bound, pending\n")
	default:
		cli.printf("recovery code bound at position %d\n", reply.Position)
	}
	return nil
}

// ur login's offer of a recovery code to a person who has none here, on /dev/tty: first to bind the one they have
// (D-CORE-25), then to draw a new one, as the apps' first page does. network is the one signed in to, standing is
// showUrLoginStanding's. A daemon that does not answer the anchor yet (no Genesis anchored) offers nothing, and ur status
// names the command. The login stands whatever comes of it.
func offerUrRecoveryCode(ctx context.Context, cli *urCli, network string, standing *urNetworkStanding) error {
	anchor := &sidecar.DaemonRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil {
		return nil
	}
	none := standing != nil && standing.NoCode && !standing.CodeWaits
	if !none && !anchor.OfferIslandBind {
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return nil
	}
	defer tty.Close()
	if anchor.OfferIslandBind {
		fmt.Fprintf(tty, "This device keeps its own store for this network, whose log holds no recovery code of yours.\n"+
			"If you already have this network's 12-word recovery code, bind it here so one code serves every device.\n")
		confirmed, err := confirmOnTty(cli, "bind your existing recovery code?")
		if err == nil && confirmed {
			err = bindExistingRecoveryCode(ctx, cli, network, anchor)
			if refused := (*urRecoveryUnlockError)(nil); errors.As(err, &refused) {
				// the login stands without a code
				cli.printf("%s\n", refused)
				return nil
			}
			return err
		}
		if err != nil || !none {
			cli.printf("no recovery code bound here: ur keychain recovery-bind binds an existing one, ur keychain recovery-rotate makes a new one\n")
			return nil
		}
	}
	fmt.Fprintf(tty, "%s.\n", strings.ToUpper(urNoRecoveryCodeWords[:1])+urNoRecoveryCodeWords[1:])
	if standing.OwnStore {
		fmt.Fprintf(tty, "%s\n", urOwnStoreCodeWords)
	}
	confirmed, err := confirmOnTty(cli, "get your 12 words now?")
	if err == nil && confirmed {
		if err = drawUrRecoveryCode(ctx, cli, network, anchor, false); err == nil {
			return nil
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(err.Error()))
	}
	cli.printf("you have no 12 words yet: ur keychain recovery-rotate makes them\n")
	return ctx.Err()
}

// A binding that nobody unlocked this computer for: nothing was signed, and no code counts that did not before.
type urRecoveryUnlockError struct {
	reason sidecar.PersonUnlockReason
}

func (self *urRecoveryUnlockError) Error() string {
	text := "no recovery code was bound: " + urKeyUnlockRefusalWords(self.reason)
	switch {
	case self.reason == sidecar.PersonUnlockNotInstalled:
		text += ". Install it, then get your 12 words: ur keychain recovery-rotate"
	case self.reason == sidecar.PersonUnlockNotSetUp:
		text += ". Set one, then get your 12 words: ur keychain recovery-rotate"
	case self.reason.Unavailable():
		text += ". You can make one in the URnetwork app on another device of yours"
	}
	return text
}

// Has the daemon sign the binding of a code by its public half, once the person unlocked this computer for it
// (*urRecoveryUnlockError where they did not), or answered their presence key's prompt where the log asks for one.
func bindUrRecoveryCode(ctx context.Context, cli *urCli, params *sidecar.DaemonRecoveryBindParams) (*sidecar.DaemonRecoveryBindReply, error) {
	reply := &sidecar.DaemonRecoveryBindReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodRecoveryBind, params, reply); err != nil {
		return nil, err
	}
	if reason, ok := strings.CutPrefix(reply.RefusalCode, sidecar.DaemonRecoveryUnlockPrefix); ok {
		return nil, &urExitError{code: urExitFailed, err: &urRecoveryUnlockError{reason: sidecar.PersonUnlockReason(reason)}}
	}
	if reply.RefusalCode != "" {
		return nil, fmt.Errorf("no recovery code was bound: %s", reply.RefusalCode)
	}
	return reply, nil
}
