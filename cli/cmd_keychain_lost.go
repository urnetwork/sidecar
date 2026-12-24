// ur keychain recover and ur keychain start-over: the two ways back into a network whose keys this computer lost (§5.9's
// single-network recovery, QD-1764), over the daemon's keychain.recover and keychain.start_over, which hold the rules.
//
//	ur keychain recover [--network=<name>]       opens the network again with its recovery code, typed on /dev/tty with
//	                                             echo off as ur login --recover takes it
//	ur keychain start-over [--network=<name>]    gives the lost device up, after two answers on /dev/tty, so that ur login
//	                                             can add this computer as a new one
//
// Each acts on one network. With several lost, --network says which. Where the pass set before still opens one, ur unlock
// takes it (cmd_keychain.go), and status, doctor and start-over's question name that way first: it loses nothing.

package main

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	errUrKeysNotLost     = errors.New("this computer has lost no network's keys. If the keychain is locked, run ur unlock")
	errUrKeysLostSeveral = errors.New("this computer has lost the keys of several networks. Name one with --network, as ur status shows them")
	// No refusal of these says what the typed words were.
	errUrRecoveryCodeWrong = errors.New("this isn't the recovery code of your membership in this network. Check the words and their order, and that it is your newest code")
	errUrRecoveryCodeNone  = errors.New("no recovery code can open this network's keys on this computer. ur keychain start-over adds the computer as a new device")
	errUrKeysNoMember      = errors.New("an older ur set this computer up and didn't record whose device it is, so ur can neither recover its keys nor start over")
	errUrKeysOtherMember   = errors.New("these keys belong to another person of the network. Only they can get them back or start over")
	errUrKeysLimited       = errors.New("too many wrong tries. Try again in 10 minutes")
	errUrKeysLocked        = errors.New("this computer's key store is locked. Unlock it and run this again")
	errUrStartOverUnsaved  = errors.New("ur couldn't save this on the disk. Restart ur, and ur status says whether the old device is given up")
	errUrKeysCopied        = errors.New("ur's files on this computer were copied or restored, so their keys can't come back here. ur login --replace adds the computer as a new device")
)

// The network to act on, --network's or the one whose keys are lost, and whose device this was in it. passOpens says that
// the pass set back then still opens it (ur unlock), which loses nothing.
func urLostKeysScope(ctx context.Context, cli *urCli, options docopt.Opts) (scope *sidecar.DaemonRecoveryScope, passOpens bool, err error) {
	scope = &sidecar.DaemonRecoveryScope{Network: urOptionString(options, "--network")}
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return nil, false, err
	}
	lost := slices.DeleteFunc(slices.Clone(status.Networks), func(network urNetworkStatus) bool {
		// a lost network's name lies sealed with its keys, so --network can name it by id alone
		return network.Reason != string(sidecar.SidecarReasonKeystoreLost) || scope.Network != "" && scope.Network != network.NetworkId.String()
	})
	switch {
	case scope.Network != "":
	case len(lost) == 0:
		return nil, false, errUrKeysNotLost
	case 1 < len(lost):
		return nil, false, errUrKeysLostSeveral
	default:
		scope.Network = lost[0].NetworkId.String()
	}
	passOpens = len(lost) == 1 && lost[0].LostPassOpens
	enrollment := &sidecar.SidecarEnrollment{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSidecarEnrollment, &urNetworkParams{Network: scope.Network}, false, enrollment); err != nil {
		return nil, false, err
	}
	if enrollment.MemberId == "" {
		return nil, false, errUrKeysNoMember
	}
	scope.ExpectedMemberId = enrollment.MemberId
	return scope, passOpens, nil
}

func runUrKeychainRecover(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, _, err := urLostKeysScope(ctx, cli, options)
	if err != nil {
		return err
	}
	words, err := readRecoveryCodeFromTty(cli)
	if err != nil {
		return err
	}
	defer clear(words)
	reply := &sidecar.DaemonKeychainRecoverReply{}
	params := &sidecar.DaemonKeychainRecoverParams{DaemonRecoveryScope: *scope, Words: words}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainRecover, params, true, reply); err != nil {
		return urKeysLostError(err)
	}
	cli.printf("your keys are back, and this computer is the same device as before\n")
	return nil
}

// What a person reads before they give the lost device up. Whether anybody could let the new one in stands in the network's
// log, which is sealed with the lost keys, so ur asks the person. With nobody, starting over would lose the way back too,
// and ur gives nothing up.
const (
	urStartOverPassWords = "The pass you had then still opens it, and nothing is lost: answer no and run ur unlock.\n"
	urStartOverWhoWords  = "If you have your recovery code, answer no and run ur keychain recover: it brings the keys back.\n" +
		"Starting over adds this computer as a new device. Another device of yours that is in the network, or an admin of your Team, has to let it in.\n" +
		"Is there one that can?"
	urStartOverWords = "What only the old device held can't be read again. " + urStartOverFinalWords + " Start over?"
	// Decision 1175 lets the code or the old pass take a start over back until another device has let the new one in.
	// This is false from then on, and TestUrKeychainStartOverSaysWhetherItCanBeUndone fails.
	urStartOverFinalWords = "This can't be undone."

	// What the answer no to the first question prints, whichever of the three reasons the person had for it.
	urStartOverNoWords     = "nothing changed\n"
	urStartOverNoPassWords = "Run ur unlock: the pass you had then opens it.\n"
	urStartOverNoCodeWords = "If you have your recovery code, run ur keychain recover: it brings the keys back.\n" +
		"Without %s, the mail and agents of this network stay closed on this computer. The VPN, your earnings and your payments still work.\n"
)

func runUrKeychainStartOver(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, passOpens, err := urLostKeysScope(ctx, cli, options)
	if err != nil {
		return err
	}
	question := "This computer lost its keys to the network.\n"
	without, passLine := "it", ""
	if passOpens {
		question += urStartOverPassWords
		without, passLine = "the pass or the code", urStartOverNoPassWords
	}
	letIn, err := confirmOnTty(cli, question+urStartOverWhoWords)
	if err != nil {
		return err
	}
	if !letIn {
		cli.printf(urStartOverNoWords+passLine+urStartOverNoCodeWords, without)
		return nil
	}
	confirmed, err := confirmOnTty(cli, urStartOverWords)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf(urStartOverNoWords)
		return nil
	}
	reply := &sidecar.DaemonKeychainStartOverReply{}
	params := &sidecar.DaemonKeychainStartOverParams{DaemonRecoveryScope: *scope}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainStartOver, params, true, reply); err != nil {
		return urKeysLostError(err)
	}
	cli.printf("the old device is given up. Now run ur login to add this computer as a new one. It is in once your other device or your Team's admin lets it in.\n"+
		"Once it is in, revoke the old device, from here or from another device of yours: ur devices revoke %s\n", reply.OldSidecarId)
	return nil
}

// The daemon's refusal, in words for the person. It carries no code, only the core's fixed text:
// TestDaemonNamesEachRefusalOfLostKeys holds the daemon to passing each on unchanged.
func urKeysLostError(err error) error {
	for _, refusal := range []struct {
		causes []error
		says   error
	}{
		{causes: []error{sidecar.ErrRecoveryCodeWords, sidecar.ErrRecoveryCodeChecksum, sidecar.ErrRecoveryCopyKey}, says: errUrRecoveryCodeWrong},
		{causes: []error{sidecar.ErrRecoveryCopyAbsent, sidecar.ErrSidecarKeystoreLost}, says: errUrRecoveryCodeNone},
		{causes: []error{sidecar.ErrSidecarOtherMember}, says: errUrKeysOtherMember},
		{causes: []error{sidecar.ErrSidecarPassLimited}, says: errUrKeysLimited},
		{causes: []error{sidecar.ErrSidecarRestored}, says: errUrKeysCopied},
		{causes: []error{sidecar.ErrSidecarStoreLocked}, says: errUrKeysLocked},
		{causes: []error{sidecar.ErrSidecarStartOverCommitPending}, says: errUrStartOverUnsaved},
		{causes: []error{sidecar.ErrSidecarRecoveryUnlockUnavailable, sidecar.ErrSidecarStartOverNothingLost}, says: errUrKeysNotLost},
	} {
		for _, cause := range refusal.causes {
			if strings.Contains(err.Error(), cause.Error()) {
				return refusal.says
			}
		}
	}
	return err
}
