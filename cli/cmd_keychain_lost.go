// ur keychain recover and ur keychain start-over: the two ways back into a network whose keys this computer lost (§5.9's
// single-network recovery, QD-1764), over the daemon's keychain.recover and keychain.start_over, which hold the rules.
//
//	ur keychain recover [--network=<name>]       opens the network again with its recovery code, typed on /dev/tty with
//	                                             echo off as ur login --recover takes it
//	ur keychain start-over [--network=<name>]    gives the lost device up, after a yes on /dev/tty, so that ur login can
//	                                             add this computer as a new one
//
// Each acts on one network. With several lost, --network says which.

package main

import (
	"context"
	"errors"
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
)

// The network to act on, --network's or the one whose keys are lost, and whose device this was in it.
func urLostKeysScope(ctx context.Context, cli *urCli, options docopt.Opts) (*sidecar.DaemonRecoveryScope, error) {
	scope := &sidecar.DaemonRecoveryScope{Network: urOptionString(options, "--network")}
	if scope.Network == "" {
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			return nil, err
		}
		for _, network := range status.Networks {
			if network.Reason != string(sidecar.SidecarReasonKeystoreLost) {
				continue
			}
			if scope.Network != "" {
				return nil, errUrKeysLostSeveral
			}
			scope.Network = network.NetworkId.String()
		}
		if scope.Network == "" {
			return nil, errUrKeysNotLost
		}
	}
	enrollment := &sidecar.SidecarEnrollment{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSidecarEnrollment, &urNetworkParams{Network: scope.Network}, false, enrollment); err != nil {
		return nil, err
	}
	if enrollment.MemberId == "" {
		return nil, errUrKeysNoMember
	}
	scope.ExpectedMemberId = enrollment.MemberId
	return scope, nil
}

func runUrKeychainRecover(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urLostKeysScope(ctx, cli, options)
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

func runUrKeychainStartOver(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urLostKeysScope(ctx, cli, options)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "This computer lost its keys to the network. If you have your recovery code, answer no and run ur keychain recover: it brings them back.\n"+
		"Starting over adds this computer as a new device. What only the old device held can't be read again, and the old device stays in your list until you revoke it from another device.\n"+
		"Start over?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonKeychainStartOverReply{}
	params := &sidecar.DaemonKeychainStartOverParams{DaemonRecoveryScope: *scope}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainStartOver, params, true, reply); err != nil {
		return urKeysLostError(err)
	}
	cli.printf("the old device is given up. Now run ur login to add this computer as a new one.\n"+
		"Then revoke the old device from another device of yours: ur devices revoke %s\n", reply.OldSidecarId)
	return nil
}

// The daemon's refusal, in words for the person.
func urKeysLostError(err error) error {
	for _, refusal := range []struct {
		causes []error
		says   error
	}{
		{causes: []error{sidecar.ErrRecoveryCodeWords, sidecar.ErrRecoveryCodeChecksum, sidecar.ErrRecoveryCopyKey}, says: errUrRecoveryCodeWrong},
		{causes: []error{sidecar.ErrRecoveryCopyAbsent, sidecar.ErrSidecarKeystoreLost}, says: errUrRecoveryCodeNone},
		{causes: []error{sidecar.ErrSidecarOtherMember}, says: errUrKeysOtherMember},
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
