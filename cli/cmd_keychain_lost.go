// ur keychain recover and ur keychain start-over: the two ways back into a network whose keys this computer lost (§5.9's
// single-network recovery, QD-1764), over the daemon's keychain.recover, keychain.start_over and
// keychain.start_over.take_back, which hold the rules.
//
//	ur keychain recover [--network=<name>]       opens the network again with its recovery code, typed on /dev/tty with
//	                                             echo off as ur login --recover takes it
//	ur keychain start-over [--network=<name>]    gives the lost device up, after two answers on /dev/tty, so that ur login
//	                                             can add this computer as a new one
//	ur keychain start-over --undo                brings the lost device back with its recovery code or the pass it had,
//	                                             while no other device has let the new one in (owner decision 1175)
//
// Each acts on one network. With several lost, --network says which. Where the pass set before still opens one, ur unlock
// takes it (cmd_keychain.go), and status, doctor and start-over's question name that way first: it loses nothing.

package cli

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
	errUrKeysNoMember      = errors.New("this computer's setup doesn't say whose device it is, so ur can neither recover its keys nor start over")
	errUrKeysOtherMember   = errors.New("these keys belong to another person of the network. Only they can get them back or start over")
	errUrKeysLimited       = errors.New("too many wrong tries. Try again in 10 minutes")
	errUrKeysLocked        = errors.New("this computer's key store is locked. Unlock it and run this again")
	errUrStartOverUnsaved  = errors.New("ur couldn't save this on the disk. Restart ur, and ur status says whether the old device is given up")
	errUrKeysCopied        = errors.New("ur's files on this computer were copied or restored, so their keys can't come back here. ur login --replace adds the computer as a new device")

	// Why a start over can't be taken back, or not yet.
	errUrUndoNothing   = errors.New("there is no start over to take back on this computer: nobody started over here, or another device has let the new one in since")
	errUrUndoSeveral   = errors.New("this computer started over in several networks. Name one with --network, as ur status shows them")
	errUrUndoAdmitted  = errors.New("another device has let this computer in as a new one, so starting over can't be taken back any more")
	errUrUndoUnchecked = errors.New("ur can't check now whether another device has let this computer in, or what the new device still runs. Go online and run this again")
	errUrUndoMachines  = errors.New("delete the cloud computers and servers this computer set up since then first, stopped ones too. Afterwards nothing could stop them, and they would go on costing money")
	errUrUndoRevoked   = errors.New("the old device was revoked, so it can't come back")
	errUrUndoNoPass    = errors.New("the old device had no pass. Its recovery code brings it back")
	errUrUndoNoCode    = errors.New("the old device had no recovery code. The pass you had then brings it back")
	errUrUndoPassWrong = errors.New("this isn't the pass you had then")
	errUrUndoClosed    = errors.New("the old device had neither a recovery code nor a pass, so nothing brings it back")
	errUrUndoLostAgain = errors.New("this computer lost the new device's keys too. Run ur keychain start-over, then run this again")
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
		return network.Reason != string(sidecar.SidecarReasonKeystoreLost) || scope.Network != "" && !sidecar.ToolIdNames(scope.Network, network.NetworkId)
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
	urStartOverWords = "What only the old device held can't be read again.\n" + urStartOverUndoWords + "\nStart over?"
	// Held to what the core does by TestUrKeychainStartOverCanBeUndone.
	urStartOverUndoWords = "With your recovery code or the pass you had then, you can take this back until another device lets this one in " +
		"(ur keychain start-over --undo). After that it can't be undone."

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
	// with several networks here, ur login alone would add one more
	login := "ur login"
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil || 1 < len(status.Networks) {
		login += " --network=" + reply.NetworkId.String()
	}
	cli.printf("the old device is given up. Now run %s to add this computer as a new one. It is in once your other device or your Team's admin lets it in.\n"+
		"Once it is in, revoke the old device, from here or from another device of yours: ur devices revoke %s\n", login, reply.OldSidecarId)
	return nil
}

// The network whose start over --undo takes back, --network's or the only one, and what opens its old devices.
func urKeptDeviceScope(ctx context.Context, cli *urCli, options docopt.Opts) (scope *sidecar.DaemonRecoveryScope, code bool, pass bool, err error) {
	name := urOptionString(options, "--network")
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return nil, false, false, err
	}
	kept := slices.DeleteFunc(slices.Clone(status.Networks), func(network urNetworkStatus) bool {
		// as for a lost network, --network can name it by id alone
		return len(network.KeptDevices) == 0 || name != "" && !sidecar.ToolIdNames(name, network.NetworkId)
	})
	switch {
	case len(kept) == 0:
		return nil, false, false, errUrUndoNothing
	case 1 < len(kept):
		return nil, false, false, errUrUndoSeveral
	}
	scope = &sidecar.DaemonRecoveryScope{Network: kept[0].NetworkId.String()}
	for _, device := range kept[0].KeptDevices {
		code, pass = code || device.CodeOpens, pass || device.PassOpens
	}
	if !code && !pass {
		return nil, false, false, errUrUndoClosed
	}
	enrollment := &sidecar.SidecarEnrollment{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSidecarEnrollment, &urNetworkParams{Network: scope.Network}, false, enrollment); err != nil {
		return nil, false, false, err
	}
	if enrollment.MemberId == "" {
		return nil, false, false, errUrKeysNoMember
	}
	scope.ExpectedMemberId = enrollment.MemberId
	return scope, code, pass, nil
}

// What a person reads before the old device comes back.
const urStartOverUndoQuestion = "This brings the old device back as it was. What this computer stored in the network since you started over is deleted, " +
	"with the mail that arrived since. On Community that is everything the new device holds. Take it back?"

func runUrKeychainStartOverUndo(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, code, pass, err := urKeptDeviceScope(ctx, cli, options)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, urStartOverUndoQuestion)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf(urStartOverNoWords)
		return nil
	}
	if code && pass {
		if code, err = confirmOnTty(cli, "Your recovery code brings it back, and so does the pass you had then. Do you have the recovery code?"); err != nil {
			return err
		}
	}
	params := &sidecar.DaemonKeychainTakeBackParams{DaemonRecoveryScope: *scope}
	defer func() {
		clear(params.Words)
		clear(params.Pass)
	}()
	if code {
		params.Words, err = readRecoveryCodeFromTty(cli)
	} else {
		params.Pass, err = readPassFromTty(cli, "the pass you had then: ")
	}
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonKeychainTakeBackReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainTakeBack, params, true, reply); err != nil {
		return urStartOverUndoError(err)
	}
	cli.printf("the old device is back, and this computer is the same device as before\n")
	if reply.State == "" {
		cli.printf("Restart ur to open the network.\n")
	}
	return nil
}

// The daemon's refusal to take a start over back, in words for the person.
func urStartOverUndoError(err error) error {
	for cause, says := range map[error]error{
		sidecar.ErrSidecarStartOverNothingKept: errUrUndoNothing,
		sidecar.ErrSidecarStartOverAdmitted:    errUrUndoAdmitted,
		sidecar.ErrSidecarStartOverUnchecked:   errUrUndoUnchecked,
		sidecar.ErrSidecarStartOverMachines:    errUrUndoMachines,
		sidecar.ErrSidecarStartOverRevoked:     errUrUndoRevoked,
		sidecar.ErrSidecarStartOverNoPass:      errUrUndoNoPass,
		sidecar.ErrRecoveryCopyAbsent:          errUrUndoNoCode,
		sidecar.ErrSidecarPassRefused:          errUrUndoPassWrong,
		sidecar.ErrSidecarKeystoreLost:         errUrUndoLostAgain,
	} {
		if strings.Contains(err.Error(), cause.Error()) {
			return says
		}
	}
	// a wrong code, too many tries and another person's device are as they are for recover
	return urKeysLostError(err)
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
