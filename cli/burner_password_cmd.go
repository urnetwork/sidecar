// ur burner password (§15.8, §15.9; owner decision 1102): one saved login's password, one-time code or notes on the
// person's own terminal, for a computer whose app cannot show it. It has no way of its own: the daemon's
// mail.secret.reveal asks for the computer's unlock and checks it, as it does for the app, and nothing is answered
// without one. The daemon's methods for the app are registered here too.
//
//	ur burner password <login> [--code | --notes] [--network=<net>]
//
// <login> is a login's id, address, user name or title, and must name one login. The value goes to the terminal alone,
// never to stdout, so no script or pipe takes it, and with no terminal nothing is asked.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailSecretMethods)
}

// The root's methods for a login's secret, over a target that hosts Sidecars.
func urMailSecretMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok || running.daemon == nil {
		return nil
	}
	return running.daemon.MailSecretMethods()
}

// Why nothing was shown, for the person.
var urUnlockReasonWords = map[sidecar.PersonUnlockReason]string{
	sidecar.PersonUnlockDeclined:     "you did not unlock",
	sidecar.PersonUnlockTimedOut:     "nobody unlocked in time",
	sidecar.PersonUnlockOtherAsked:   "another program asked for a login at the same moment, so ur showed nothing to either",
	sidecar.PersonUnlockStillOpen:    "an earlier prompt is still on the screen: close it, then try again",
	sidecar.PersonUnlockTooMany:      "too many prompts in a short time: wait a few minutes",
	sidecar.PersonUnlockNoKey:        "your key didn't answer: plug it in, then try again",
	sidecar.PersonUnlockKeyLocked:    "your key takes no more tries: unlock it, or approve this on another device",
	sidecar.PersonUnlockEnded:        "ur was locked or signed out meanwhile",
	sidecar.PersonUnlockChanged:      "the login changed while you were asked: try again",
	sidecar.PersonUnlockNoDisplay:    "ur daemon has no screen to ask on: sign in at the computer itself",
	sidecar.PersonUnlockNoAgent:      "nothing in this session can ask for your password",
	sidecar.PersonUnlockNotSetUp:     "your account on this computer has no password or passcode to unlock with",
	sidecar.PersonUnlockNotInstalled: "this needs the URnetwork package for your system, which installs the part that asks for your password",
	sidecar.PersonUnlockNeverAsks:    "this computer is set to allow it without asking you, so ur shows nothing",
	sidecar.PersonUnlockUnsupported:  "ur cannot ask for an unlock on this system",
	sidecar.PersonUnlockFailed:       "the system's prompt failed",
	sidecar.PersonUnlockKeysLost:     "a network has lost its keys on this computer, and no password is shown until it is opened again or started new",
}

// The person's words for a refused reply.
func urUnlockRefusalWords(reply *sidecar.DaemonMailSecretReply) string {
	if reply.Refused == sidecar.PersonUnlockKeysLost && reply.LostNetworkId != nil {
		return fmt.Sprintf("network %s has lost its keys on this computer, and no password is shown until it is opened again or started new", reply.LostNetworkId)
	}
	if words, ok := urUnlockReasonWords[reply.Refused]; ok {
		return words
	}
	return string(reply.Refused)
}

// Shows one field of one login on the terminal, once the person unlocked for it.
func runUrBurnerPassword(ctx context.Context, cli *urCli, options docopt.Opts) error {
	field := sidecar.MailSecretPassword
	switch {
	case urOptionBool(options, "--code"):
		field = sidecar.MailSecretCode
	case urOptionBool(options, "--notes"):
		field = sidecar.MailSecretNotes
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	network := urOptionString(options, "--network")
	login, err := urBurnerLogin(ctx, cli, network, urOptionString(options, "<login>"))
	if err != nil {
		return err
	}
	scope, err := urOwnScope(ctx, cli, network)
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonMailSecretReply{}
	err = cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodMailSecretReveal, &sidecar.DaemonMailSecretRevealParams{
		MemberReviewScope: *scope, EntryId: *login.EntryId, Field: field,
	}, reply)
	defer clear(reply.Value)
	if err != nil {
		return err
	}
	if reply.Refused != "" {
		return &urExitError{code: urExitFailed, err: errors.New("nothing was shown: " + urUnlockRefusalWords(reply))}
	}
	shown := urTerminalBytes(reply.Value)
	defer clear(shown)
	_, err = tty.Write(shown)
	return err
}

// The one login name means, among those the vault holds.
func urBurnerLogin(ctx context.Context, cli *urCli, network string, name string) (*urMailVaultEntry, error) {
	logins := &urMailVaultListReply{}
	if err := cli.callDaemon(ctx, urMethodMailVaultList, &urMailAppParams{Network: network}, true, logins); err != nil {
		return nil, err
	}
	matches := []*urMailVaultEntry{}
	for _, login := range logins.Entries {
		if login.EntryId == nil {
			continue
		}
		if sidecar.ToolIdNames(name, *login.EntryId) {
			return login, nil
		}
		if strings.EqualFold(login.Address, name) || strings.EqualFold(login.Username, name) || strings.EqualFold(login.Title, name) {
			matches = append(matches, login)
		}
	}
	switch len(matches) {
	case 0:
		return nil, errors.New("no login has that id, address, user name or title")
	case 1:
		return matches[0], nil
	}
	cli.printf("more than one login has that name; name one by its id:\n")
	for _, login := range matches {
		cli.printf("  %s  %s  %s\n", login.EntryId, login.Title, login.Address)
	}
	return nil, &urExitError{code: urExitFailed, err: errors.New("the name is not one login's")}
}

// The enrollment and member of network this daemon runs as, which a call for a secret must name.
func urOwnScope(ctx context.Context, cli *urCli, network string) (*sidecar.MemberReviewScope, error) {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, nil, false, status); err != nil {
		return nil, err
	}
	if 1 < len(status.Networks) {
		// by its name or its id, as the daemon finds it for every other call
		found, err := cli.adminNetwork(ctx, network, false)
		if err != nil {
			return nil, err
		}
		network = found.networkId.String()
	}
	hosted := []urNetworkStatus{}
	for _, own := range status.Networks {
		if own.SidecarId != nil && (sidecar.ToolIdNames(network, own.NetworkId) || len(status.Networks) == 1) {
			hosted = append(hosted, own)
		}
	}
	if len(hosted) != 1 {
		return nil, errors.New("this computer is on more than one network: name one with --network")
	}
	people := &urMailPeopleReply{}
	if err := cli.callDaemon(ctx, urMethodMailPeople, &urMailAppParams{Network: network}, false, people); err != nil {
		return nil, err
	}
	for _, person := range people.People {
		if person.Me && person.MemberId != nil {
			return &sidecar.MemberReviewScope{
				Network: hosted[0].NetworkId.String(), SidecarId: *hosted[0].SidecarId, Generation: hosted[0].Generation, MemberId: *person.MemberId,
			}, nil
		}
	}
	return nil, errors.New("the network does not list this device's person")
}

// value as the terminal shows it, on lines of its own: a control character in it, which could drive the terminal, is
// shown as its code. The caller clears it.
func urTerminalBytes(value []byte) []byte {
	text := make([]byte, 0, 6*len(value)+1)
	for _, r := range string(value) {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			text = fmt.Appendf(text, "\\u%04x", r)
			continue
		}
		text = append(text, string(r)...)
	}
	return append(text, '\n')
}
