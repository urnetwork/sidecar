// ur team leave (DESIGN.md §7.5's Leaving; owner decisions 1431, 1435): a person leaves a Team by themselves, whatever
// their role, with the same end as a removal.
//
//	who    the daemon says which member this computer is of (team.own). The person types the Team's own name, so that what
//	       they leave is what they named, and the server refuses a name that isn't the Team's
//	yes    what ends and what stays, on /dev/tty, then a yes there
//	leave  one admin command, POST /network/member-leave, whose own scope reaches that route alone: the browser, or with
//	       --device the code, asks for the person's agreement once more. An agent's program is refused as for every admin
//	       command
//
// The Team's keys change only once an admin's device confirms the end, so nothing here says that they did, nor that this
// computer's files are gone.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMethodTeamOwn = "team.own"

const urTeamStillIn = "Nothing changed, you are still in the Team."

func init() {
	registerUrCommand(&urCommand{
		name:    "team",
		usage:   "  ur team leave <team> [--network=<net>] [--device]\n  ur team delete <team>",
		summary: "leave a Team, or delete it",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			if urOptionBool(options, "delete") {
				return runUrTeamDelete(ctx, cli, urOptionString(options, "<team>"))
			}
			return runUrTeamLeave(ctx, cli, options)
		},
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTeamOwnMethods)
}

type urTeamOwnParams struct {
	Network string `json:"network,omitempty"`
}

// This computer's own place in a network: ids alone. The daemon refuses it to an agent's shell, since leaving and ending
// a session are the person's own acts.
type urTeamOwnReply struct {
	NetworkId sidecar.Id `json:"network_id"`
	// nil where this computer is no member's yet
	MemberId *sidecar.Id `json:"member_id,omitempty"`
	// the session that this computer works by, nil where its sign-in names none (cmd_account_sessions.go)
	SessionId *sidecar.Id `json:"session_id,omitempty"`
}

func urTeamOwnMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{
		Name:    urMethodTeamOwn,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if err := decodeUrParams(call, &urTeamOwnParams{}); err != nil {
				return nil, errors.New("team.own takes a network")
			}
			if call.Sidecar == nil {
				return nil, sidecar.ErrSidecarActNoAuthority
			}
			own := &urTeamOwnReply{NetworkId: call.NetworkId}
			if memberId, ok := call.Sidecar.OwnMemberId(); ok {
				own.MemberId = &memberId
			}
			if sessionId, ok := call.Sidecar.OwnSessionId(); ok {
				own.SessionId = &sessionId
			}
			return own, nil
		},
	}}
}

// POST /network/member-leave's body: these three and no other, since the person agrees to them in the browser.
type urTeamLeaveArgs struct {
	NetworkId   sidecar.Id `json:"network_id"`
	NetworkName string     `json:"network_name"`
	MemberId    sidecar.Id `json:"member_id"`
}

// The apps' words for why the server refused, its own for a code they have none for.
var urTeamLeaveRefusals = map[string]string{
	"last_owner":      "you are the Team's last Owner. Make somebody else an Owner first, or delete the Team",
	"admins_unsigned": "an admin who left or was removed still counts in this Team. Ask the other admins to confirm that first. Then you can leave",
	"too_few_admins":  "without you, too few admins are left to change the Team's admins. Let somebody else become an Owner or Admin first, or lower the number of signatures",
	"changed":         "the Team or your place in it changed, or that isn't its name. You are still in the Team. Please look again",
}

func runUrTeamLeave(ctx context.Context, cli *urCli, options docopt.Opts) error {
	name := urOptionString(options, "<team>")
	own := &urTeamOwnReply{}
	if err := cli.callDaemon(ctx, urMethodTeamOwn, &urTeamOwnParams{Network: urOptionString(options, "--network")}, false, own); err != nil {
		return err
	}
	if own.MemberId == nil {
		return errors.New("this computer is no member's yet, so ur can't tell whose place in the Team would end")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	shown := sidecar.HarnessSanitizeLine(name)
	fmt.Fprint(tty, "Your access ends now, on all your devices. Your own account stays.\n")
	fmt.Fprint(tty, "The Team keeps its files, mail and agents, also those you made.\n")
	fmt.Fprint(tty, "The Team's keys change once an admin confirms that you left.\n")
	fmt.Fprint(tty, "Only an invite brings you back.\n")
	fmt.Fprint(tty, "If you are an Owner or Admin, you no longer sign changes for this Team, and those that wait for you have to be signed by another admin.\n")
	fmt.Fprint(tty, "After a yes, the browser asks for your agreement once more.\n")
	tty.Close()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Leave %s?", shown))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("%s\n", urTeamStillIn)
		return nil
	}
	command, err := urAdminCommand(http.MethodPost, "/network/member-leave", &urTeamLeaveArgs{NetworkId: own.NetworkId, NetworkName: name, MemberId: *own.MemberId})
	if err != nil {
		return err
	}
	left := &struct {
		Left bool `json:"left"`
	}{}
	if err := urAdminRun(ctx, cli, options, command, left); err != nil {
		return urTeamLeaveError(err)
	}
	if !left.Left {
		return errors.New("the server didn't say that you left. Look at ur status before you run this again")
	}
	cli.printf("You left %s.\nur login signs this computer in to your own network.\n", shown)
	return nil
}

func urTeamLeaveError(err error) error {
	refusal := (*urAdminRefusal)(nil)
	if errors.As(err, &refusal) {
		if text := urTeamLeaveRefusals[refusal.code]; text != "" {
			return errors.New(text)
		}
		// the server's words are a sentence already
		return errors.New(strings.TrimSuffix(err.Error(), ".") + ". " + urTeamStillIn)
	}
	httpErr := (*urcliHttpError)(nil)
	if errors.Is(err, errUrcliAnswerLost) || errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict {
		return fmt.Errorf("%w. You may have left all the same: look at ur status before you run this again", err)
	}
	return fmt.Errorf("%w. %s", err, urTeamStillIn)
}
